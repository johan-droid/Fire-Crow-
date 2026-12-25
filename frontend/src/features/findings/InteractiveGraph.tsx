import { useCallback, useEffect } from 'react';
import {
  ReactFlow,
  type Node,
  type Edge,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  Position,
  MarkerType,
  type NodeProps,
} from '@xyflow/react';
import dagre from '@dagrejs/dagre';
import { Lock } from 'lucide-react';
import '@xyflow/react/dist/style.css';
import type { AttackGraph, GraphNode } from '../../api/types';

// Semantic tokens from styles/tokens.css
const SEV_COLOR: Record<string, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
};
const EDGE_COLOR = 'var(--dash-text-3)';
const EDGE_ACTIVE = 'var(--dash-accent)';
const REACHABLE = 'var(--status-reachable)';

function sevColor(severity: unknown): string {
  return SEV_COLOR[String(severity || 'info').toLowerCase()] ?? SEV_COLOR.info;
}

const DAGRE_CONFIG = {
  nodesep: 50,
  ranksep: 80,
  rankdir: 'TB' as const,
  marginx: 16,
  marginy: 16,
};

const NODE_WIDTH = 180;
const NODE_HEIGHT = 60;

function getLayoutedElements(nodes: Node[], edges: Edge[]) {
  const dagreGraph = new dagre.graphlib.Graph();
  dagreGraph.setDefaultEdgeLabel(() => ({}));
  dagreGraph.setGraph(DAGRE_CONFIG);

  nodes.forEach((node) => {
    dagreGraph.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  });
  edges.forEach((edge) => {
    dagreGraph.setEdge(edge.source, edge.target);
  });

  dagre.layout(dagreGraph);

  const layoutedNodes = nodes.map((node) => {
    const pos = dagreGraph.node(node.id);
    return {
      ...node,
      position: {
        x: (pos?.x ?? 0) - NODE_WIDTH / 2,
        y: (pos?.y ?? 0) - NODE_HEIGHT / 2,
      },
    };
  });

  return { nodes: layoutedNodes, edges };
}

// ─── Custom node components ────────────────────────────────────

function EntryNode({ data, selected }: NodeProps) {
  return (
    <div className={`fc-graph-node fc-graph-node-entry${selected ? ' is-selected' : ''}`}>
      <div className="fc-graph-node-kind">Entrypoint</div>
      <div className="fc-graph-node-label" title={String(data.label ?? '')}>{String(data.label ?? '')}</div>
    </div>
  );
}

function FileNode({ data, selected }: NodeProps) {
  return (
    <div className={`fc-graph-node fc-graph-node-file${selected ? ' is-selected' : ''}`}>
      <div className="fc-graph-node-kind">{data.kindLabel ? String(data.kindLabel) : 'File'}</div>
      <div className="fc-graph-node-label is-mono" title={String(data.label ?? '')}>{String(data.label ?? '')}</div>
    </div>
  );
}

function FindingNode({ data, selected }: NodeProps) {
  const color = sevColor(data.severity);
  return (
    <div
      className={`fc-graph-node fc-graph-node-finding${selected ? ' is-selected' : ''}`}
      style={{ borderColor: color }}
    >
      <div className="fc-graph-node-head">
        <span className="fc-graph-sev" style={{ color, background: `color-mix(in srgb, ${color} 16%, transparent)` }}>
          {String(data.severity || 'info')}
        </span>
        <span className="fc-graph-node-kind">Finding</span>
      </div>
      <div className="fc-graph-node-label" title={String(data.label ?? '')}>{String(data.label ?? '')}</div>
    </div>
  );
}

function PackageNode({ data, selected }: NodeProps) {
  return (
    <div className={`fc-graph-node fc-graph-node-file${selected ? ' is-selected' : ''}`}>
      <div className="fc-graph-node-kind">Package</div>
      <div className="fc-graph-node-label is-mono" title={String(data.label ?? '')}>{String(data.label ?? '')}</div>
    </div>
  );
}

function SecretNode({ data, selected }: NodeProps) {
  return (
    <div className={`fc-graph-node fc-graph-node-secret${selected ? ' is-selected' : ''}`}>
      <div className="fc-graph-node-head">
        <Lock size={11} aria-hidden="true" />
        <span className="fc-graph-node-kind">Secret</span>
      </div>
      <div className="fc-graph-node-label" title={String(data.label ?? '')}>{String(data.label ?? '')}</div>
    </div>
  );
}

const nodeTypes = {
  entry_point: EntryNode,
  file: FileNode,
  finding: FindingNode,
  package: PackageNode,
  secret: SecretNode,
  cwe_class: FileNode,
};

interface InteractiveAttackGraphProps {
  graph: AttackGraph | null;
  state: 'idle' | 'loading' | 'loaded' | 'error';
  selectedNodeId?: string | null;
  onNodeClick?: (nodeId: string, node: GraphNode) => void;
}

export function InteractiveAttackGraph({ graph, state, selectedNodeId, onNodeClick }: InteractiveAttackGraphProps) {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  useEffect(() => {
    if (state !== 'loaded' || !graph || graph.nodes.length === 0) {
      setNodes([]);
      setEdges([]);
      return;
    }

    const flowNodes: Node[] = graph.nodes.map((n) => ({
      id: n.id,
      type: n.kind in nodeTypes ? n.kind : 'file',
      position: { x: 0, y: 0 },
      selected: n.id === selectedNodeId,
      data: {
        label: n.label,
        severity: n.severity,
        filePath: n.file_path,
        lineNumber: n.line_number,
        kindLabel: n.kind === 'cwe_class' ? 'CWE class' : undefined,
      },
      sourcePosition: Position.Bottom,
      targetPosition: Position.Top,
    }));

    const flowEdges: Edge[] = graph.edges
      .filter((e) => graph.nodes.some((n) => n.id === e.from) && graph.nodes.some((n) => n.id === e.to))
      .map((e, idx) => {
        const reachable = e.kind.includes('reachable');
        const color = reachable ? REACHABLE : EDGE_COLOR;
        return {
          id: `edge-${idx}-${e.from}-${e.to}`,
          source: e.from,
          target: e.to,
          animated: reachable,
          style: {
            stroke: reachable ? REACHABLE : EDGE_COLOR,
            strokeWidth: reachable ? 2 : 1,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color },
          label: e.kind.replace(/_/g, ' '),
          labelStyle: { fontSize: 9, fill: 'var(--dash-text-3)' },
          labelBgStyle: { fill: 'var(--dash-surface)', fillOpacity: 0.9 },
        };
      });

    const { nodes: layoutedNodes, edges: layoutedEdges } = getLayoutedElements(flowNodes, flowEdges);
    setNodes(layoutedNodes);
    setEdges(layoutedEdges);
  }, [graph, state, selectedNodeId, setNodes, setEdges]);

  const handleNodeClick = useCallback(
    (_event: React.MouseEvent, node: Node) => {
      if (!onNodeClick || !graph) return;
      const originalNode = graph.nodes.find((n) => n.id === node.id);
      if (originalNode) onNodeClick(node.id, originalNode);
    },
    [graph, onNodeClick],
  );

  if (state === 'loading' || state === 'idle') {
    return (
      <div className="fc-graph-empty state-skeleton" aria-busy="true" aria-label="Loading correlation graph">
        <div className="skeleton-row" style={{ width: '60%' }} />
        <div className="skeleton-row" style={{ width: '40%' }} />
      </div>
    );
  }

  if (state === 'error') {
    return (
      <div className="fc-graph-empty">
        <p>Attack graph unavailable for this execution.</p>
        <p className="fc-muted-sm">The backend did not return a correlation graph for this attempt.</p>
      </div>
    );
  }

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="fc-graph-empty">
        <p>No reachable paths detected</p>
        <p className="fc-muted-sm">
          This execution reported no correlation graph nodes. There are no verified attack paths between
          findings, files, or packages.
        </p>
      </div>
    );
  }

  return (
    <div className="fc-graph-wrap" data-testid="interactive-attack-graph">
      <div className="fc-graph-canvas">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={handleNodeClick}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.3}
          maxZoom={2}
          attributionPosition="bottom-left"
          proOptions={{ hideAttribution: true }}
        >
          <Background color="var(--dash-border)" gap={20} size={1} />
          <Controls showInteractive={false} />
          <MiniMap
            pannable
            zoomable
            nodeColor={(node) => {
              if (node.type === 'entry_point') return EDGE_ACTIVE;
              if (node.type === 'finding') return sevColor(node.data?.severity);
              return 'var(--dash-text-3)';
            }}
            maskColor="color-mix(in srgb, var(--dash-bg) 80%, transparent)"
          />
        </ReactFlow>
      </div>
      <div className="fc-graph-footer">
        {graph.nodes.length} nodes · {graph.edges.length} edges · {graph.chains.length} chains
        {onNodeClick ? ' · click a finding node to inspect it' : ''}
      </div>
    </div>
  );
}

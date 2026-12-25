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
import '@xyflow/react/dist/style.css';
import type { AttackGraph, GraphNode } from '../../api/types';

// Design token colors
const TOKENS = {
  critical: '#EF4444',
  high: '#FF7849',
  medium: '#F59E0B',
  low: '#38BDF8',
  info: '#A1A1AA',
  border: '#1e2632',
  surface: '#111620',
  elevated: '#18202c',
  text: '#f1f5f9',
  textMuted: '#94a3b8',
  accent: '#ea580c',
  reachable: '#EF4444',
  edge: '#3a4553',
  edgeActive: '#ea580c',
};

// Dagre layout configuration
const DAGRE_CONFIG = {
  nodesep: 50,
  ranksep: 80,
  rankdir: 'TB' as const,
};

function getLayoutedElements(nodes: Node[], edges: Edge[]) {
  const dagreGraph = new dagre.graphlib.Graph();
  dagreGraph.setDefaultEdgeLabel(() => ({}));
  dagreGraph.setGraph(DAGRE_CONFIG);

  nodes.forEach((node) => {
    dagreGraph.setNode(node.id, { width: 180, height: 60 });
  });

  edges.forEach((edge) => {
    dagreGraph.setEdge(edge.source, edge.target);
  });

  dagre.layout(dagreGraph);

  const layoutedNodes = nodes.map((node) => {
    const nodeWithPosition = dagreGraph.node(node.id);
    return {
      ...node,
      position: {
        x: nodeWithPosition.x - 90,
        y: nodeWithPosition.y - 30,
      },
    };
  });

  return { nodes: layoutedNodes, edges };
}

// Custom node components
function EntryNode({ data }: NodeProps) {
  return (
    <div
      style={{
        background: TOKENS.elevated,
        border: `2px solid ${TOKENS.accent}`,
        borderRadius: 8,
        padding: '8px 12px',
        minWidth: 140,
        boxShadow: `0 0 12px rgba(234, 88, 12, 0.2)`,
      }}
    >
      <div style={{ fontSize: 10, color: TOKENS.accent, fontWeight: 600, textTransform: 'uppercase' }}>Entry</div>
      <div style={{ fontSize: 12, color: TOKENS.text, fontWeight: 600, marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        {data.label as string}
      </div>
    </div>
  );
}

function FileNode({ data }: NodeProps) {
  return (
    <div
      style={{
        background: TOKENS.surface,
        border: `1px solid ${TOKENS.border}`,
        borderRadius: 6,
        padding: '8px 12px',
        minWidth: 140,
      }}
    >
      <div style={{ fontSize: 10, color: TOKENS.textMuted }}>File</div>
      <div
        style={{
          fontSize: 11,
          color: TOKENS.text,
          fontFamily: 'var(--font-mono)',
          marginTop: 2,
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
        }}
        title={data.label as string}
      >
        {data.label as string}
      </div>
    </div>
  );
}

function FindingNode({ data }: NodeProps) {
  const severity = (data.severity as string) || 'info';
  const color = TOKENS[severity as keyof typeof TOKENS] || TOKENS.info;
  return (
    <div
      style={{
        background: TOKENS.elevated,
        border: `2px solid ${color}`,
        borderRadius: 8,
        padding: '8px 12px',
        minWidth: 160,
        boxShadow: `0 0 8px ${color}22`,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <span
          style={{
            background: `${color}22`,
            color,
            fontSize: 9,
            fontWeight: 700,
            padding: '2px 6px',
            borderRadius: 4,
            textTransform: 'uppercase',
          }}
        >
          {severity}
        </span>
        <span style={{ fontSize: 10, color: TOKENS.textMuted }}>Finding</span>
      </div>
      <div
        style={{
          fontSize: 11,
          color: TOKENS.text,
          fontWeight: 500,
          marginTop: 4,
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
          maxWidth: 140,
        }}
        title={data.label as string}
      >
        {data.label as string}
      </div>
    </div>
  );
}

function PackageNode({ data }: NodeProps) {
  return (
    <div
      style={{
        background: TOKENS.surface,
        border: `1px solid ${TOKENS.border}`,
        borderRadius: 6,
        padding: '8px 12px',
        minWidth: 140,
      }}
    >
      <div style={{ fontSize: 10, color: TOKENS.textMuted }}>Package</div>
      <div
        style={{
          fontSize: 11,
          color: TOKENS.text,
          fontFamily: 'var(--font-mono)',
          marginTop: 2,
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
        }}
      >
        {data.label as string}
      </div>
    </div>
  );
}

function SecretNode({ data }: NodeProps) {
  return (
    <div
      style={{
        background: `linear-gradient(135deg, ${TOKENS.critical}22 0%, ${TOKENS.surface} 100%)`,
        border: `2px solid ${TOKENS.critical}`,
        borderRadius: 8,
        padding: '8px 12px',
        minWidth: 140,
      }}
    >
      <div style={{ fontSize: 10, color: TOKENS.critical, fontWeight: 600 }}>🔐 Secret</div>
      <div style={{ fontSize: 11, color: TOKENS.text, marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        {data.label as string}
      </div>
    </div>
  );
}

const nodeTypes = {
  entry_point: EntryNode,
  file: FileNode,
  finding: FindingNode,
  package: PackageNode,
  secret: SecretNode,
};

interface InteractiveAttackGraphProps {
  graph: AttackGraph | null;
  state: 'idle' | 'loading' | 'loaded' | 'error';
  onNodeClick?: (nodeId: string, node: GraphNode) => void;
}

export function InteractiveAttackGraph({ graph, state, onNodeClick }: InteractiveAttackGraphProps) {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  // Convert API graph to React Flow format
  useEffect(() => {
    if (state !== 'loaded' || !graph || graph.nodes.length === 0) {
      setNodes([]);
      setEdges([]);
      return;
    }

    // Map nodes
    const flowNodes: Node[] = graph.nodes.map((n) => ({
      id: n.id,
      type: n.kind as keyof typeof nodeTypes,
      position: { x: 0, y: 0 },
      data: {
        label: n.label,
        severity: n.severity,
        filePath: n.file_path,
        lineNumber: n.line_number,
      },
      sourcePosition: Position.Bottom,
      targetPosition: Position.Top,
    }));

    // Map edges
    const flowEdges: Edge[] = graph.edges.map((e, idx) => ({
      id: `edge-${idx}`,
      source: e.from,
      target: e.to,
      animated: e.kind.includes('reachable'),
      style: {
        stroke: e.kind.includes('reachable') ? TOKENS.reachable : TOKENS.edge,
        strokeWidth: e.kind.includes('reachable') ? 2 : 1,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: e.kind.includes('reachable') ? TOKENS.reachable : TOKENS.edge,
      },
      label: e.kind.replace(/_/g, ' '),
      labelStyle: { fontSize: 9, fill: TOKENS.textMuted },
      labelBgStyle: { fill: TOKENS.surface, fillOpacity: 0.9 },
    }));

    // Apply layout
    const { nodes: layoutedNodes, edges: layoutedEdges } = getLayoutedElements(flowNodes, flowEdges);
    setNodes(layoutedNodes);
    setEdges(layoutedEdges);
  }, [graph, state, setNodes, setEdges]);

  const handleNodeClick = useCallback(
    (_event: React.MouseEvent, node: Node) => {
      if (onNodeClick && graph) {
        const originalNode = graph.nodes.find((n) => n.id === node.id);
        if (originalNode) {
          onNodeClick(node.id, originalNode);
        }
      }
    },
    [graph, onNodeClick]
  );

  if (state === 'loading') {
    return (
      <div className="state-skeleton" style={{ height: 300 }}>
        <div style={{ textAlign: 'center', color: 'var(--dash-text-3)', padding: 40 }}>Loading graph...</div>
      </div>
    );
  }

  if (state === 'error') {
    return (
      <div className="fc-calm-note" style={{ padding: 40 }}>
        Graph unavailable for this execution.
      </div>
    );
  }

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="fc-chart-empty" style={{ padding: 40 }}>
        <p>No correlation graph available</p>
        <p className="fc-muted-sm">The audit completed but no cross-scanner relationships were detected.</p>
      </div>
    );
  }

  return (
    <div style={{ width: '100%', height: 400, background: 'var(--dash-bg)', borderRadius: 8, overflow: 'hidden' }}>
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
        <Controls
          style={{
            background: 'var(--dash-elev)',
            borderRadius: 8,
            border: '1px solid var(--dash-border)',
          }}
        />
        <MiniMap
          nodeColor={(node) => {
            const severity = node.data?.severity as string;
            if (severity) return TOKENS[severity as keyof typeof TOKENS] || TOKENS.edge;
            if (node.type === 'entry_point') return TOKENS.accent;
            return TOKENS.edge;
          }}
          maskColor="rgba(0, 0, 0, 0.8)"
          style={{
            background: 'var(--dash-surface)',
            borderRadius: 8,
            border: '1px solid var(--dash-border)',
          }}
        />
      </ReactFlow>
      <div style={{ padding: '8px 12px', fontSize: 11, color: 'var(--dash-text-3)', borderTop: '1px solid var(--dash-border)' }}>
        {graph.nodes.length} nodes · {graph.edges.length} edges · {graph.chains.length} chains
      </div>
    </div>
  );
}

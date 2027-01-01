import { lazy, Suspense } from 'react';
import type { AttackGraph, GraphNode } from '../../api/types';

// React Flow + dagre are loaded only when a graph is actually viewed.
const InteractiveAttackGraph = lazy(() =>
  import('./InteractiveGraph').then((m) => ({ default: m.InteractiveAttackGraph })),
);

interface AttackGraphViewProps {
  graph: AttackGraph | null;
  state: 'idle' | 'loading' | 'loaded' | 'error';
  error?: string | null;
  correlations?: unknown[];
  selectedNodeId?: string | null;
  onNodeClick?: (nodeId: string, node: GraphNode) => void;
}

/**
 * Attack / reachability graph: React Flow canvas with dagre auto-layout,
 * zoom/pan controls, minimap and node-click sync to the findings inspector.
 * Every node, edge and chain comes from the execution graph API.
 */
export function AttackGraphView({
  graph,
  state,
  error,
  correlations = [],
  selectedNodeId,
  onNodeClick,
}: AttackGraphViewProps) {
  if (state === 'error') {
    return (
      <div className="fc-calm-note" data-testid="attack-graph-view">
        Cross-scanner correlation graph is unavailable for this execution.
        {error && <div className="fc-muted-sm">{error}</div>}
      </div>
    );
  }

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];
  const chains = graph?.chains ?? [];

  if (state !== 'loading' && nodes.length === 0 && edges.length === 0 && correlations.length === 0) {
    return (
      <div className="fc-calm-note" data-testid="attack-graph-view">
        No reachable paths detected. The backend reported no correlation graph nodes, edges, or attack chains
        for this execution.
      </div>
    );
  }

  const countsByKind = nodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.kind] = (acc[n.kind] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div data-testid="attack-graph-view" className="fc-graph-stack">
      <div className="sv-graph-stats">
        <div className="sv-graph-stat">
          <strong>{nodes.length}</strong>nodes
        </div>
        <div className="sv-graph-stat">
          <strong>{edges.length}</strong>edges
        </div>
        <div className="sv-graph-stat">
          <strong>{chains.length}</strong>chains
        </div>
        <div className="sv-graph-stat">
          <strong>{correlations.length}</strong>exact correlations
        </div>
        {Object.entries(countsByKind).map(([kind, count]) => (
          <div key={kind} className="sv-graph-stat">
            <strong>{count}</strong>
            {kind.replace(/_/g, ' ')}
          </div>
        ))}
      </div>

      {state === 'loaded' && nodes.length > 0 && edges.length === 0 ? (
        <div className="fc-calm-note">
          No reachable paths detected: {nodes.length} graph node{nodes.length === 1 ? '' : 's'} were reported,
          but no verified relationships connect them.
        </div>
      ) : (
        <Suspense
          fallback={(
            <div className="fc-graph-empty state-skeleton" aria-busy="true" aria-label="Loading correlation graph">
              <div className="skeleton-row" style={{ width: '60%' }} />
              <div className="skeleton-row" style={{ width: '40%' }} />
            </div>
          )}
        >
          <InteractiveAttackGraph
            graph={graph}
            state={state}
            selectedNodeId={selectedNodeId}
            onNodeClick={onNodeClick}
          />
        </Suspense>
      )}

      {chains.length > 0 && (
        <div className="sv-chain-list">
          <div className="fc-muted-sm" style={{ fontWeight: 600 }}>Attack chains</div>
          {chains.map((chain) => (
            <div key={chain.id} className="sv-chain-card">
              <div className="sv-scanner-head">
                <span style={{ fontWeight: 600 }}>{chain.summary}</span>
                <span className="sv-node-pill">{chain.severity}</span>
              </div>
              <div className="fc-muted-sm fc-mono">kind: {chain.kind}</div>
              {chain.evidence_refs.length > 0 && (
                <div className="fc-mono fc-muted-sm">{chain.evidence_refs.join(' · ')}</div>
              )}
            </div>
          ))}
        </div>
      )}

      {edges.length > 0 && (
        <div className="sv-edge-list">
          <div className="fc-muted-sm" style={{ fontWeight: 600 }}>
            Verified relationships ({edges.length})
          </div>
          {edges.slice(0, 12).map((edge, idx) => (
            <div key={`${edge.from}-${edge.to}-${edge.kind}-${idx}`} className="sv-edge-row">
              <span className="sv-node-pill">{edge.kind.replace(/_/g, ' ')}</span>
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {edge.from} → {edge.to}
              </span>
              <span className="fc-muted-sm" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {edge.evidence}
              </span>
            </div>
          ))}
          {edges.length > 12 && (
            <div className="fc-muted-sm">Showing first 12 of {edges.length} edges. Download JSON for the full graph.</div>
          )}
        </div>
      )}
    </div>
  );
}

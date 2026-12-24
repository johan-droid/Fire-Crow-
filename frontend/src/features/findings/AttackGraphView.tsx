import type { AttackGraph } from '../../api/types';

interface AttackGraphViewProps {
  graph: AttackGraph | null;
  state: 'idle' | 'loading' | 'loaded' | 'error';
  correlations?: unknown[];
}

export function AttackGraphView({ graph, state, correlations = [] }: AttackGraphViewProps) {
  if (state === 'loading') {
    return <div className="state-skeleton" style={{ height: 72 }} aria-label="Loading correlation graph" />;
  }

  if (state === 'error') {
    return (
      <div className="fc-calm-note">
        Cross-scanner correlation graph is unavailable for this execution.
      </div>
    );
  }

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];
  const chains = graph?.chains ?? [];

  if (nodes.length === 0 && edges.length === 0 && correlations.length === 0) {
    return (
      <div className="fc-calm-note">
        No cross-scanner correlations or attack-path relationships were reported by the backend for this execution.
      </div>
    );
  }

  const countsByKind = nodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.kind] = (acc[n.kind] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div data-testid="attack-graph-view">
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

      {chains.length > 0 && (
        <div className="sv-chain-list" style={{ marginBottom: 12 }}>
          <div className="fc-muted-sm" style={{ fontWeight: 600 }}>Attack chains</div>
          {chains.map((chain) => (
            <div key={chain.id} className="sv-chain-card">
              <div className="sv-scanner-head">
                <span style={{ fontWeight: 600 }}>{chain.summary}</span>
                <span className="sv-node-pill">{chain.severity}</span>
              </div>
              <div className="fc-muted-sm fc-mono">kind: {chain.kind}</div>
              {chain.evidence_refs.length > 0 && (
                <div className="fc-mono fc-muted-sm">
                  {chain.evidence_refs.join(' · ')}
                </div>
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
          {edges.slice(0, 50).map((edge, idx) => (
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
          {edges.length > 50 && (
            <div className="fc-muted-sm">Showing first 50 of {edges.length} edges. Download JSON for the full graph.</div>
          )}
        </div>
      )}
    </div>
  );
}

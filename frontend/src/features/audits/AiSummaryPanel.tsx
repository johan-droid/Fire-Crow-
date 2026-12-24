import { useState } from 'react';
import type { NarrativeResponse } from '../../api/types';

interface AiSummaryPanelProps {
  narrative: NarrativeResponse | null;
  state: 'idle' | 'loading' | 'loaded' | 'absent' | 'disabled' | 'error';
  error: string | null;
  onGenerate: () => void;
}

/**
 * Optional AI summary panel.
 * Collapsed by default and visually separated from deterministic findings so
 * optional LLM prose can never be mistaken for scanner evidence.
 */
export function AiSummaryPanel({ narrative, state, error, onGenerate }: AiSummaryPanelProps) {
  const [expanded, setExpanded] = useState(false);

  // Cleanly hide generation controls when AI enrichment is disabled on the server
  if (state === 'disabled' && !narrative) {
    return (
      <section className="sv-ai-panel" aria-label="Optional AI explanation">
        <div className="sv-ai-header">
          <span className="fc-muted-sm">AI explanation (optional) — disabled on this server</span>
          <span className="sv-ai-badge">Deterministic mode</span>
        </div>
      </section>
    );
  }

  return (
    <section className="sv-ai-panel" aria-label="Optional AI explanation" data-testid="ai-summary-panel">
      <div className="sv-ai-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontWeight: 600, fontSize: '0.875rem' }}>AI explanation (optional)</span>
          <span className="sv-ai-badge">Optional</span>
          <span className="fc-muted-sm">severity always comes from scanner evidence</span>
        </div>
        <button
          type="button"
          className="fc-btn fc-btn-secondary fc-btn-sm"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
        >
          {expanded ? 'Collapse' : 'Expand'}
        </button>
      </div>

      {expanded && (
        <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
          {state === 'loading' && <div className="state-skeleton" style={{ height: 48 }} />}

          {state === 'error' && error && (
            <div className="fc-calm-note">{error}</div>
          )}

          {narrative ? (
            <>
              <p style={{ margin: 0, fontSize: '0.875rem', lineHeight: 1.55 }}>
                {narrative.narrative.executive_summary}
              </p>
              {narrative.narrative.limitations.length > 0 && (
                <ul className="fc-muted-sm" style={{ margin: 0, paddingLeft: 18 }}>
                  {narrative.narrative.limitations.map((lim, i) => (
                    <li key={i}>{lim}</li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            state !== 'loading' && (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                <span className="fc-muted-sm">
                  No AI summary stored for this execution. The deterministic report is already complete.
                </span>
                <button
                  type="button"
                  className="fc-btn fc-btn-secondary fc-btn-sm"
                  onClick={onGenerate}
                >
                  Generate summary
                </button>
              </div>
            )
          )}
        </div>
      )}
    </section>
  );
}

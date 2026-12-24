import { Plus } from 'lucide-react';
import type { JobResponse } from '../../api/types';
import { EmptyState, PanelState, StatusPill, repoLabel, type LoadState } from '../../dash';
import { AuditTable, MetricCard } from '../../dashboard';

const ATTENTION_STATUSES = ['failed', 'cancelled', 'partial', 'engine_unavailable'];

interface OverviewViewProps {
  jobs: JobResponse[];
  loadState: LoadState;
  error: string | null;
  onRetry: () => void;
  onNewAudit: () => void;
  onInspect: (job: JobResponse) => void;
  onOpenWindow: (w: 'repositories' | 'audits' | 'findings' | 'settings') => void;
}

export function OverviewView({
  jobs,
  loadState,
  error,
  onRetry,
  onNewAudit,
  onInspect,
  onOpenWindow,
}: OverviewViewProps) {
  const attention = jobs.filter((j) => ATTENTION_STATUSES.includes(j.status));
  const running = jobs.filter((j) => j.status === 'running' || j.status === 'queued');
  const completed = jobs.filter((j) => j.status === 'completed');
  const repoCount = new Set(jobs.map((j) => j.repo_url)).size;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="fc-metrics-grid">
        <MetricCard label="Audits recorded" value={String(jobs.length)} />
        <MetricCard label="Completed runs" value={String(completed.length)} />
        <MetricCard label="Needs attention" value={String(attention.length)} />
        <MetricCard label="Repositories audited" value={String(repoCount)} />
      </div>

      {running.length > 0 && (
        <section className="live-audit" aria-label="Active audits">
          <div className="sv-scanner-head">
            <div>
              <div className="live-audit-eyebrow">Active scan</div>
              <div className="panel-title">{repoLabel(running[0].repo_url)}</div>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <StatusPill status={running[0].status} />
              <button
                type="button"
                className="fc-btn fc-btn-secondary fc-btn-sm"
                onClick={() => onInspect(running[0])}
              >
                Inspect live
              </button>
            </div>
          </div>
        </section>
      )}

      <div className="fc-overview-grid">
        <section className="panel" aria-labelledby="recent-audits-title">
          <div className="panel-head">
            <h2 id="recent-audits-title" className="panel-title">Recent audits</h2>
            <button
              type="button"
              className="fc-btn fc-btn-secondary fc-btn-sm"
              onClick={() => onOpenWindow('audits')}
            >
              View all
            </button>
          </div>

          <PanelState state={loadState} error={error} onRetry={onRetry} rows={4}>
            {jobs.length === 0 ? (
              <EmptyState
                title="No audits yet"
                body="Start your first repository audit to inspect deterministic findings and SARIF exports."
                action={
                  <button type="button" className="fc-btn fc-btn-primary" onClick={onNewAudit}>
                    <Plus size={14} aria-hidden="true" />
                    Start an audit
                  </button>
                }
              />
            ) : (
              <AuditTable
                jobs={jobs.slice(0, 8)}
                onSelectJob={(jobId) => {
                  const found = jobs.find((j) => j.id === jobId);
                  if (found) onInspect(found);
                }}
                onStartAudit={() => onNewAudit()}
              />
            )}
          </PanelState>
        </section>

        <aside className="fc-side-stack">
          <section className="panel" aria-labelledby="needs-attention-title">
            <div className="panel-head">
              <h2 id="needs-attention-title" className="panel-title">Needs attention</h2>
            </div>
            {attention.length === 0 ? (
              <p className="fc-calm-note">No failed, cancelled, partial, or engine-missing audits.</p>
            ) : (
              <ul className="fc-attention-list">
                {attention.slice(0, 5).map((j) => (
                  <li key={j.id}>
                    <button type="button" className="fc-attention-item" onClick={() => onInspect(j)}>
                      <span>{repoLabel(j.repo_url)}</span>
                      <StatusPill status={j.status} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel" aria-labelledby="how-it-works-title">
            <div className="panel-head">
              <h2 id="how-it-works-title" className="panel-title">How an audit works</h2>
            </div>
            <ol className="fc-how-list">
              <li>Snapshots the exact repository commit in a bounded, read-only workspace.</li>
              <li>Runs deterministic Semgrep, Gitleaks, and OSV scanners with zero LLM detection.</li>
              <li>Builds a canonical report, correlation graph, and SARIF 2.1.0 export.</li>
            </ol>
          </section>
        </aside>
      </div>
    </div>
  );
}

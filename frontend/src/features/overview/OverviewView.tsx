import { useMemo } from 'react';
import { Plus, ShieldAlert, TrendingUp, PieChart } from 'lucide-react';
import type { JobResponse } from '../../api/types';
import { EmptyState, PanelState, StatusPill, repoLabel, type LoadState } from '../../dash';
import { AuditTable, MetricCard } from '../../dashboard';
import { AuditTrend } from './Charts';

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

  // Compute aggregate stats from real job data
  const avgScore = useMemo(() => {
    const scored = completed.filter((j) => j.security_score != null);
    if (scored.length === 0) return null;
    const sum = scored.reduce((acc, j) => acc + (j.security_score ?? 0), 0);
    return Math.round(sum / scored.length);
  }, [completed]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* KPI Metrics Strip */}
      <div className="fc-metrics-grid">
        <MetricCard 
          label="Audits recorded" 
          value={String(jobs.length)} 
          icon={<TrendingUp size={16} />}
        />
        <MetricCard 
          label="Completed runs" 
          value={String(completed.length)} 
          tone={completed.length > 0 ? 'health' : undefined}
        />
        <MetricCard 
          label="Needs attention" 
          value={String(attention.length)} 
          tone={attention.length > 0 ? 'crit' : undefined}
        />
        <MetricCard 
          label="Repositories audited" 
          value={String(repoCount)} 
        />
      </div>

      {/* Active Scan Section */}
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

      {/* Main Content Grid */}
      <div className="fc-overview-grid" data-tour="overview-charts">
        {/* Charts Section */}
        <section className="panel" aria-labelledby="charts-title">
          <div className="panel-head">
            <h2 id="charts-title" className="panel-title">
              <PieChart size={16} style={{ marginRight: 8, opacity: 0.6 }} />
              Audit Trends
            </h2>
          </div>
          
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
            <div>
              <h3 style={{ fontSize: 13, fontWeight: 600, color: 'var(--dash-text-2)', marginBottom: 8 }}>
                Score History
              </h3>
              <AuditTrend jobs={jobs} />
            </div>
            <div>
              <h3 style={{ fontSize: 13, fontWeight: 600, color: 'var(--dash-text-2)', marginBottom: 8 }}>
                Severity Distribution
              </h3>
              <div className="fc-chart-placeholder" style={{ 
                height: 180, 
                display: 'flex', 
                flexDirection: 'column',
                alignItems: 'center', 
                justifyContent: 'center',
                background: 'var(--dash-bg)',
                borderRadius: 8,
                border: '1px dashed var(--dash-border)',
                color: 'var(--dash-text-3)',
                fontSize: 12,
                textAlign: 'center',
                padding: 20,
              }}>
                <ShieldAlert size={24} style={{ marginBottom: 8, opacity: 0.4 }} />
                <p style={{ margin: 0 }}>Run an audit to see severity breakdown</p>
                <p style={{ margin: '4px 0 0', opacity: 0.6, fontSize: 11 }}>Charts populate from real findings</p>
              </div>
            </div>
          </div>
          
          {avgScore != null && (
            <div style={{ 
              marginTop: 16, 
              padding: '12px 16px', 
              background: 'var(--dash-elev)', 
              borderRadius: 8,
              display: 'flex',
              alignItems: 'center',
              gap: 12,
            }}>
              <span style={{ fontSize: 24, fontWeight: 700, color: avgScore >= 80 ? 'var(--dash-health)' : avgScore >= 60 ? 'var(--dash-warn)' : 'var(--dash-crit)' }}>
                {avgScore}
              </span>
              <span style={{ fontSize: 12, color: 'var(--dash-text-2)' }}>
                Average security score across {completed.length} completed audit{completed.length !== 1 ? 's' : ''}
              </span>
            </div>
          )}
        </section>

        {/* Sidebar */}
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

      {/* Recent Audits Table */}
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
    </div>
  );
}

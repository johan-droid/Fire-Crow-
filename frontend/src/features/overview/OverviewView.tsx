import { useEffect, useMemo, useState } from 'react';
import { Plus, ShieldAlert, TrendingUp, PieChart } from 'lucide-react';
import { api } from '../../api/client';
import type { FindingResponse, JobResponse } from '../../api/types';
import { EmptyState, PanelState, StatusPill, repoLabel, type LoadState } from '../../dash';
import { AuditTable, MetricCard } from '../../dashboard';
import { AuditTrend, SeverityBreakdown } from './Charts';

const ATTENTION_STATUSES = ['failed', 'cancelled', 'partial', 'engine_unavailable'];

type FindingsState = 'idle' | 'loading' | 'ready' | 'error';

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

  // Average of real 0–10 security scores (one decimal, no rounding to 0–100).
  const avgScore = useMemo(() => {
    const scored = completed.filter((j) => j.security_score != null);
    if (scored.length === 0) return null;
    const sum = scored.reduce((acc, j) => acc + (j.security_score ?? 0), 0);
    return sum / scored.length;
  }, [completed]);

  // Severity & reachability breakdown: fetched from the latest completed audit's
  // real persisted findings. Never invented.
  const latestCompleted = useMemo(() => {
    return [...completed].sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
    )[0] ?? null;
  }, [completed]);

  const [findings, setFindings] = useState<FindingResponse[]>([]);
  const [findingsState, setFindingsState] = useState<FindingsState>('idle');
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [findingsAttempt, setFindingsAttempt] = useState(0);

  useEffect(() => {
    if (!latestCompleted) {
      setFindings([]);
      setFindingsState('idle');
      setFindingsError(null);
      return;
    }
    let cancelled = false;
    setFindingsState('loading');
    setFindingsError(null);
    api.jobFindings(latestCompleted.id)
      .then((rows) => {
        if (cancelled) return;
        setFindings(rows);
        setFindingsState('ready');
      })
      .catch((err) => {
        if (cancelled) return;
        setFindings([]);
        setFindingsError(err instanceof Error ? err.message : 'Unable to load findings.');
        setFindingsState('error');
      });
    return () => { cancelled = true; };
  }, [latestCompleted, findingsAttempt]);

  return (
    <div className="fc-stack">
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
              <PieChart size={16} aria-hidden="true" />
              Audit trends
            </h2>
            {latestCompleted && (
              <span className="fc-muted-sm">
                Findings from latest completed audit · {repoLabel(latestCompleted.repo_url)}
              </span>
            )}
          </div>

          <div className="panel-body fc-panel-stack">
            <div className="fc-chart-grid">
              <div className="fc-chart-cell">
                <h3 className="fc-chart-title">Score history</h3>
                <AuditTrend jobs={jobs} />
              </div>
              <div className="fc-chart-cell">
                <h3 className="fc-chart-title">Severity &amp; reachability</h3>
                {findingsState === 'loading' ? (
                  <div className="fc-chart-empty" aria-busy="true">
                    <p>Loading findings…</p>
                  </div>
                ) : findingsState === 'error' ? (
                  <div className="fc-chart-empty">
                    <p>Unable to load findings</p>
                    <p className="fc-muted-sm">{findingsError}</p>
                    <button
                      type="button"
                      className="fc-btn fc-btn-secondary fc-btn-sm"
                      onClick={() => setFindingsAttempt((n) => n + 1)}
                    >
                      Retry
                    </button>
                  </div>
                ) : !latestCompleted ? (
                  <div className="fc-chart-empty">
                    <ShieldAlert size={24} aria-hidden="true" />
                    <p>Run an audit to see severity breakdown</p>
                    <p className="fc-muted-sm">Charts populate from real findings</p>
                  </div>
                ) : (
                  <SeverityBreakdown findings={findings} />
                )}
              </div>
            </div>

            {avgScore != null && (
              <div className="fc-score-summary">
                <span
                  className={
                    avgScore >= 8 ? 'fc-score-value is-health'
                      : avgScore >= 5 ? 'fc-score-value is-warn'
                      : 'fc-score-value is-crit'
                  }
                >
                  {avgScore.toFixed(1)}
                </span>
                <span className="fc-muted-sm">
                  Average security score (0–10) across {completed.length} completed audit{completed.length !== 1 ? 's' : ''}
                </span>
              </div>
            )}
          </div>
        </section>

        {/* Sidebar */}
        <aside className="fc-side-stack">
          <section className="panel" aria-labelledby="needs-attention-title">
            <div className="panel-head">
              <h2 id="needs-attention-title" className="panel-title">Needs attention</h2>
            </div>
            <div className="panel-body">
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
            </div>
          </section>

          <section className="panel" aria-labelledby="how-it-works-title">
            <div className="panel-head">
              <h2 id="how-it-works-title" className="panel-title">How an audit works</h2>
            </div>
            <div className="panel-body">
              <ol className="fc-how-list">
                <li>Snapshots the exact repository commit in a bounded, read-only workspace.</li>
                <li>Runs deterministic Semgrep, Gitleaks, and OSV scanners with zero LLM detection.</li>
                <li>Builds a canonical report, correlation graph, and SARIF 2.1.0 export.</li>
              </ol>
            </div>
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

        <div className="panel-body">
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
        </div>
      </section>
    </div>
  );
}

import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { Plus, ShieldAlert, TrendingUp } from 'lucide-react';
import { api } from '../../api/client';
import type { FindingResponse, JobResponse } from '../../api/types';
import { EmptyState, PanelState, StatusPill, repoLabel, type LoadState } from '../../dash';
import { AuditTable } from '../../dashboard';
import { PageLoader } from '../layout/PageLoader';
import type { FindingsTimePoint } from './Charts';

// Finding charts load only when persisted completed-audit data exists.
const FindingsOverTimeChart = lazy(() => import('./Charts').then((m) => ({ default: m.FindingsOverTimeChart })));
const SeverityDonut = lazy(() => import('./Charts').then((m) => ({ default: m.SeverityDonut })));

const CHART_FALLBACK = (
  <div className="fc-chart-empty fc-chart-loading" aria-busy="true">
    <PageLoader variant="compact" label="Loading chart…" />
  </div>
);

const ATTENTION_STATUSES = ['failed', 'cancelled', 'partial', 'engine_unavailable'];

type TelemetryState = 'idle' | 'loading' | 'ready' | 'error';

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
  const attention = useMemo(() => jobs.filter((j) => ATTENTION_STATUSES.includes(j.status)), [jobs]);
  const running = useMemo(() => jobs.filter((j) => j.status === 'running' || j.status === 'queued'), [jobs]);
  const completed = useMemo(() => jobs.filter((j) => j.status === 'completed'), [jobs]);
  const repoCount = useMemo(() => new Set(jobs.map((j) => j.repo_url)).size, [jobs]);

  // Bound fan-out so overview telemetry stays lightweight against free-tier APIs.
  const recentCompleted = useMemo(
    () =>
      completed
        .toSorted((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 8),
    [completed],
  );
  const latestCompleted = recentCompleted[0] ?? null;

  const [latestFindings, setLatestFindings] = useState<FindingResponse[]>([]);
  const [trendPoints, setTrendPoints] = useState<FindingsTimePoint[]>([]);
  const [telemetryState, setTelemetryState] = useState<TelemetryState>('idle');
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (recentCompleted.length === 0) {
      setLatestFindings([]);
      setTrendPoints([]);
      setTelemetryState('idle');
      setTelemetryError(null);
      return;
    }
    let cancelled = false;
    setTelemetryState('loading');
    setTelemetryError(null);

    const findingsPromise = Promise.all(recentCompleted.map(async (j) => ({
      job: j,
      rows: await api.jobFindings(j.id),
    })));

    findingsPromise
      .then((findingsByJob) => {
        if (cancelled) return;
        const latest = findingsByJob[0]?.rows ?? [];
        setLatestFindings(latest);

        const points = findingsByJob
          .toSorted((a, b) => new Date(a.job.created_at).getTime() - new Date(b.job.created_at).getTime())
          .map(({ job, rows }) => {
            let critical = 0;
            let high = 0;
            let medium = 0;
            let low = 0;
            for (const f of rows) {
              const s = (f.severity || '').toLowerCase();
              if (s === 'critical') critical++;
              else if (s === 'high') high++;
              else if (s === 'medium') medium++;
              else if (s === 'low') low++;
            }
            return {
              date: new Date(job.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
              critical,
              high,
              medium,
              low,
            };
          });
        setTrendPoints(points);
        setTelemetryState('ready');
      })
      .catch((err) => {
        if (cancelled) return;
        setLatestFindings([]);
        setTrendPoints([]);
        setTelemetryError(err instanceof Error ? err.message : 'Unable to load scan telemetry.');
        setTelemetryState('error');
      });

    return () => {
      cancelled = true;
    };
  }, [recentCompleted, attempt]);

  const criticalCount =
    telemetryState === 'ready'
      ? latestFindings.filter((f) => (f.severity || '').toLowerCase() === 'critical').length
      : null;
  const highCount =
    telemetryState === 'ready'
      ? latestFindings.filter((f) => (f.severity || '').toLowerCase() === 'high').length
      : null;
  const hasStaleJobs = loadState === 'error' && jobs.length > 0;
  const showJobSummary = loadState === 'ready' || hasStaleJobs;
  const recentScansState = hasStaleJobs ? 'ready' : loadState;

  return (
    <div className="fc-stack">
      {hasStaleJobs && (
        <div className="fc-calm-note" role="status">
          The latest refresh failed. Showing the last loaded audit history.
          {error && <span> {error}</span>}
          <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onRetry}>
            Retry
          </button>
        </div>
      )}

      {showJobSummary && (
        <dl className="fc-overview-summary" aria-label={hasStaleJobs ? 'Last loaded audit summary' : 'Audit summary'}>
          <div><dt>Scans loaded</dt><dd>{jobs.length}</dd></div>
          <div><dt>Completed</dt><dd>{completed.length}</dd></div>
          <div><dt>In progress</dt><dd>{running.length}</dd></div>
          <div><dt>Repositories with scans</dt><dd>{repoCount}</dd></div>
          <div><dt>Critical findings · latest complete</dt><dd>{criticalCount !== null ? criticalCount : '—'}</dd></div>
          <div><dt>High findings · latest complete</dt><dd>{highCount !== null ? highCount : '—'}</dd></div>
        </dl>
      )}

      {/* Active Scan Banner */}
      {running.length > 0 && (
        <section className="live-audit" aria-label="Active audits">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">Active scans</h2>
              <p className="fc-muted-sm">{running.length} queued or running</p>
            </div>
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={() => onOpenWindow('audits')}>
              View all
            </button>
          </div>
          <ul className="fc-active-scan-list">
            {running.slice(0, 6).map((job) => (
              <li key={job.id}>
                <div className="fc-active-scan-identity">
                  <span>{repoLabel(job.repo_url)}</span>
                  <span className="fc-muted-sm fc-mono">{job.repo_branch}</span>
                </div>
                <StatusPill status={job.status} />
                <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={() => onInspect(job)}>
                  Inspect
                </button>
              </li>
            ))}
          </ul>
          {running.length > 6 && <p className="fc-muted-sm">{running.length - 6} more active scans. Open Scans to see the full list.</p>}
        </section>
      )}

      {/* Findings history stays concise; scan-level execution details live in the audit inspector. */}
      <div className="fc-overview-grid" data-tour="overview-charts">
        <section className="panel" aria-labelledby="findings-history-title">
          <div className="panel-head">
            <div>
              <h2 id="findings-history-title" className="panel-title">
                <TrendingUp size={15} aria-hidden="true" />
                Finding history
              </h2>
              {latestCompleted && (
                <p className="fc-muted-sm" style={{ margin: '2px 0 0' }}>
                  Persisted findings from the last {recentCompleted.length} completed scan{recentCompleted.length === 1 ? '' : 's'}
                </p>
              )}
            </div>
          </div>

          <div className="panel-body fc-panel-stack">
            {!showJobSummary ? (
              <PanelState state={loadState} error={error} onRetry={onRetry} rows={2}>
                <span />
              </PanelState>
            ) : telemetryState === 'error' ? (
              <div className="fc-chart-empty" role="alert">
                <ShieldAlert size={20} aria-hidden="true" />
                <p>Unable to load scan telemetry</p>
                <p className="fc-muted-sm">{telemetryError}</p>
                <button
                  type="button"
                  className="fc-btn fc-btn-secondary fc-btn-sm"
                  style={{ marginTop: 10 }}
                  onClick={() => setAttempt((n) => n + 1)}
                >
                  Retry
                </button>
              </div>
            ) : (
              <div className="fc-chart-grid-2x2">
                <div className="fc-chart-cell">
                  <h3 className="fc-chart-title">Findings over time</h3>
                  <p className="fc-chart-sub">Finding counts by severity for each completed scan</p>
                  {telemetryState === 'loading' ? (
                    <div className="fc-chart-empty fc-chart-loading" aria-busy="true"><PageLoader variant="compact" label="Loading history…" /></div>
                  ) : (
                    <Suspense fallback={CHART_FALLBACK}><FindingsOverTimeChart points={trendPoints} /></Suspense>
                  )}
                </div>

                <div className="fc-chart-cell">
                  <h3 className="fc-chart-title">Severity distribution</h3>
                  <p className="fc-chart-sub">
                    {latestCompleted
                      ? `Latest completed scan · ${repoLabel(latestCompleted.repo_url)}`
                      : 'Counts and percentages from persisted findings'}
                  </p>
                  {telemetryState === 'loading' ? (
                    <div className="fc-chart-empty fc-chart-loading" aria-busy="true"><PageLoader variant="compact" label="Loading findings…" /></div>
                  ) : (
                    <Suspense fallback={CHART_FALLBACK}><SeverityDonut findings={latestFindings} /></Suspense>
                  )}
                </div>

              </div>
            )}
          </div>
        </section>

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
                  {attention.slice(0, 6).map((j) => (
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

        </aside>
      </div>

      {/* Recent Audits Table */}
      <section className="panel" aria-labelledby="recent-audits-title">
        <div className="panel-head">
          <h2 id="recent-audits-title" className="panel-title">Recent scans</h2>
          <button
            type="button"
            className="fc-btn fc-btn-secondary fc-btn-sm"
            onClick={() => onOpenWindow('audits')}
          >
            View all
          </button>
        </div>

        <div className="panel-body">
          <PanelState state={recentScansState} error={error} onRetry={onRetry} rows={4}>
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

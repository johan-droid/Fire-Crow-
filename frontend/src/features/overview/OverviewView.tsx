import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { Plus, ShieldAlert, TrendingUp, Activity, AlertOctagon, CheckCircle2, FolderGit2 } from 'lucide-react';
import { api } from '../../api/client';
import type { FindingResponse, JobResponse, ScannerProgress } from '../../api/types';
import { EmptyState, PanelState, StatusPill, repoLabel, type LoadState } from '../../dash';
import { AuditTable, MetricCard } from '../../dashboard';
import { PageLoader } from '../layout/PageLoader';
import type { FindingsTimePoint } from './Charts';

// Charts carry Recharts (~300 kB). Load them on demand so metrics paint first.
const AuditTrend = lazy(() => import('./Charts').then((m) => ({ default: m.AuditTrend })));
const FindingsOverTimeChart = lazy(() => import('./Charts').then((m) => ({ default: m.FindingsOverTimeChart })));
const ScannerExecutionChart = lazy(() => import('./Charts').then((m) => ({ default: m.ScannerExecutionChart })));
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
  const failed = useMemo(() => jobs.filter((j) => j.status === 'failed'), [jobs]);
  const repoCount = useMemo(() => new Set(jobs.map((j) => j.repo_url)).size, [jobs]);

  const avgScore = useMemo(() => {
    const scored = completed.filter((j) => j.security_score != null);
    if (scored.length === 0) return null;
    const sum = scored.reduce((acc, j) => acc + (j.security_score ?? 0), 0);
    return sum / scored.length;
  }, [completed]);

  // Bound fan-out so overview telemetry stays lightweight against free-tier APIs.
  const recentCompleted = useMemo(
    () =>
      completed
        .toSorted((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 8),
    [completed],
  );
  const latestCompleted = recentCompleted[0] ?? null;

  const recentTerminalForScanners = useMemo(
    () =>
      jobs
        .filter((j) => ['completed', 'failed', 'partial', 'engine_unavailable', 'cancelled'].includes(j.status))
        .toSorted((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 8),
    [jobs],
  );

  const [latestFindings, setLatestFindings] = useState<FindingResponse[]>([]);
  const [trendPoints, setTrendPoints] = useState<FindingsTimePoint[]>([]);
  const [scannerRows, setScannerRows] = useState<ScannerProgress[]>([]);
  const [telemetryState, setTelemetryState] = useState<TelemetryState>('idle');
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (recentCompleted.length === 0 && recentTerminalForScanners.length === 0) {
      setLatestFindings([]);
      setTrendPoints([]);
      setScannerRows([]);
      setTelemetryState('idle');
      setTelemetryError(null);
      return;
    }
    let cancelled = false;
    setTelemetryState('loading');
    setTelemetryError(null);

    const findingsPromise = Promise.all(
      recentCompleted.map(async (j) => {
        const rows = await api.jobFindings(j.id);
        return { job: j, rows };
      }),
    );
    const scannerPromise = Promise.all(
      recentTerminalForScanners.map(async (j) => {
        const p = await api.jobProgress(j.id).catch(() => null);
        return p?.scanners ?? [];
      }),
    );

    Promise.all([findingsPromise, scannerPromise])
      .then(([findingsByJob, scannerLists]) => {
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
        setScannerRows(scannerLists.flat());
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
  }, [recentCompleted, recentTerminalForScanners, attempt]);

  const criticalCount =
    telemetryState === 'ready'
      ? latestFindings.filter((f) => (f.severity || '').toLowerCase() === 'critical').length
      : null;
  const highCount =
    telemetryState === 'ready'
      ? latestFindings.filter((f) => (f.severity || '').toLowerCase() === 'high').length
      : null;

  return (
    <div className="fc-stack">
      {/* Compact 6-metric connected KPI band — strictly real backend values */}
      <div className="fc-metrics-grid is-six">
        <MetricCard label="Total scans" value={String(jobs.length)} icon={<Activity size={14} />} />
        <MetricCard
          label="Completed"
          value={String(completed.length)}
          tone={completed.length > 0 ? 'health' : undefined}
          icon={<CheckCircle2 size={14} />}
        />
        <MetricCard
          label="Failed"
          value={String(failed.length)}
          tone={failed.length > 0 ? 'crit' : undefined}
          icon={<AlertOctagon size={14} />}
        />
        <MetricCard
          label="Critical findings"
          value={criticalCount !== null ? String(criticalCount) : '—'}
          tone={criticalCount && criticalCount > 0 ? 'crit' : undefined}
          hint={latestCompleted ? 'Latest completed' : 'No completed scan'}
        />
        <MetricCard
          label="High findings"
          value={highCount !== null ? String(highCount) : '—'}
          tone={highCount && highCount > 0 ? 'accent' : undefined}
          hint={latestCompleted ? 'Latest completed' : 'No completed scan'}
        />
        <MetricCard
          label="Repositories"
          value={String(repoCount)}
          icon={<FolderGit2 size={14} />}
        />
      </div>

      {/* Active Scan Banner */}
      {running.length > 0 && (
        <section className="live-audit" aria-label="Active audits">
          <div className="sv-scanner-head">
            <div>
              <div className="live-audit-eyebrow">Active scan</div>
              <div className="panel-title">{repoLabel(running[0].repo_url)}</div>
              <div className="fc-muted-sm fc-mono">{running[0].repo_branch}</div>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <StatusPill status={running[0].status} />
              <button
                type="button"
                className="fc-btn fc-btn-primary fc-btn-sm"
                onClick={() => onInspect(running[0])}
              >
                Inspect live
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Main Grid: 2x2 Security Telemetry + Attention / Workflow Rail */}
      <div className="fc-overview-grid" data-tour="overview-charts">
        <section className="panel" aria-labelledby="charts-title">
          <div className="panel-head">
            <div>
              <h2 id="charts-title" className="panel-title">
                <TrendingUp size={15} aria-hidden="true" />
                Security posture
              </h2>
              {latestCompleted && (
                <p className="fc-muted-sm" style={{ margin: '2px 0 0' }}>
                  Real telemetry from last {recentCompleted.length} completed scan{recentCompleted.length === 1 ? '' : 's'}
                </p>
              )}
            </div>
            {avgScore != null && (
              <div className="fc-score-summary" style={{ margin: 0 }}>
                <span
                  className={
                    avgScore >= 8 ? 'fc-score-value is-health'
                      : avgScore >= 5 ? 'fc-score-value is-warn'
                      : 'fc-score-value is-crit'
                  }
                >
                  {avgScore.toFixed(1)}
                </span>
                <span className="fc-muted-sm">avg score (0–10)</span>
              </div>
            )}
          </div>

          <div className="panel-body fc-panel-stack">
            {telemetryState === 'error' ? (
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
                  <p className="fc-chart-sub">Critical, high, medium, and low across recent completed scans</p>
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

                <div className="fc-chart-cell">
                  <h3 className="fc-chart-title">Scanner execution overview</h3>
                  <p className="fc-chart-sub">Actual outcomes across recent terminal scans</p>
                  {telemetryState === 'loading' ? (
                    <div className="fc-chart-empty fc-chart-loading" aria-busy="true"><PageLoader variant="compact" label="Loading scanner runs…" /></div>
                  ) : (
                    <Suspense fallback={CHART_FALLBACK}><ScannerExecutionChart rows={scannerRows} /></Suspense>
                  )}
                </div>

                <div className="fc-chart-cell">
                  <h3 className="fc-chart-title">Score history</h3>
                  <p className="fc-chart-sub">Completed audits with full coverage (0–10 scale)</p>
                  <Suspense fallback={CHART_FALLBACK}><AuditTrend jobs={jobs} /></Suspense>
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

          <section className="panel" aria-labelledby="how-it-works-title">
            <div className="panel-head">
              <h2 id="how-it-works-title" className="panel-title">How an audit works</h2>
            </div>
            <div className="panel-body">
              <ol className="fc-how-list">
                <li>Snapshots the exact repository commit in a bounded, read-only workspace.</li>
                <li>Runs deterministic Gitleaks, Semgrep, OSV-Scanner, and CI/CD analysis with zero LLM detection.</li>
                <li>Builds a canonical report, correlation graph, and SARIF 2.1.0 export.</li>
              </ol>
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

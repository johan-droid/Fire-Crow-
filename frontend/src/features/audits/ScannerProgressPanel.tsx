import type { AuditProgress, ScannerProgress } from '../../api/types';
import { fmtUtc } from '../../dash';

interface ScannerProgressPanelProps {
  scanners: ScannerProgress[];
  progress: AuditProgress | null;
  transport?: 'sse' | 'polling' | 'idle';
  streamError?: string | null;
}

const STAGE_LABELS: Record<string, string> = {
  queued: 'Queued',
  preparing_repository: 'Preparing repository',
  checking_availability: 'Checking scanner availability',
  discovering_files: 'Discovering files',
  executing_scanner: 'Executing scanner',
  parsing_results: 'Parsing results',
  validating_findings: 'Validating findings',
  persisting_results: 'Persisting results',
  completed: 'Completed',
};

const STATUS_LABELS: Record<string, string> = {
  pending: 'Pending',
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  timed_out: 'Timed out',
  cancelled: 'Cancelled',
  unavailable: 'Unavailable',
  skipped: 'Skipped (not applicable)',
};

function statusLabel(status: string): string {
  return STATUS_LABELS[status] ?? status.replace(/_/g, ' ');
}

function stageLabel(stage: string): string {
  return STAGE_LABELS[stage] ?? stage.replace(/_/g, ' ');
}

function formatDuration(durationMs: number | null): string {
  if (durationMs === null || durationMs === undefined) return '—';
  if (durationMs < 1000) return `${durationMs} ms`;
  const seconds = durationMs / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const minutes = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${minutes}m ${rem}s`;
}

function scannerChipClass(status: string): string {
  switch (status) {
    case 'completed':
      return 'is-completed';
    case 'failed':
      return 'is-failed';
    case 'timed_out':
      return 'is-timed_out';
    case 'cancelled':
      return 'is-cancelled';
    case 'unavailable':
      return 'is-unavailable';
    case 'skipped':
      return 'is-skipped';
    case 'running':
      return 'is-running';
    case 'queued':
      return 'is-queued';
    case 'pending':
      return 'is-pending';
    default:
      return 'is-partial';
  }
}

/**
 * Truthful scanner execution progress: every value here comes from persisted
 * backend scanner_executions rows. Running external tools show an honest
 * indeterminate indicator, never a fabricated percentage; 100% is shown only
 * when the backend reports the audit attempt terminal.
 */
export function ScannerProgressPanel({
  scanners,
  progress,
  transport = 'idle',
  streamError,
}: ScannerProgressPanelProps) {
  const auditStatus = (progress?.audit_status ?? 'queued').toLowerCase();
  const terminal = Boolean(progress?.terminal);
  const backendPercent = typeof progress?.progress_percent === 'number' ? progress.progress_percent : null;
  const indeterminate = Boolean(progress?.indeterminate);
  const displayPercent =
    backendPercent === null
      ? null
      : terminal
        ? Math.min(100, Math.max(0, Math.round(backendPercent)))
        : Math.min(99, Math.max(0, Math.round(backendPercent)));
  const coverage = progress?.coverage ?? null;
  const partialCoverage = Boolean(coverage?.partial);
  const hasUnavailable = (coverage?.unavailable ?? 0) > 0;
  const hasFailed = (coverage?.failed ?? 0) > 0;

  const unavailableNames = scanners
    .filter((s) => s.status === 'unavailable' || s.status === 'skipped')
    .map((s) => `${s.scanner_name} (${statusLabel(s.status)})`);

  return (
    <section
      className="sv-progress-panel"
      aria-labelledby="scanner-progress-heading"
      data-testid="scanner-progress-panel"
      style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
    >
      <div className="sv-scanner-head" style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
        <h3 id="scanner-progress-heading" className="panel-title" style={{ margin: 0 }}>
          Scanner agents &amp; progress
        </h3>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {transport !== 'idle' && (
            <span className={`sv-status-chip ${transport === 'sse' ? 'is-running' : 'is-partial'}`}>
              {transport === 'sse' ? 'Live SSE' : 'Polling fallback'}
            </span>
          )}
          <span className="fc-muted-sm">Audit: {auditStatus.replace(/_/g, ' ')}</span>
        </div>
      </div>

      {streamError && (
        <div className="fc-calm-note" role="status">
          Stream notice: {streamError}
        </div>
      )}

      {/* Overall backend-owned progress */}
      <div
        role="progressbar"
        aria-label="Overall audit progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={!indeterminate && displayPercent !== null ? displayPercent : undefined}
        aria-valuetext={
          indeterminate || displayPercent === null
            ? 'In progress, indeterminate'
            : `${displayPercent} percent`
        }
        style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 8 }}>
          <span className="fc-muted-sm">
            {terminal
              ? `Audit finished: ${auditStatus.replace(/_/g, ' ')}`
              : 'Backend execution progress'}
          </span>
          <strong className="fc-mono" data-testid="overall-progress-value">
            {indeterminate || displayPercent === null
              ? 'In progress'
              : `${displayPercent}%`}
          </strong>
        </div>
        <div className="progress-track sv-progress-track" style={{ height: 10, borderRadius: 999, overflow: 'hidden' }}>
          {indeterminate || displayPercent === null ? (
            <div className="sv-progress-indeterminate" aria-hidden="true" />
          ) : (
            <div
              className="sv-progress-fill"
              style={{ width: `${displayPercent}%`, height: '100%' }}
              aria-hidden="true"
            />
          )}
        </div>
        {!terminal && displayPercent !== null && displayPercent >= 99 && (
          <span className="fc-muted-sm">
            Final validation and report persistence are still running; completion is reported only after a
            validated terminal state.
          </span>
        )}
      </div>

      {/* Coverage warnings: partial coverage stays visibly partial */}
      {partialCoverage && (
        <div className="fc-calm-note" role="status" data-testid="coverage-warning">
          <strong>Partial coverage.</strong> One or more scanner agents did not complete
          {hasFailed ? ` (${coverage?.failed ?? 0} failed)` : ''}
          {hasUnavailable ? ` (${coverage?.unavailable ?? 0} unavailable)` : ''}.
          The audit is not a clean bill of health for the unchecked categories.
          {unavailableNames.length > 0 && (
            <div className="fc-muted-sm" style={{ marginTop: 4 }}>
              Not completed: {unavailableNames.join(', ')}
            </div>
          )}
        </div>
      )}

      {scanners.length === 0 ? (
        <div className="fc-calm-note">
          No scanner execution records yet. Each scanner is recorded durably when the audit starts its scan
          phase.
        </div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="sv-scanner-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <caption className="fc-muted-sm" style={{ textAlign: 'left', paddingBottom: 6 }}>
              Per-scanner execution status, stage, duration, and findings reported by the backend.
            </caption>
            <thead>
              <tr>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Scanner</th>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Status</th>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Stage / progress</th>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Started</th>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Duration</th>
                <th scope="col" style={{ textAlign: 'left', padding: '6px 8px' }}>Findings</th>
              </tr>
            </thead>
            <tbody>
              {scanners.map((scanner) => {
                const status = (scanner.status || 'pending').toLowerCase();
                const isRunning = status === 'running';
                const chipClass = scannerChipClass(status);
                return (
                  <tr
                    key={scanner.scanner_execution_id || scanner.scanner_name}
                    data-testid={`scanner-row-${scanner.scanner_name}`}
                    style={{ borderTop: '1px solid var(--dash-border-soft)', verticalAlign: 'top' }}
                  >
                    <td style={{ padding: '8px' }}>
                      <div className="sv-scanner-name" style={{ fontWeight: 600 }}>
                        {scanner.scanner_name}
                      </div>
                      <div className="fc-muted-sm fc-mono">
                        {scanner.scanner_version || 'version n/a'}
                        {scanner.execution_mode ? ` · ${scanner.execution_mode}` : ''}
                      </div>
                    </td>
                    <td style={{ padding: '8px' }}>
                      <span className={`sv-status-chip ${chipClass}`}>{statusLabel(status)}</span>
                    </td>
                    <td style={{ padding: '8px', minWidth: 190 }}>
                      <div className="fc-muted-sm">{stageLabel(scanner.progress_stage || 'queued')}</div>
                      {isRunning && scanner.indeterminate ? (
                        <div
                          className="sv-progress-track"
                          role="progressbar"
                          aria-label={`${scanner.scanner_name} progress`}
                          aria-valuetext="Indeterminate: scanner is running"
                          style={{ height: 6, marginTop: 6, borderRadius: 999, overflow: 'hidden' }}
                        >
                          <div className="sv-progress-indeterminate" aria-hidden="true" />
                        </div>
                      ) : scanner.progress_percent !== null && scanner.progress_percent !== undefined ? (
                        <div
                          className="sv-progress-track"
                          role="progressbar"
                          aria-label={`${scanner.scanner_name} progress`}
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-valuenow={Math.round(scanner.progress_percent)}
                          style={{ height: 6, marginTop: 6, borderRadius: 999, overflow: 'hidden' }}
                        >
                          <div
                            className="sv-progress-fill"
                            style={{ width: `${Math.min(100, Math.max(0, scanner.progress_percent))}%`, height: '100%' }}
                            aria-hidden="true"
                          />
                        </div>
                      ) : null}
                      {(scanner.error_message || scanner.error_code) && (
                        <div className="fc-muted-sm" style={{ marginTop: 4 }} role="note">
                          {scanner.error_code ? `${scanner.error_code}: ` : ''}
                          {scanner.error_message}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-muted-sm">
                      {scanner.started_at ? fmtUtc(scanner.started_at) : '—'}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-mono">
                      {formatDuration(scanner.duration_ms)}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-mono">
                      {scanner.finding_count === null || scanner.finding_count === undefined
                        ? '—'
                        : scanner.finding_count}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {coverage && (
        <div className="sv-graph-stats" data-testid="coverage-summary">
          <div className="sv-graph-stat">
            <strong>Applicable:</strong> {coverage.applicable}
          </div>
          <div className="sv-graph-stat">
            <strong>Completed:</strong> {coverage.completed}
          </div>
          <div className="sv-graph-stat">
            <strong>Failed:</strong> {coverage.failed}
          </div>
          <div className="sv-graph-stat">
            <strong>Unavailable:</strong> {coverage.unavailable}
          </div>
          <div className="sv-graph-stat">
            <strong>Skipped:</strong> {coverage.skipped}
          </div>
        </div>
      )}
    </section>
  );
}

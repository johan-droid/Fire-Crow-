import { useEffect, useState } from 'react';
import type { AuditProgress, ScannerProgress } from '../../api/types';
import { fmtUtc } from '../../dash';
import { presentExecutionStatus, scannerLabel, scannerStageLabel } from './scannerPresentation';

interface ScannerProgressPanelProps {
  scanners: ScannerProgress[];
  progress: AuditProgress | null;
  auditStartedAt?: string | null;
  auditFinishedAt?: string | null;
  transport?: 'sse' | 'connecting' | 'reconnecting' | 'polling' | 'idle';
  streamError?: string | null;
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

/**
 * Truthful scanner execution progress: every value here comes from persisted
 * backend scanner_executions rows. Running external tools show an honest
 * indeterminate indicator, never a fabricated percentage; 100% is shown only
 * when the backend reports the audit attempt terminal.
 */
export function ScannerProgressPanel({
  scanners,
  progress,
  auditStartedAt = null,
  auditFinishedAt = null,
  transport = 'idle',
  streamError,
}: ScannerProgressPanelProps) {
  const auditStatus = progress?.audit_status.toLowerCase() ?? null;
  const terminal = Boolean(progress?.terminal);
  const backendPercent = typeof progress?.progress_percent === 'number' ? progress.progress_percent : null;
  const indeterminate = Boolean(progress?.indeterminate);
  const displayPercent =
    backendPercent === null
      ? null
      : Math.min(100, Math.max(0, Math.round(backendPercent)));
  const coverage = progress?.coverage ?? null;
  const partialCoverage = Boolean(coverage?.partial);
  const hasUnavailable = (coverage?.unavailable ?? 0) > 0;
  const hasFailed = (coverage?.failed ?? 0) > 0;
  const timedOutCount = scanners.filter((scanner) => scanner.status === 'timed_out').length;
  const cancelledCount = scanners.filter((scanner) => scanner.status === 'cancelled').length;
  const failedCount = scanners.filter((scanner) => scanner.status === 'failed').length;
  const currentScanner = scanners.find((scanner) => scanner.status === 'running') ?? null;
  const queuedScanner = scanners.find((scanner) => scanner.status === 'queued') ?? null;
  const shouldRunElapsedTimer = Boolean((currentScanner || auditStartedAt) && !auditFinishedAt);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!shouldRunElapsedTimer) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [currentScanner?.scanner_execution_id, shouldRunElapsedTimer]);

  const unavailableNames = scanners
    .filter((s) => ['failed', 'timed_out', 'cancelled', 'unavailable', 'skipped'].includes(s.status))
    .map((s) => `${scannerLabel(s.scanner_name)} (${presentExecutionStatus(s.status, s.finding_count).label})`);
  const elapsedEnd = auditFinishedAt && Number.isFinite(Date.parse(auditFinishedAt))
    ? Date.parse(auditFinishedAt)
    : now;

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
            <span className={`sv-status-chip ${transport === 'sse' ? 'is-running' : transport === 'connecting' || transport === 'reconnecting' ? 'is-unknown' : 'is-partial'}`}>
              {transport === 'sse' ? 'Live SSE' : transport === 'connecting' ? 'Connecting to live updates' : transport === 'reconnecting' ? 'Reconnecting · data may be stale' : 'Polling fallback'}
            </span>
          )}
          <span className="fc-muted-sm">Audit: {auditStatus?.replace(/_/g, ' ') ?? 'status unavailable'}</span>
        </div>
      </div>

      {auditStartedAt && Number.isFinite(Date.parse(auditStartedAt)) && (
        <div className="fc-muted-sm" data-testid="audit-elapsed-time">
          Elapsed since attempt start: {formatDuration(Math.max(0, elapsedEnd - Date.parse(auditStartedAt)))}
        </div>
      )}

      {currentScanner ? (
        <div className="fc-calm-note" role="status" aria-live="polite">
          <strong>Current scanner:</strong> {scannerLabel(currentScanner.scanner_name)} ·{' '}
          {scannerStageLabel(currentScanner.progress_stage)}
        </div>
      ) : queuedScanner ? (
        <div className="fc-calm-note" role="status" aria-live="polite">
          <strong>Next scanner:</strong> {scannerLabel(queuedScanner.scanner_name)} · queued
        </div>
      ) : null}

      {currentScanner?.started_at && Number.isFinite(Date.parse(currentScanner.started_at)) && (
        <div className="fc-muted-sm" data-testid="scanner-elapsed-time">
          {scannerLabel(currentScanner.scanner_name)} elapsed: {formatDuration(currentScanner.duration_ms ?? Math.max(0, now - Date.parse(currentScanner.started_at)))}
        </div>
      )}

      {streamError && (
        <div className="fc-calm-note" role="status">
          Stream notice: {streamError}
        </div>
      )}

      {progress ? (
        <div
          role="progressbar"
          aria-label="Overall audit progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={!indeterminate && displayPercent !== null ? displayPercent : undefined}
          aria-valuetext={
            indeterminate
              ? 'Backend reports indeterminate progress while a scanner runs'
              : displayPercent === null
                ? 'Backend has not reported a percentage'
                : `${displayPercent} percent reported by backend`
          }
          style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 8 }}>
            <span className="fc-muted-sm">
              {terminal
                ? `Audit finished: ${auditStatus?.replace(/_/g, ' ') ?? 'unknown'}`
                : 'Backend execution progress'}
            </span>
            <strong className="fc-mono" data-testid="overall-progress-value">
              {indeterminate
                ? 'Indeterminate'
                : displayPercent === null
                  ? 'Not reported'
                  : `${displayPercent}%`}
            </strong>
          </div>
          <div className="progress-track sv-progress-track" style={{ height: 10, borderRadius: 999, overflow: 'hidden' }}>
            {indeterminate ? (
              <div className="sv-progress-indeterminate" aria-hidden="true" />
            ) : displayPercent !== null ? (
              <div
                className="sv-progress-fill"
                style={{ width: `${displayPercent}%`, height: '100%' }}
                aria-hidden="true"
              />
            ) : null}
          </div>
        </div>
      ) : (
        <div className="fc-calm-note" role="status">
          Backend progress data is not available yet. No percentage is inferred.
        </div>
      )}

      {/* Coverage warnings: partial coverage stays visibly partial */}
      {partialCoverage && (
        <div className="fc-calm-note" role="status" data-testid="coverage-warning">
          <strong>Partial coverage.</strong> One or more scanner agents did not complete
          {hasFailed ? ` (${coverage?.failed ?? 0} unsuccessful)` : ''}
          {failedCount > 0 ? `, ${failedCount} failed` : ''}
          {timedOutCount > 0 ? `, ${timedOutCount} timed out` : ''}
          {cancelledCount > 0 ? `, ${cancelledCount} cancelled` : ''}
          {hasUnavailable ? `, ${coverage?.unavailable ?? 0} unavailable` : ''}.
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
                const presentation = presentExecutionStatus(scanner.status, scanner.finding_count);
                const isRunning = scanner.status === 'running';
                const chipClass = `is-${presentation.tone}`;
                return (
                  <tr
                    key={scanner.scanner_execution_id || scanner.scanner_name}
                    data-testid={`scanner-row-${scanner.scanner_name}`}
                    style={{ borderTop: '1px solid var(--dash-border-soft)', verticalAlign: 'top' }}
                  >
                    <td style={{ padding: '8px' }}>
                      <div className="sv-scanner-name" style={{ fontWeight: 600 }}>
                        {scannerLabel(scanner.scanner_name)}
                      </div>
                      <div className="fc-muted-sm fc-mono">
                        {scanner.scanner_version || 'version n/a'}
                        {scanner.execution_mode ? ` · ${scanner.execution_mode}` : ''}
                      </div>
                    </td>
                    <td style={{ padding: '8px' }}>
                      <span className={`sv-status-chip ${chipClass}`}>{presentation.label}</span>
                    </td>
                    <td style={{ padding: '8px', minWidth: 190 }}>
                      <div className="fc-muted-sm">{scannerStageLabel(scanner.progress_stage || 'queued')}</div>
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
                          aria-valuenow={Math.min(100, Math.max(0, Math.round(scanner.progress_percent)))}
                          style={{ height: 6, marginTop: 6, borderRadius: 999, overflow: 'hidden' }}
                        >
                          <div
                            className="sv-progress-fill"
                            style={{ width: `${Math.min(100, Math.max(0, scanner.progress_percent))}%`, height: '100%' }}
                            aria-hidden="true"
                          />
                        </div>
                      ) : null}
                      {(scanner.error_message || scanner.error_code || presentation.detail) && (
                        <div className="fc-muted-sm" style={{ marginTop: 4 }} role="note">
                          {scanner.error_code ? `${scanner.error_code}: ` : ''}
                          {scanner.error_message || presentation.detail}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-muted-sm">
                      {scanner.started_at ? fmtUtc(scanner.started_at) : '—'}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-mono">
                      {formatDuration(
                        scanner.duration_ms ??
                          (isRunning && scanner.started_at && Number.isFinite(Date.parse(scanner.started_at))
                            ? Math.max(0, now - Date.parse(scanner.started_at))
                            : null),
                      )}
                    </td>
                    <td style={{ padding: '8px' }} className="fc-mono">
                      {scanner.finding_count === null || scanner.finding_count === undefined
                        ? 'not reported'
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
          <div className="sv-graph-stat">
            <strong>Running:</strong> {coverage.running}
          </div>
          <div className="sv-graph-stat">
            <strong>Queued:</strong> {coverage.queued}
          </div>
        </div>
      )}
    </section>
  );
}

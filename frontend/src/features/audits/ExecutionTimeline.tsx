import type { CanonicalAuditReport, CanonicalScannerRun, PhaseLedgerEntry } from '../../api/types';
import { fmtUtc } from '../../dash';

interface ExecutionTimelineProps {
  phases: PhaseLedgerEntry[];
  scannerRuns?: CanonicalScannerRun[];
  coverage?: CanonicalAuditReport['coverage'] | null;
  transport?: 'sse' | 'polling' | 'idle';
  streamError?: string | null;
}

function normalizeScannerStatus(status: CanonicalScannerRun['status']): string {
  if (typeof status === 'string') return status.toLowerCase();
  if (status && typeof status === 'object') {
    const keys = Object.keys(status);
    if (keys.length > 0) return keys[0].toLowerCase();
  }
  return 'unknown';
}

function statusLabel(raw: string): string {
  switch (raw) {
    case 'success_clean':
      return 'completed (clean)';
    case 'success_findings':
      return 'completed (findings)';
    case 'no_files_analyzed':
      return 'no files analyzed';
    default:
      return raw.replace(/_/g, ' ');
  }
}

export function ExecutionTimeline({
  phases,
  scannerRuns = [],
  coverage,
  transport = 'idle',
  streamError,
}: ExecutionTimelineProps) {
  return (
    <div className="sv-timeline" data-testid="execution-timeline">
      <div className="sv-scanner-head">
        <span className="panel-title">Scanner execution &amp; coverage</span>
        {transport !== 'idle' && (
          <span className={`sv-status-chip ${transport === 'sse' ? 'is-running' : 'is-partial'}`}>
            {transport === 'sse' ? 'Live SSE' : 'Polling fallback'}
          </span>
        )}
      </div>

      {streamError && (
        <div className="fc-calm-note" role="status">
          Stream notice: {streamError}
        </div>
      )}

      {coverage && (
        <div className="sv-graph-stats">
          <div className="sv-graph-stat">
            <strong>State:</strong>
            {coverage.state}
          </div>
          <div className="sv-graph-stat">
            <strong>Coverage:</strong>
            {coverage.complete ? 'complete' : 'incomplete'}
          </div>
          <div className="sv-graph-stat">
            <strong>Succeeded:</strong>
            {coverage.successful_scanners.length}
          </div>
          <div className="sv-graph-stat">
            <strong>Unsuccessful:</strong>
            {Object.keys(coverage.unsuccessful_scanners).length}
          </div>
        </div>
      )}

      {scannerRuns.length > 0 && (
        <div className="sv-scanner-grid">
          {scannerRuns.map((run) => {
            const st = normalizeScannerStatus(run.status);
            return (
              <div key={`${run.scanner}-${run.mode}`} className="sv-scanner-card">
                <div className="sv-scanner-head">
                  <span className="sv-scanner-name">{run.scanner}</span>
                  <span className={`sv-status-chip is-${st}`}>{statusLabel(st)}</span>
                </div>
                <div className="sv-scanner-meta">
                  <span>{run.version || 'n/a'}</span>
                  <span>mode: {run.mode}</span>
                  <span>
                    findings: {run.finding_count === null ? 'unknown' : run.finding_count}
                  </span>
                  <span>{run.coverage_known ? 'coverage known' : 'coverage unknown'}</span>
                </div>
                {run.detail && <div className="fc-muted-sm">{run.detail}</div>}
                {run.limitations.length > 0 && (
                  <div className="fc-muted-sm">
                    {run.limitations.join(' · ')}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {phases.length > 0 ? (
        <div className="sv-phase-list">
          {phases.map((p) => {
            const st = (p.status || 'unknown').toLowerCase();
            return (
              <div key={p.id} className="sv-phase-row">
                <span className="sv-scanner-name">{p.phase_name}</span>
                <span className={`sv-status-chip is-${st}`}>{st}</span>
                <span className="fc-muted-sm" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {p.error_message || p.mode || fmtUtc(p.started_at)}
                </span>
                <span className="fc-mono fc-muted-sm">
                  {p.duration_sec !== null && p.duration_sec !== undefined
                    ? `${p.duration_sec.toFixed(1)}s`
                    : '—'}
                </span>
              </div>
            );
          })}
        </div>
      ) : (
        scannerRuns.length === 0 && (
          <div className="fc-calm-note">No phase execution records recorded yet.</div>
        )
      )}
    </div>
  );
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw, X } from 'lucide-react';
import { api } from '../../api/client';
import { fromDetailFindings, fromReportFindings } from '../../api/explorer';
import type { ToastTone } from '../../api/toast';
import type {
  AuditProgress,
  ExecutionHistoryEntry,
  GraphNode,
  JobDetailResponse,
  JobResponse,
  PhaseLedgerEntry,
  ScannerProgress,
} from '../../api/types';
import { useAuditReport } from '../../hooks/useAuditReport';
import { useAuditStream } from '../../hooks/useAuditStream';
import { fmtUtc, repoLabel, StatusPill } from '../../dash';
import { ExecutionTimeline } from './ExecutionTimeline';
import { ReportExportBar } from './ReportExportBar';
import { AiSummaryPanel } from './AiSummaryPanel';
import { FindingsInspector } from '../findings/FindingsInspector';
import { AttackGraphView } from '../findings/AttackGraphView';
import { ScannerProgressPanel } from './ScannerProgressPanel';
import { presentAuditResult } from './scannerPresentation';

type InspectorTab = 'findings' | 'scanners' | 'timeline' | 'graph';

interface AuditInspectorModalProps {
  job: JobResponse | null;
  onClose: () => void;
  onMutated: () => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

export function AuditInspectorModal({ job, onClose, onMutated, onNotify }: AuditInspectorModalProps) {
  const [detail, setDetail] = useState<JobDetailResponse | null>(null);
  const [executions, setExecutions] = useState<ExecutionHistoryEntry[]>([]);
  const [phases, setPhases] = useState<PhaseLedgerEntry[]>([]);
  const [initialProgress, setInitialProgress] = useState<AuditProgress | null>(null);
  const [initialScanners, setInitialScanners] = useState<ScannerProgress[]>([]);
  const [selectedExecId, setSelectedExecId] = useState<string | null>(null);
  const [tab, setTab] = useState<InspectorTab>('findings');
  const [loading, setLoading] = useState(false);
  const [graphFocus, setGraphFocus] = useState<{ id: string; label: string } | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [detailWarnings, setDetailWarnings] = useState<string[]>([]);
  const [actionBusy, setActionBusy] = useState(false);
  const [emailBusy, setEmailBusy] = useState(false);
  const [reportReloadKey, setReportReloadKey] = useState(0);
  const lastOutsideFocusRef = useRef<HTMLElement | null>(null);

  // Escape-to-close, Tab focus trap, and focus restoration (a11y contract).
  useEffect(() => {
    if (!job) return;
    lastOutsideFocusRef.current = document.activeElement as HTMLElement | null;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== 'Tab') return;
      const dialog = document.querySelector<HTMLElement>('[role="dialog"][aria-modal="true"]');
      if (!dialog) return;
      const focusable = Array.from(
        dialog.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      lastOutsideFocusRef.current?.focus();
    };
  }, [job, onClose]);

  const isLive = Boolean(job && (job.status === 'queued' || job.status === 'running'));
  const stream = useAuditStream(job?.id ?? null, isLive, (terminalJob) => {
    if (terminalJob.id === job?.id) setReportReloadKey((version) => version + 1);
    onMutated();
  });
  const reportState = useAuditReport(job?.id ?? null, selectedExecId, onNotify, reportReloadKey);
  const currentJobId = job?.id ?? null;
  const initialJobStatus = job?.status ?? null;
  const onNotifyRef = useRef(onNotify);
  onNotifyRef.current = onNotify;
  const hasTerminalStreamUpdate = Boolean(
    stream.job &&
      stream.job.id === currentJobId &&
      ['completed', 'failed', 'cancelled', 'partial', 'engine_unavailable'].includes(stream.job.status),
  );

  useEffect(() => {
    if (!currentJobId || !hasTerminalStreamUpdate) return;
    const controller = new AbortController();
    let cancelled = false;
    api.jobExecutions(currentJobId, controller.signal)
      .then((history) => { if (!cancelled) setExecutions(history); })
      .catch(() => {
        if (!cancelled) {
          setDetailWarnings((warnings) => [
            ...warnings.filter((warning) => warning !== 'Attempt history may be stale because the terminal refresh failed.'),
            'Attempt history may be stale because the terminal refresh failed.',
          ]);
        }
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [currentJobId, hasTerminalStreamUpdate]);

  useEffect(() => {
    if (!currentJobId) {
      setDetail(null);
      setExecutions([]);
      setPhases([]);
      setInitialProgress(null);
      setInitialScanners([]);
      setSelectedExecId(null);
      setModalError(null);
      setDetailWarnings([]);
      return;
    }

    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);
    setModalError(null);
    setDetailWarnings([]);
    // Clear previous job's derived state synchronously so useAuditReport never
    // sends cross-job (jobB, execFromJobA) requests while the new job loads.
    setDetail(null);
    setExecutions([]);
    setPhases([]);
    setSelectedExecId(null);
    setInitialProgress(null);
    setInitialScanners([]);
    setTab(
      initialJobStatus === 'queued' || initialJobStatus === 'running' ? 'scanners' : 'findings',
    );
    setGraphFocus(null);

    Promise.allSettled([
      api.jobDetail(currentJobId, controller.signal),
      api.jobExecutions(currentJobId, controller.signal),
      api.jobPhases(currentJobId, controller.signal),
      api.jobProgress(currentJobId, controller.signal),
    ])
      .then(([detailResult, executionsResult, phasesResult, progressResult]) => {
        if (cancelled) return;
        if (detailResult.status === 'rejected') throw detailResult.reason;
        const d = detailResult.value;
        const execs = executionsResult.status === 'fulfilled' ? executionsResult.value : [];
        const phaseRows = phasesResult.status === 'fulfilled' ? phasesResult.value : [];
        const progressRow = progressResult.status === 'fulfilled' ? progressResult.value : null;
        const warnings: string[] = [];
        if (executionsResult.status === 'rejected') warnings.push('Attempt history could not be loaded.');
        if (phasesResult.status === 'rejected') warnings.push('Execution phases could not be loaded.');
        if (progressResult.status === 'rejected') warnings.push('Scanner progress could not be loaded.');
        setDetail(d);
        setExecutions(execs);
        setPhases(phaseRows);
        setInitialProgress(progressRow);
        setInitialScanners(progressRow?.scanners ?? []);
        setDetailWarnings(warnings);
        const latestExec =
          execs.length > 0
            ? execs[execs.length - 1].execution_id
            : d.execution_id ?? null;
        setSelectedExecId(latestExec);
      })
      .catch((err) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'Unable to load audit details.';
          setModalError(msg);
          onNotifyRef.current('error', msg);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
    // Depend only on job ID so parent object-reference refreshes do not reset tab/focus.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentJobId]);

  const effectiveJob = stream.job ?? detail?.job ?? job;
  const effectivePhases = stream.phases.length > 0 ? stream.phases : phases;
  const effectiveProgress = stream.progress ?? initialProgress;
  const effectiveScanners =
    stream.scanners.length > 0
      ? stream.scanners
      : effectiveProgress?.scanners ?? initialScanners;
  const latestExecId = executions.length > 0
    ? executions[executions.length - 1].execution_id
    : detail?.execution_id ?? null;
  const selectedExecution = executions.find((execution) => execution.execution_id === selectedExecId) ?? null;
  const isLatestSelected = selectedExecId !== null && selectedExecId === latestExecId;

  const explorerRows = useMemo(() => {
    if (reportState.report) {
      return fromReportFindings(reportState.report.findings, reportState.report.correlations);
    }
    if (detail?.findings && detail.execution_id === selectedExecId) return fromDetailFindings(detail.findings);
    return [];
  }, [reportState.report, detail, selectedExecId]);

  if (!job || !effectiveJob) return null;

  const selectedStatus = isLatestSelected ? effectiveJob.status : selectedExecution?.status ?? null;
  const resultPresentation = presentAuditResult(reportState.report, selectedStatus);
  const scannedRepository = reportState.report?.identity.repository_url ?? effectiveJob.repo_url;
  const scannedBranch = reportState.report?.identity.repo_branch ?? effectiveJob.repo_branch;
  const scannedCommit = reportState.report?.identity.snapshot_commit ?? selectedExecution?.commit_sha ?? null;

  const handleGraphNodeClick = (nodeId: string, node: GraphNode) => {
    const match = explorerRows.find(
      (r) =>
        r.key === nodeId ||
        r.fingerprint === nodeId ||
        nodeId.includes(r.key) ||
        r.key.includes(nodeId) ||
        r.title === node.label,
    );
    setGraphFocus(match ? { id: match.key, label: node.label } : { id: nodeId, label: node.label });
    if (match) setTab('findings');
  };

  const canRetry = ['failed', 'cancelled', 'partial', 'engine_unavailable'].includes(
    effectiveJob.status,
  );
  const canCancel = effectiveJob.status === 'queued' || effectiveJob.status === 'running';

  const handleCancel = async () => {
    setActionBusy(true);
    try {
      await api.cancelJob(effectiveJob.id);
      onNotify('success', 'Cancellation requested.');
      onMutated();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Cancel failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleRetry = async () => {
    setActionBusy(true);
    try {
      await api.retryJob(effectiveJob.id);
      onNotify('success', 'Retry queued as a new attempt.');
      onMutated();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Retry failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleEmail = async () => {
    if (!selectedExecId) return;
    setEmailBusy(true);
    try {
      const res = await api.emailReport(effectiveJob.id, selectedExecId);
      onNotify('success', res.status === 'already_sent' ? 'Report was already emailed.' : 'Report emailed.');
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Email delivery failed.');
    } finally {
      setEmailBusy(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="inspector-title"
      onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="modal" style={{ maxWidth: 980, width: '96vw' }}>
        <div className="modal-head">
          <div style={{ minWidth: 0 }}>
            <h2 id="inspector-title" className="modal-title" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span>{repoLabel(effectiveJob.repo_url)}</span>
              <StatusPill status={effectiveJob.status} />
            </h2>
            <p className="modal-sub fc-mono">
              branch: {effectiveJob.repo_branch}
              {effectiveJob.commit_sha ? ` · commit: ${effectiveJob.commit_sha.slice(0, 12)}` : ''}
              {` · started: ${fmtUtc(effectiveJob.created_at)}`}
            </p>
          </div>
          <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onClose} aria-label="Close inspector" autoFocus>
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body modal-body-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {modalError && <div className="error-box" role="alert">{modalError}</div>}
          {detailWarnings.length > 0 && (
            <div className="fc-calm-note" role="status">
              <strong>Some audit details could not be refreshed.</strong>
              <ul>{detailWarnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
            </div>
          )}
          {reportState.reportError && <div className="error-box" role="alert">{reportState.reportError}</div>}
          {reportState.narrativeError && <div className="error-box" role="alert">{reportState.narrativeError}</div>}
          <section className="fc-calm-note" aria-label="Selected audit result" data-testid="audit-result-summary">
            <strong>{resultPresentation.label}</strong> — {resultPresentation.detail}
            <div className="fc-muted-sm" style={{ marginTop: 6 }}>
              Repository: <span className="fc-mono">{scannedRepository}</span> · branch: <span className="fc-mono">{scannedBranch}</span>
              {scannedCommit ? <> · commit: <span className="fc-mono">{scannedCommit.slice(0, 12)}</span></> : ''}
              {selectedExecution ? ` · attempt #${selectedExecution.attempt_number}` : ''}
            </div>
          </section>

          <section className="fc-calm-note" aria-label="Report availability" data-testid="report-availability">
            <strong>Report availability</strong>
            <div className="fc-muted-sm" style={{ marginTop: 4 }}>
              Report record: {selectedExecution
                ? selectedExecution.has_report ? 'listed for this attempt' : 'no pre-existing report row'
                : 'attempt record unavailable'}
              {' · '}Report data: {reportState.reportState === 'loaded'
                ? 'retrieved from backend'
                : reportState.reportState === 'loading'
                  ? 'loading'
                  : reportState.reportState === 'absent'
                    ? 'not returned for this attempt'
                    : reportState.reportState === 'error'
                      ? 'request failed'
                      : 'not requested'}
              {' · '}Downloads: {reportState.reportState === 'loaded' ? 'available while backend requests succeed' : 'unavailable until report data loads'}
            </div>
            <div className="fc-muted-sm" style={{ marginTop: 4 }}>
              Backend storage durability and retention are not exposed here; no permanent download guarantee is implied.
            </div>
          </section>

          {/* Attempt history selector + Export controls */}
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <label className="fc-muted-sm" htmlFor="attempt-select">Attempt</label>
              <select
                id="attempt-select"
                className="form-input"
                style={{ width: 'auto', minWidth: 180 }}
                value={selectedExecId ?? ''}
                onChange={(e) => setSelectedExecId(e.target.value || null)}
                disabled={executions.length === 0}
              >
                {executions.length === 0 ? (
                  <option value="">No attempts yet</option>
                ) : (
                  executions.map((ex) => (
                    <option key={ex.execution_id} value={ex.execution_id}>
                      Attempt #{ex.attempt_number} · {ex.status} ({ex.finding_count})
                    </option>
                  ))
                )}
              </select>
            </div>

            <ReportExportBar
              disabled={!selectedExecId || reportState.reportState !== 'loaded'}
              downloading={reportState.downloading}
              onDownload={reportState.download}
              onEmail={selectedExecId ? handleEmail : undefined}
              emailBusy={emailBusy}
            />
          </div>

          {/* Section tabs */}
          <div className="fc-filter-tabs" role="tablist" aria-label="Audit inspector views">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'findings'}
              className={`fc-filter-tab ${tab === 'findings' ? 'active' : ''}`}
              onClick={() => setTab('findings')}
            >
              Findings ({explorerRows.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'scanners'}
              className={`fc-filter-tab ${tab === 'scanners' ? 'active' : ''}`}
              onClick={() => setTab('scanners')}
            >
              Scanners &amp; progress{effectiveProgress && !effectiveProgress.indeterminate ? ` (${Math.round(effectiveProgress.progress_percent)}%)` : ''}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'timeline'}
              className={`fc-filter-tab ${tab === 'timeline' ? 'active' : ''}`}
              onClick={() => setTab('timeline')}
            >
              Execution timeline
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'graph'}
              className={`fc-filter-tab ${tab === 'graph' ? 'active' : ''}`}
              onClick={() => setTab('graph')}
            >
              Attack graph ({reportState.graph?.edges.length ?? 0})
            </button>
          </div>

          {loading ? (
            <div className="state-skeleton" style={{ height: 120 }} />
          ) : tab === 'findings' ? (
            <FindingsInspector
              rows={explorerRows}
              sourceLabel={
                reportState.report
                  ? reportState.report.report_schema_version
                    ? `Canonical report v${reportState.report.report_schema_version}`
                    : 'Canonical report'
                  : 'Execution detail rows'
              }
              focusKey={tab === 'findings' ? graphFocus?.id ?? null : null}
              focusLabel={tab === 'findings' ? graphFocus?.label ?? null : null}
              onClearFocus={() => setGraphFocus(null)}
            />
          ) : tab === 'scanners' ? (
            isLatestSelected ? (
              <ScannerProgressPanel
                scanners={effectiveScanners}
                progress={effectiveProgress}
                auditStartedAt={selectedExecution?.started_at ?? effectiveJob.created_at}
                auditFinishedAt={selectedExecution?.finished_at ?? (isLatestSelected ? effectiveJob.finished_at : null)}
                transport={stream.transport}
                streamError={stream.streamError}
              />
            ) : reportState.report ? (
              <ExecutionTimeline
                phases={[]}
                scannerRuns={reportState.report.coverage.scanner_runs}
                coverage={reportState.report.coverage}
              />
            ) : (
              <div className="fc-calm-note" role="status">
                Historical scanner details are unavailable for this attempt. Current progress belongs to the latest attempt and is not shown here.
              </div>
            )
          ) : tab === 'timeline' ? (
            <ExecutionTimeline
              phases={isLatestSelected ? effectivePhases : []}
              scannerRuns={reportState.report?.coverage.scanner_runs ?? []}
              coverage={reportState.report?.coverage ?? null}
              transport={stream.transport}
              streamError={stream.streamError}
            />
          ) : (
            <AttackGraphView
              graph={reportState.graph}
              state={reportState.graphState}
              error={reportState.graphError}
              correlations={reportState.report?.correlations ?? []}
              selectedNodeId={tab === 'graph' ? graphFocus?.id ?? null : null}
              onNodeClick={handleGraphNodeClick}
            />
          )}

          {/* Optional AI summary — strictly separated from deterministic findings */}
          <AiSummaryPanel
            narrative={reportState.narrative}
            state={reportState.narrativeState}
            error={reportState.narrativeError}
            onGenerate={reportState.generateNarrative}
          />
        </div>

        <div className="modal-footer" style={{ justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', gap: 8 }}>
            {canCancel && (
              <button type="button" className="fc-btn fc-btn-secondary" disabled={actionBusy} onClick={handleCancel}>
                Cancel audit
              </button>
            )}
            {canRetry && (
              <button type="button" className="fc-btn fc-btn-primary" disabled={actionBusy} onClick={handleRetry}>
                <RefreshCw size={14} aria-hidden="true" />
                Retry as new attempt
              </button>
            )}
          </div>
          <button type="button" className="fc-btn fc-btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

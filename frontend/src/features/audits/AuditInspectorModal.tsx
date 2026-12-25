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
  const [actionBusy, setActionBusy] = useState(false);
  const [emailBusy, setEmailBusy] = useState(false);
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
  const stream = useAuditStream(job?.id ?? null, isLive, () => onMutated());
  const reportState = useAuditReport(job?.id ?? null, selectedExecId, onNotify);

  useEffect(() => {
    if (!job) {
      setDetail(null);
      setExecutions([]);
      setPhases([]);
      setInitialProgress(null);
      setInitialScanners([]);
      setSelectedExecId(null);
      setModalError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setModalError(null);
    setInitialProgress(null);
    setInitialScanners([]);
    setTab(job.status === 'queued' || job.status === 'running' ? 'scanners' : 'findings');
    setGraphFocus(null);

    Promise.all([
      api.jobDetail(job.id),
      api.jobExecutions(job.id).catch(() => [] as ExecutionHistoryEntry[]),
      api.jobPhases(job.id).catch(() => [] as PhaseLedgerEntry[]),
      api.jobProgress(job.id).catch(() => null),
    ])
      .then(([d, execs, phaseRows, progressRow]) => {
        if (cancelled) return;
        setDetail(d);
        setExecutions(execs);
        setPhases(phaseRows);
        setInitialProgress(progressRow);
        setInitialScanners(progressRow?.scanners ?? []);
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
          onNotify('error', msg);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [job]);

  const effectiveJob = stream.job ?? detail?.job ?? job;
  const effectivePhases = stream.phases.length > 0 ? stream.phases : phases;
  const effectiveProgress = stream.progress ?? initialProgress;
  const effectiveScanners =
    stream.scanners.length > 0
      ? stream.scanners
      : effectiveProgress?.scanners ?? initialScanners;

  const explorerRows = useMemo(() => {
    if (reportState.report) return fromReportFindings(reportState.report.findings);
    if (detail?.findings) return fromDetailFindings(detail.findings);
    return [];
  }, [reportState.report, detail]);

  if (!job || !effectiveJob) return null;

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
          {reportState.reportError && <div className="error-box" role="alert">{reportState.reportError}</div>}
          {reportState.narrativeError && <div className="error-box" role="alert">{reportState.narrativeError}</div>}
          {effectiveJob.status === 'partial' && (
            <div className="fc-calm-note">
              <strong>Not a complete audit.</strong> Partial coverage — one or more scanners failed or timed out.
            </div>
          )}
          {effectiveJob.status === 'engine_unavailable' && (
            <div className="fc-calm-note">
              <strong>Not a clean result.</strong> No scan engine ran for this execution.
            </div>
          )}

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
              Scanners &amp; progress{effectiveProgress ? ` (${Math.round(effectiveProgress.progress_percent)}%)` : ''}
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
            <ScannerProgressPanel
              scanners={effectiveScanners}
              progress={effectiveProgress}
              transport={stream.transport}
              streamError={stream.streamError}
            />
          ) : tab === 'timeline' ? (
            <ExecutionTimeline
              phases={effectivePhases}
              scannerRuns={reportState.report?.coverage.scanner_runs ?? []}
              coverage={reportState.report?.coverage ?? null}
              transport={stream.transport}
              streamError={stream.streamError}
            />
          ) : (
            <AttackGraphView
              graph={reportState.graph}
              state={reportState.graphState}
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

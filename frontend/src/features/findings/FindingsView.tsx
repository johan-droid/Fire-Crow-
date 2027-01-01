import { useEffect, useMemo, useState } from 'react';
import { Plus } from 'lucide-react';
import { api } from '../../api/client';
import { fromDetailFindings, fromReportFindings } from '../../api/explorer';
import type { GraphNode, JobDetailResponse, JobResponse } from '../../api/types';
import { EmptyState, fmtUtc, repoLabel, StatusPill } from '../../dash';
import { useAuditReport } from '../../hooks/useAuditReport';
import { AttackGraphView } from './AttackGraphView';
import { FindingsInspector } from './FindingsInspector';

interface FindingsViewProps {
  jobs: JobResponse[];
  onInspect: (job: JobResponse) => void;
  onNewAudit: () => void;
}

type WorkspaceTab = 'findings' | 'graph';

export function FindingsView({ jobs, onInspect, onNewAudit }: FindingsViewProps) {
  const [selectedJobId, setSelectedJobId] = useState<string | null>(jobs[0]?.id ?? null);
  const [executionId, setExecutionId] = useState<string | null>(null);
  const [detail, setDetail] = useState<JobDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [historyWarning, setHistoryWarning] = useState<string | null>(null);
  const [tab, setTab] = useState<WorkspaceTab>('findings');
  const [focusedNode, setFocusedNode] = useState<{ id: string; label: string } | null>(null);

  // Keep selection valid when the audit list changes.
  useEffect(() => {
    if (selectedJobId && jobs.some((j) => j.id === selectedJobId)) return;
    const preferred =
      jobs.toSorted((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())[0] ?? null;
    setSelectedJobId(preferred?.id ?? null);
  }, [jobs, selectedJobId]);

  const selectedJob = useMemo(
    () => jobs.find((j) => j.id === selectedJobId) ?? null,
    [jobs, selectedJobId],
  );

  const activeJobId = selectedJob?.id ?? null;

  // Resolve the latest execution attempt + findings detail for the selected audit.
  useEffect(() => {
    if (!activeJobId) {
      setDetail(null);
      setExecutionId(null);
      setLoadError(null);
      setHistoryWarning(null);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);
    setLoadError(null);
    setHistoryWarning(null);
    // Clear previous job's executionId synchronously so useAuditReport never
    // requests (jobB, execFromJobA) while the new job's detail is in flight.
    setDetail(null);
    setExecutionId(null);
    setFocusedNode(null);
    Promise.allSettled([
      api.jobDetail(activeJobId, controller.signal),
      api.jobExecutions(activeJobId, controller.signal),
    ])
      .then(([detailResult, executionsResult]) => {
        if (cancelled) return;
        if (detailResult.status === 'rejected') throw detailResult.reason;
        const d = detailResult.value;
        const execs = executionsResult.status === 'fulfilled' ? executionsResult.value : [];
        if (executionsResult.status === 'rejected') {
          setHistoryWarning('Attempt history could not be loaded. Showing findings from the audit detail response.');
        }
        setDetail(d);
        const latestExec =
          execs.length > 0 ? execs[execs.length - 1].execution_id : d.execution_id ?? null;
        setExecutionId(latestExec);
      })
      .catch((err) => {
        if (cancelled) return;
        setDetail(null);
        setExecutionId(null);
        setLoadError(err instanceof Error ? err.message : 'Unable to load audit findings.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [activeJobId]);

  const reportState = useAuditReport(selectedJob?.id ?? null, executionId);

  const rows = useMemo(() => {
    if (reportState.report) {
      return fromReportFindings(reportState.report.findings, reportState.report.correlations);
    }
    if (detail?.findings && detail.execution_id === executionId) return fromDetailFindings(detail.findings);
    return [];
  }, [reportState.report, detail, executionId]);

  const handleNodeClick = (nodeId: string, node: GraphNode) => {
    setFocusedNode({ id: nodeId, label: node.label });
    const match = rows.find(
      (r) =>
        r.key === nodeId ||
        r.fingerprint === nodeId ||
        nodeId.includes(r.key) ||
        r.key.includes(nodeId) ||
        r.title === node.label,
    );
    if (match) {
      setFocusedNode({ id: match.key, label: node.label });
      setTab('findings');
    }
  };

  return (
    <div className="fc-findings-workspace" data-tour="findings-graph">
      <section className="panel" aria-labelledby="findings-workspace-heading">
        <div className="panel-head">
          <div>
            <h2 id="findings-workspace-heading" className="panel-title">Investigate an audit</h2>
            <p className="fc-muted-sm">
              Findings come from the backend response for this execution; counts are never estimated here. Canonical report data is preferred, with matching execution-detail rows used when a report is absent.
            </p>
          </div>
          <button type="button" className="fc-btn fc-btn-primary fc-btn-sm" onClick={onNewAudit}>
            <Plus size={14} aria-hidden="true" />
            Start an audit
          </button>
        </div>

        {jobs.length === 0 ? (
          <EmptyState
            title="No audits to investigate"
            body="Run an audit first to inspect deterministic Semgrep, Gitleaks, and OSV findings."
            action={
              <button type="button" className="fc-btn fc-btn-primary" onClick={onNewAudit}>
                Start an audit
              </button>
            }
          />
        ) : (
          <ul className="fc-repo-list">
            {jobs.map((job) => {
              const active = job.id === selectedJobId;
              return (
                <li key={job.id} className={`fc-repo-row${active ? ' is-selected' : ''}`}>
                  <div>
                    <div style={{ fontWeight: 600 }}>{repoLabel(job.repo_url)}</div>
                    <div className="fc-muted-sm fc-mono">
                      {job.repo_branch}
                      {job.commit_sha ? ` · ${job.commit_sha.slice(0, 12)}` : ''}
                      {` · ${fmtUtc(job.created_at)}`}
                    </div>
                    {job.status === 'partial' && (
                      <div className="fc-muted-sm">Not a complete audit — partial coverage</div>
                    )}
                    {job.status === 'engine_unavailable' && (
                      <div className="fc-muted-sm">Not a clean result — no scan engine ran</div>
                    )}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <StatusPill status={job.status} />
                    <button
                      type="button"
                      className="fc-btn fc-btn-primary fc-btn-sm"
                      onClick={() => {
                        setSelectedJobId(job.id);
                        setTab('findings');
                      }}
                    >
                      Investigate
                    </button>
                    <button
                      type="button"
                      className="fc-btn fc-btn-secondary fc-btn-sm"
                      onClick={() => onInspect(job)}
                    >
                      Full inspector
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {selectedJob && (
        <section className="panel" aria-labelledby="findings-result-heading">
          <div className="panel-head">
            <div>
              <h2 id="findings-result-heading" className="panel-title">
                {repoLabel(selectedJob.repo_url)}
                <StatusPill status={selectedJob.status} />
              </h2>
              <p className="fc-muted-sm fc-mono">
                {selectedJob.repo_branch}
                {selectedJob.commit_sha ? ` · ${selectedJob.commit_sha.slice(0, 12)}` : ''}
              </p>
            </div>
          </div>

          <div className="fc-filter-tabs" role="tablist" aria-label="Findings workspace views">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'findings'}
              className={`fc-filter-tab ${tab === 'findings' ? 'active' : ''}`}
              onClick={() => setTab('findings')}
            >
              Findings ({rows.length})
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

          {historyWarning && <div className="fc-calm-note" role="status">{historyWarning}</div>}
          {reportState.reportError && (
            <div className="error-box" role="alert">
              Canonical report request failed: {reportState.reportError} Matching backend execution-detail findings remain available when returned.
            </div>
          )}
          {reportState.reportState === 'absent' && (
            <div className="fc-calm-note" role="status">
              No canonical report was returned for this execution. Findings below come from the matching audit-detail response, when available.
            </div>
          )}

          <div className="fc-findings-pane">
            {loading || reportState.reportState === 'loading' ? (
              <div className="state-skeleton" style={{ height: 120 }} aria-busy="true">
                <div className="skeleton-row" style={{ width: '80%' }} />
                <div className="skeleton-row" style={{ width: '60%' }} />
              </div>
            ) : loadError ? (
              <div className="error-box" role="alert">{loadError}</div>
            ) : tab === 'findings' ? (
              <FindingsInspector
                rows={rows}
                sourceLabel={
                  reportState.report
                    ? reportState.report.report_schema_version
                      ? `Canonical report v${reportState.report.report_schema_version}`
                      : 'Canonical report'
                    : 'Execution detail rows'
                }
                focusKey={focusedNode?.id ?? null}
                focusLabel={focusedNode?.label ?? null}
                onClearFocus={() => setFocusedNode(null)}
              />
            ) : (
              <AttackGraphView
                graph={reportState.graph}
                state={reportState.graphState}
                error={reportState.graphError}
                correlations={reportState.report?.correlations ?? []}
                selectedNodeId={tab === 'graph' ? focusedNode?.id ?? null : null}
                onNodeClick={handleNodeClick}
              />
            )}
          </div>
        </section>
      )}
    </div>
  );
}

import type { JobResponse } from '../../api/types';
import { EmptyState, fmtUtc, repoLabel, StatusPill } from '../../dash';

interface FindingsViewProps {
  jobs: JobResponse[];
  onInspect: (job: JobResponse) => void;
  onNewAudit: () => void;
}

export function FindingsView({ jobs, onInspect, onNewAudit }: FindingsViewProps) {
  return (
    <section className="panel" aria-labelledby="findings-workspace-heading" data-tour="findings-graph">
      <div className="panel-head">
        <div>
          <h2 id="findings-workspace-heading" className="panel-title">Investigate an audit</h2>
          <p className="fc-muted-sm">
            Counts are read strictly from each execution&apos;s persisted canonical report — never estimated here.
          </p>
        </div>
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
          {jobs.map((job) => (
            <li key={job.id} className="fc-repo-row">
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
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <StatusPill status={job.status} />
                <button
                  type="button"
                  className="fc-btn fc-btn-primary fc-btn-sm"
                  onClick={() => onInspect(job)}
                >
                  Investigate
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

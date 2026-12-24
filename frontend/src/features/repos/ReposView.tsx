import type { GithubRepo, GithubReposResponse, JobResponse } from '../../api/types';
import { EmptyState, fmtUtc, repoLabel, StatusPill } from '../../dash';

interface ReposViewProps {
  jobs: JobResponse[];
  reposState: GithubReposResponse | null;
  onInspect: (job: JobResponse) => void;
  onAuditRepo: (repoUrl: string, branch?: string) => void;
  onNewAudit: () => void;
}

export function ReposView({
  jobs,
  reposState,
  onInspect,
  onAuditRepo,
  onNewAudit,
}: ReposViewProps) {
  const byRepo = new Map<string, JobResponse[]>();
  for (const j of jobs) {
    const list = byRepo.get(j.repo_url) ?? [];
    list.push(j);
    byRepo.set(j.repo_url, list);
  }
  const connected: GithubRepo[] = reposState?.repositories ?? [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <section className="panel" aria-labelledby="audit-history-heading">
        <div className="panel-head">
          <div>
            <h2 id="audit-history-heading" className="panel-title">Audit history</h2>
            <p className="fc-muted-sm">Grouped by repository URL with latest commit and execution state.</p>
          </div>
          <button type="button" className="fc-btn fc-btn-primary fc-btn-sm" onClick={onNewAudit}>
            Start an audit
          </button>
        </div>

        {byRepo.size === 0 ? (
          <EmptyState
            title="No audited repositories"
            body="Start an audit on any GitHub repository to track its scan history here."
            action={
              <button type="button" className="fc-btn fc-btn-primary" onClick={onNewAudit}>
                Start an audit
              </button>
            }
          />
        ) : (
          <ul className="fc-repo-list">
            {Array.from(byRepo.entries()).map(([url, history]) => {
              const latest = history[0];
              return (
                <li key={url} className="fc-repo-row">
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600 }}>{repoLabel(url)}</div>
                    <div className="fc-muted-sm fc-mono">
                      {latest.repo_branch}
                      {latest.commit_sha ? ` · ${latest.commit_sha.slice(0, 12)}` : ''}
                      {` · ${history.length} audit(s) · last ${fmtUtc(latest.created_at)}`}
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <StatusPill status={latest.status} />
                    <button
                      type="button"
                      className="fc-btn fc-btn-secondary fc-btn-sm"
                      onClick={() => onInspect(latest)}
                    >
                      Inspect latest
                    </button>
                    <button
                      type="button"
                      className="fc-btn fc-btn-secondary fc-btn-sm"
                      onClick={() => onAuditRepo(url, latest.repo_branch)}
                    >
                      Audit again
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="panel" aria-labelledby="connected-repos-heading">
        <div className="panel-head">
          <h2 id="connected-repos-heading" className="panel-title">Connected repositories</h2>
        </div>

        {!reposState || reposState.status === 'not_connected' ? (
          <div className="fc-calm-note">
            GitHub is not connected. Sign in with GitHub OAuth to browse private repositories, or paste any public repository URL into Start an audit.
          </div>
        ) : reposState.status !== 'ok' ? (
          <div className="fc-calm-note">{reposState.message ?? 'Unable to load connected GitHub repositories.'}</div>
        ) : connected.length === 0 ? (
          <div className="fc-calm-note">No repositories returned by GitHub for this account.</div>
        ) : (
          <ul className="fc-repo-list">
            {connected.map((repo) => {
              const url = repo.clone_url ?? repo.html_url ?? '';
              return (
                <li key={repo.full_name} className="fc-repo-row">
                  <div>
                    <div style={{ fontWeight: 600 }}>{repo.full_name}</div>
                    <div className="fc-muted-sm">
                      {repo.private ? 'Private' : 'Public'}
                      {repo.default_branch ? ` · ${repo.default_branch}` : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="fc-btn fc-btn-secondary fc-btn-sm"
                    disabled={!url}
                    onClick={() => onAuditRepo(url, repo.default_branch ?? 'main')}
                  >
                    Audit again
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

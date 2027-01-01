import { useState } from 'react';
import { api } from '../../api/client';
import { resourceData, type Resource } from '../../api/resource';
import type { ToastTone } from '../../api/toast';
import type {
  GithubAuthorizedReposResponse,
  GithubInstallationsResponse,
  JobResponse,
} from '../../api/types';
import { EmptyState, fmtUtc, repoLabel, StatusPill } from '../../dash';

interface ReposViewProps {
  jobs: JobResponse[];
  installations: Resource<GithubInstallationsResponse>;
  authorized: Resource<GithubAuthorizedReposResponse>;
  onChanged: () => void;
  onInspect: (job: JobResponse) => void;
  onAuditRepo: (repoUrl: string, branch?: string) => void;
  onNewAudit: () => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

export function ReposView({
  jobs,
  installations,
  authorized,
  onChanged,
  onInspect,
  onAuditRepo,
  onNewAudit,
  onNotify,
}: ReposViewProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const [confirmDisconnectId, setConfirmDisconnectId] = useState<number | null>(null);

  const byRepo = new Map<string, JobResponse[]>();
  for (const j of jobs) {
    const list = byRepo.get(j.repo_url) ?? [];
    list.push(j);
    byRepo.set(j.repo_url, list);
  }
  const installationsData = resourceData(installations);
  const authorizedData = resourceData(authorized);
  const installationRows = installationsData?.installations ?? [];
  const authorizedRepos = authorizedData?.repositories ?? [];
  const appConfigured = installationsData?.app_configured ?? false;

  const startInstall = () => {
    // Same-tab redirect to GitHub's official installation flow; the backend
    // creates the single-use state and verifies the callback independently.
    window.location.assign(api.githubInstallUrl('/console/repositories'));
  };

  const handleVerify = async (installationId: number) => {
    setBusyId(installationId);
    try {
      const res = await api.githubVerifyInstallation(installationId);
      onNotify('success', `GitHub installation verified. ${res.authorized_repository_count} repositories authorized.`);
      onChanged();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'GitHub installation verification failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDisconnect = async (installationId: number) => {
    setBusyId(installationId);
    try {
      await api.githubDisconnectInstallation(installationId);
      onNotify('success', 'GitHub installation disconnected. New scans require reauthorization.');
      setConfirmDisconnectId(null);
      onChanged();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Could not disconnect the GitHub installation.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <section className="panel" aria-labelledby="github-connection-heading">
        <div className="panel-head">
          <div>
            <h2 id="github-connection-heading" className="panel-title">GitHub connection</h2>
            <p className="fc-muted-sm">
              Repository access uses a GitHub App installation with read-only metadata and contents permission.
              Signing in to Fire Crow does not grant repository access.
            </p>
          </div>
          {appConfigured && (
            <button type="button" className="fc-btn fc-btn-primary fc-btn-sm" onClick={startInstall}>
              Connect GitHub
            </button>
          )}
        </div>

        {installations.status === 'error' && (
          <div className="fc-calm-note" role="alert">
            <span>{installations.message}</span>
            {installationsData && <span> Showing the last successfully loaded connection state.</span>}
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onChanged}>
              Retry
            </button>
          </div>
        )}
        {!installationsData && installations.status === 'loading' ? (
          <div className="fc-calm-note">Loading GitHub connection status…</div>
        ) : installationsData && !appConfigured ? (
          <div className="fc-calm-note" role="status">
            The Fire Crow GitHub App is not configured on this server yet. An administrator must register the
            GitHub App and set its App ID, private key, and slug before private repositories can be connected.
            Public repository URLs can still be audited from Start an audit.
          </div>
        ) : installationsData && installationRows.length === 0 ? (
          <div className="fc-calm-note" role="status">
            No GitHub installation is connected. Choose <strong>Connect GitHub</strong> to install the Fire Crow
            GitHub App and select the repositories it may scan. Organization installations may require an
            administrator to approve the request. Private repositories require a connected installation.
          </div>
        ) : installationsData ? (
          <ul className="fc-repo-list">
            {installationRows.map((installation) => {
              const busy = busyId === installation.installation_id;
              const confirming = confirmDisconnectId === installation.installation_id;
              return (
                <li key={installation.installation_id} className="fc-repo-row" style={{ alignItems: 'flex-start', flexWrap: 'wrap' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span>{installation.account_login}</span>
                      <span className="sv-status-chip is-skipped">{installation.account_type}</span>
                      {installation.suspended ? (
                        <span className="sv-status-chip is-failed" role="status">Suspended — reconnect required</span>
                      ) : (
                        <span className="sv-status-chip is-success">Active</span>
                      )}
                    </div>
                    <div className="fc-muted-sm">
                      Installation #{installation.installation_id} · {installation.authorized_repository_count}{' '}
                      authorized {installation.authorized_repository_count === 1 ? 'repository' : 'repositories'} ·{' '}
                      last verified:{' '}
                      {installation.last_verified_at ? fmtUtc(installation.last_verified_at) : 'not verified yet'}
                    </div>
                    {installation.suspended && (
                      <div className="fc-calm-note" role="alert" style={{ marginTop: 6 }}>
                        GitHub suspended this installation. New scans through it are refused until it is
                        unsuspended and reconnected.
                      </div>
                    )}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    {confirming ? (
                      <>
                        <span className="fc-muted-sm" role="status">Disconnect and revoke scan access?</span>
                        <button
                          type="button"
                          className="fc-btn fc-btn-danger fc-btn-sm"
                          disabled={busy}
                          onClick={() => void handleDisconnect(installation.installation_id)}
                        >
                          {busy ? 'Disconnecting…' : 'Confirm disconnect'}
                        </button>
                        <button
                          type="button"
                          className="fc-btn fc-btn-secondary fc-btn-sm"
                          disabled={busy}
                          onClick={() => setConfirmDisconnectId(null)}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="fc-btn fc-btn-secondary fc-btn-sm"
                          disabled={busy || installation.suspended}
                          onClick={() => void handleVerify(installation.installation_id)}
                        >
                          {busy ? 'Verifying…' : 'Verify access'}
                        </button>
                        <button
                          type="button"
                          className="fc-btn fc-btn-danger fc-btn-sm"
                          disabled={busy}
                          onClick={() => setConfirmDisconnectId(installation.installation_id)}
                        >
                          Disconnect
                        </button>
                      </>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        ) : null}
      </section>

      <section className="panel" aria-labelledby="connected-repos-heading">
        <div className="panel-head">
          <div>
            <h2 id="connected-repos-heading" className="panel-title">Connected repositories</h2>
            <p className="fc-muted-sm">
              Only repositories returned by the authenticated backend from a verified installation are listed.
            </p>
          </div>
        </div>

        {authorized.status === 'error' && (
          <div className="fc-calm-note" role="alert">
            <span>{authorized.message}</span>
            {authorizedData && <span> Showing the last successfully loaded repository list.</span>}
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onChanged}>
              Retry
            </button>
          </div>
        )}
        {!authorizedData && authorized.status === 'loading' ? (
          <div className="fc-calm-note" role="status">Loading authorized repositories…</div>
        ) : !authorizedData && authorized.status === 'error' ? null : authorizedData?.status === 'not_connected' ? (
          <div className="fc-calm-note">
            GitHub is not connected. Use Connect GitHub above to authorize repositories, or paste any public
            repository URL into Start an audit.
          </div>
        ) : authorizedData && (authorizedData.status === 'github_error' || authorizedData.status === 'network_error') ? (
          <div className="fc-calm-note" role="alert">
            {authorizedData.message || 'GitHub repository access could not be refreshed.'}
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onChanged}>
              Retry
            </button>
          </div>
        ) : authorizedData?.status === 'ok' && authorizedRepos.length === 0 ? (
          <div className="fc-calm-note">
            No repositories are currently authorized. Update the repository selection in GitHub, then use Verify
            access to refresh the list.
          </div>
        ) : authorizedData?.status === 'ok' ? (
          <ul className="fc-repo-list">
            {authorizedRepos.map((repo) => {
              const url = repo.html_url || `https://github.com/${repo.full_name}`;
              return (
                <li key={repo.repository_id} className="fc-repo-row">
                  <div>
                    <div style={{ fontWeight: 600 }}>{repo.full_name}</div>
                    <div className="fc-muted-sm">
                      {repo.owner} · {repo.visibility === 'public' ? 'Public' : 'Private'}
                      {repo.default_branch ? ` · default branch ${repo.default_branch}` : ''}
                      {` · installation #${repo.installation_id}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="fc-btn fc-btn-secondary fc-btn-sm"
                    onClick={() => onAuditRepo(url, repo.default_branch || 'main')}
                  >
                    Audit
                  </button>
                </li>
              );
            })}
          </ul>
        ) : null}
      </section>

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
    </div>
  );
}

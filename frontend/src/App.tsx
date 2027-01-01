import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { api } from './api/client';
import { failedResource, loadingResource, readyResource, resourceData } from './api/resource';
import { useToasts } from './api/toast';
import type {
  GithubAuthorizedReposResponse,
  GithubInstallationsResponse,
  GithubRepo,
  JobResponse,
} from './api/types';
import type { LoadState } from './dash';
import { useSession } from './hooks/useSession';
import { AccountDeletionCancel, AccountDeletionRequest, LandingPage } from './features/auth';
import { LoginContainer } from './features/auth/LoginContainer';
import type { ConsoleWindow } from './features/layout/ConsoleShell';
import { PageLoader } from './features/layout/PageLoader';
import { ToastStack } from './features/layout/ToastStack';

// The public landing/login surfaces ship without console code. Every console
// window, modal, and heavy dependency is fetched only when it is rendered.
const ConsoleShell = lazy(() => import('./features/layout/ConsoleShell').then((m) => ({ default: m.ConsoleShell })));
const OverviewView = lazy(() => import('./features/overview/OverviewView').then((m) => ({ default: m.OverviewView })));
const ReposView = lazy(() => import('./features/repos/ReposView').then((m) => ({ default: m.ReposView })));
const AuditsView = lazy(() => import('./features/audits/AuditsView').then((m) => ({ default: m.AuditsView })));
const FindingsView = lazy(() => import('./features/findings/FindingsView').then((m) => ({ default: m.FindingsView })));
const SettingsView = lazy(() => import('./features/settings/SettingsView').then((m) => ({ default: m.SettingsView })));
const NewAuditModal = lazy(() => import('./features/audits/NewAuditModal').then((m) => ({ default: m.NewAuditModal })));
const AuditInspectorModal = lazy(() =>
  import('./features/audits/AuditInspectorModal').then((m) => ({ default: m.AuditInspectorModal })),
);

const LEGACY_WINDOWS: Record<string, ConsoleWindow> = {
  jobs: 'audits',
  diagnostics: 'settings',
  sso: 'settings',
  pam: 'settings',
  iam: 'settings',
  domains: 'settings',
  mfa: 'settings',
  activity: 'settings',
};

function resolveWindow(pathname: string): ConsoleWindow {
  const seg = pathname.replace(/^\/console\/?/, '').split('/')[0]?.toLowerCase() ?? '';
  if (seg === 'repositories' || seg === 'audits' || seg === 'findings' || seg === 'settings') {
    return seg;
  }
  return LEGACY_WINDOWS[seg] ?? 'overview';
}

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();
  const { toasts, push: notify, dismiss } = useToasts();
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const handleMfa = useCallback((token: string) => {
    setMfaToken(token);
    navigate('/login', { replace: true });
  }, [navigate]);
  const handleSignedInRedirect = useCallback(() => navigate('/console', { replace: true }), [navigate]);

  const { user, setUser, sessionChecked, sessionError, exchanging, logout, refreshSession } = useSession(handleMfa, handleSignedInRedirect, notify);
  const [jobs, setJobs] = useState<JobResponse[]>([]);
  const [loadState, setLoadState] = useState<LoadState>('loading');
  const [loadError, setLoadError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [githubInstallations, setGithubInstallations] = useState(() => loadingResource<GithubInstallationsResponse>());
  const [authorizedRepos, setAuthorizedRepos] = useState(() => loadingResource<GithubAuthorizedReposResponse>());
  const [newAuditPreset, setNewAuditPreset] = useState<{ url: string; branch: string } | null>(null);
  const [inspectedJob, setInspectedJob] = useState<JobResponse | null>(null);

  const isLogin = location.pathname === '/login';
  const activeWindow = resolveWindow(location.pathname);

  const userId = user?.user_id ?? null;
  const fetchedForUserRef = useRef<string | null>(null);
  const dashboardRequestRef = useRef(0);
  const inConsole = location.pathname.startsWith('/console');

  const fetchDashboardData = useCallback(async (isRefresh = false) => {
    if (!userId) return;
    const requestId = ++dashboardRequestRef.current;
    if (isRefresh) setRefreshing(true);
    else {
      setLoadState('loading');
      setLoadError(null);
    }
    try {
      const [jobsResult, installationsResult, authorizedResult] = await Promise.allSettled([
        api.listJobs(),
        api.githubInstallations(),
        api.githubAuthorizedRepositories(),
      ]);
      if (requestId !== dashboardRequestRef.current) return;

      if (jobsResult.status === 'fulfilled') {
        setJobs(jobsResult.value);
        setInspectedJob((current) =>
          current ? jobsResult.value.find((job) => job.id === current.id) ?? current : null,
        );
        setLoadError(null);
        setLoadState('ready');
      } else {
        setLoadError(jobsResult.reason instanceof Error ? jobsResult.reason.message : 'Unable to load audits.');
        setLoadState('error');
      }

      setGithubInstallations((previous) =>
        installationsResult.status === 'fulfilled'
          ? readyResource(installationsResult.value)
          : failedResource(
              previous,
              installationsResult.reason instanceof Error
                ? installationsResult.reason.message
                : 'Unable to load GitHub installation status.',
            ),
      );
      setAuthorizedRepos((previous) =>
        authorizedResult.status === 'fulfilled'
          ? readyResource(authorizedResult.value)
          : failedResource(
              previous,
              authorizedResult.reason instanceof Error
                ? authorizedResult.reason.message
                : 'Unable to load authorized repositories.',
            ),
      );
    } catch (err) {
      if (requestId !== dashboardRequestRef.current) return;
      setLoadError(err instanceof Error ? err.message : 'Unable to load audits.');
      setLoadState('error');
    } finally {
      if (requestId === dashboardRequestRef.current) setRefreshing(false);
    }
  }, [userId]);

  useEffect(() => {
    if (!userId) {
      dashboardRequestRef.current += 1;
      fetchedForUserRef.current = null;
      return;
    }
    if (inConsole && fetchedForUserRef.current !== userId) {
      fetchedForUserRef.current = userId;
      setJobs([]);
      setLoadError(null);
      setGithubInstallations(loadingResource());
      setAuthorizedRepos(loadingResource());
      void fetchDashboardData(false);
    }
  }, [userId, inConsole, fetchDashboardData]);

  // Surface the result of the GitHub App installation callback redirect once,
  // then clean the query string so a refresh does not repeat the notice.
  useEffect(() => {
    if (!userId) return;
    const params = new URLSearchParams(location.search);
    const githubStatus = params.get('github');
    const githubError = params.get('github_error');
    if (!githubStatus && !githubError) return;
    if (githubError) {
      notify('error', githubError);
    } else if (githubStatus === 'connected') {
      const repoCount = params.get('repositories');
      notify('success', repoCount ? `GitHub connected. ${repoCount} repositories authorized.` : 'GitHub connected.');
    } else if (githubStatus === 'approval_pending') {
      notify('info', 'Installation request submitted. A GitHub organization administrator must approve it before repositories appear.');
    }
    void fetchDashboardData(true);
    navigate(location.pathname, { replace: true });
  }, [userId, location.search, location.pathname, navigate, notify, fetchDashboardData]);

  const onSignedIn = async (profile?: { user_id?: string; username?: string; email?: string | null }) => {
    // Use the profile returned by the login/exchange response immediately so
    // redirect to the console never depends on a second /auth/me round trip.
    if (profile?.user_id) {
      setUser({
        user_id: profile.user_id,
        username: profile.username ?? '',
        email: profile.email ?? '',
        is_active: true,
        credit_balance: 0,
      });
    }
    void refreshSession();
    const target = (location.state as { returnTo?: string } | null)?.returnTo;
    navigate(target && target.startsWith('/console') ? target : '/console', { replace: true });
  };
  const pickerRepos: GithubRepo[] = (resourceData(authorizedRepos)?.repositories ?? []).map((repo) => ({
    id: repo.repository_id,
    name: repo.name,
    full_name: repo.full_name,
    clone_url: repo.html_url || `https://github.com/${repo.full_name}`,
    html_url: repo.html_url || `https://github.com/${repo.full_name}`,
    private: repo.visibility !== 'public',
    default_branch: repo.default_branch,
  }));

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  if (location.pathname === '/account/deletion-request') {
    return (
      <>
        <AccountDeletionRequest user={user} onNavigateLogin={() => navigate('/login')} onNavigateLanding={() => navigate('/')} />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (location.pathname === '/account/deletion-cancel') {
    return (
      <>
        <AccountDeletionCancel onNavigateLanding={() => navigate('/')} />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (exchanging) {
    return (
      <>
        <PageLoader variant="fullscreen" label="Completing sign-in…" />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (isLogin) {
    if (sessionChecked && user) {
      const returnTo = (location.state as { returnTo?: string } | null)?.returnTo;
      return <Navigate to={returnTo && returnTo.startsWith('/console') ? returnTo : '/console'} replace />;
    }
    return (
      <>
        <LoginContainer
          mfaToken={mfaToken}
          onMfaChallenge={setMfaToken}
          onNavigateLanding={() => navigate('/')}
          onSignedIn={onSignedIn}
          sessionCheckFailed={Boolean(sessionError)}
          onRetrySession={() => void refreshSession()}
        />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (!location.pathname.startsWith('/console')) {
    return (
      <>
        <LandingPage user={user} onNavigateLogin={() => navigate('/login')} onNavigateConsole={() => navigate('/console')} />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (!sessionChecked) {
    return <PageLoader variant="fullscreen" label="Checking session…" />;
  }
  if (!user) {
    return <Navigate to="/login" replace state={{ returnTo: location.pathname + location.search }} />;
  }

  const openWindow = (w: ConsoleWindow) => navigate(w === 'overview' ? '/console' : `/console/${w}`);
  const openNewAudit = (url = '', branch = 'main') => setNewAuditPreset({ url, branch });

  return (
    <Suspense fallback={<PageLoader variant="fullscreen" label="Loading console…" />}>
      <ConsoleShell activeWindow={activeWindow} user={user} refreshing={refreshing} onSelectWindow={openWindow} onNewAudit={() => openNewAudit()} onRefresh={() => void fetchDashboardData(true)} onLogout={handleLogout}>
        <Suspense fallback={<PageLoader variant="inline" label="Loading workspace…" />}>
          {activeWindow === 'overview' && <OverviewView jobs={jobs} loadState={loadState} error={loadError} onRetry={() => void fetchDashboardData(true)} onNewAudit={() => openNewAudit()} onInspect={setInspectedJob} onOpenWindow={openWindow} />}
          {activeWindow === 'repositories' && <ReposView jobs={jobs} installations={githubInstallations} authorized={authorizedRepos} onChanged={() => void fetchDashboardData(true)} onInspect={setInspectedJob} onAuditRepo={openNewAudit} onNewAudit={() => openNewAudit()} onNotify={notify} />}
          {activeWindow === 'audits' && <AuditsView jobs={jobs} loadState={loadState} error={loadError} onRetry={() => void fetchDashboardData(true)} onNewAudit={() => openNewAudit()} onInspect={setInspectedJob} />}
          {activeWindow === 'findings' && <FindingsView jobs={jobs} onInspect={setInspectedJob} onNewAudit={() => openNewAudit()} />}
          {activeWindow === 'settings' && <SettingsView user={user} onLogout={handleLogout} />}
        </Suspense>
        {newAuditPreset !== null && (
          <Suspense fallback={<PageLoader variant="overlay" label="Opening audit form…" />}>
            <NewAuditModal open repos={pickerRepos} initialRepoUrl={newAuditPreset.url} initialBranch={newAuditPreset.branch} onClose={() => setNewAuditPreset(null)} onNotify={notify} onSubmitted={(created) => { setJobs((prev) => [created, ...prev]); setInspectedJob(created); }} />
          </Suspense>
        )}
        {inspectedJob && (
          <Suspense fallback={<PageLoader variant="overlay" label="Loading audit inspector…" />}>
            <AuditInspectorModal job={inspectedJob} onClose={() => setInspectedJob(null)} onMutated={() => void fetchDashboardData(true)} onNotify={notify} />
          </Suspense>
        )}
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </ConsoleShell>
    </Suspense>
  );
}

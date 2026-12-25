import { useCallback, useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { api, getApiBase } from './api/client';
import { useToasts } from './api/toast';
import type { GithubReposResponse, JobResponse } from './api/types';
import type { LoadState } from './dash';
import { useSession } from './hooks/useSession';
import { AccountDeletionCancel, AccountDeletionRequest, LandingPage } from './features/auth';
import { LoginContainer } from './features/auth/LoginContainer';
import { ConsoleShell, type ConsoleWindow } from './features/layout/ConsoleShell';
import { ToastStack } from './features/layout/ToastStack';
import { OverviewView } from './features/overview/OverviewView';
import { ReposView } from './features/repos/ReposView';
import { AuditsView } from './features/audits/AuditsView';
import { FindingsView } from './features/findings/FindingsView';
import { SettingsView } from './features/settings/SettingsView';
import { NewAuditModal } from './features/audits/NewAuditModal';
import { AuditInspectorModal } from './features/audits/AuditInspectorModal';

const API_BASE = getApiBase();
void API_BASE;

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
  const handleMfa = useCallback((token: string) => setMfaToken(token), []);
  const handleSignedInRedirect = useCallback(() => navigate('/console', { replace: true }), [navigate]);

  const { user, setUser, sessionChecked, logout, refreshSession } = useSession(handleMfa, handleSignedInRedirect, notify);
  const [jobs, setJobs] = useState<JobResponse[]>([]);
  const [loadState, setLoadState] = useState<LoadState>('loading');
  const [loadError, setLoadError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [reposState, setReposState] = useState<GithubReposResponse | null>(null);
  const [newAuditPreset, setNewAuditPreset] = useState<{ url: string; branch: string } | null>(null);
  const [inspectedJob, setInspectedJob] = useState<JobResponse | null>(null);

  const isLogin = location.pathname === '/login';
  const activeWindow = resolveWindow(location.pathname);

  const userId = user?.user_id ?? null;

  const fetchDashboardData = useCallback(async (isRefresh = false) => {
    if (!userId) return;
    if (isRefresh) setRefreshing(true);
    else setLoadState('loading');
    try {
      const [jobRows, repoRes] = await Promise.all([api.listJobs(), api.repos().catch(() => null)]);
      setJobs(jobRows);
      if (repoRes) setReposState(repoRes);
      setLoadError(null);
      setLoadState('ready');
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load audits.');
      setLoadState('error');
    } finally {
      setRefreshing(false);
    }
  }, [userId]);

  useEffect(() => {
    if (userId && location.pathname.startsWith('/console')) void fetchDashboardData(false);
  }, [userId, location.pathname, fetchDashboardData]);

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
  if (isLogin) {
    if (sessionChecked && user) {
      const returnTo = (location.state as { returnTo?: string } | null)?.returnTo;
      return <Navigate to={returnTo && returnTo.startsWith('/console') ? returnTo : '/console'} replace />;
    }
    return (
      <>
        <LoginContainer mfaToken={mfaToken} onMfaChallenge={setMfaToken} onNavigateLanding={() => navigate('/')} onSignedIn={onSignedIn} />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }
  if (!location.pathname.startsWith('/console')) {
    return <LandingPage user={user} onNavigateLogin={() => navigate('/login')} onNavigateConsole={() => navigate('/console')} />;
  }
  if (!sessionChecked) {
    return <div className="shell" style={{ display: 'grid', placeItems: 'center', minHeight: '100vh' }}><div className="fc-muted-sm">Checking session…</div></div>;
  }
  if (!user) {
    return <Navigate to="/login" replace state={{ returnTo: location.pathname }} />;
  }

  const openWindow = (w: ConsoleWindow) => navigate(w === 'overview' ? '/console' : `/console/${w}`);
  const openNewAudit = (url = '', branch = 'main') => setNewAuditPreset({ url, branch });

  return (
    <ConsoleShell activeWindow={activeWindow} user={user} refreshing={refreshing} onSelectWindow={openWindow} onNewAudit={() => openNewAudit()} onRefresh={() => void fetchDashboardData(true)} onLogout={handleLogout}>
      {activeWindow === 'overview' && <OverviewView jobs={jobs} loadState={loadState} error={loadError} onRetry={() => void fetchDashboardData(true)} onNewAudit={() => openNewAudit()} onInspect={setInspectedJob} onOpenWindow={openWindow} />}
      {activeWindow === 'repositories' && <ReposView jobs={jobs} reposState={reposState} onInspect={setInspectedJob} onAuditRepo={openNewAudit} onNewAudit={() => openNewAudit()} />}
      {activeWindow === 'audits' && <AuditsView jobs={jobs} loadState={loadState} error={loadError} onRetry={() => void fetchDashboardData(true)} onNewAudit={() => openNewAudit()} onInspect={setInspectedJob} />}
      {activeWindow === 'findings' && <FindingsView jobs={jobs} onInspect={setInspectedJob} onNewAudit={() => openNewAudit()} />}
      {activeWindow === 'settings' && <SettingsView user={user} onLogout={handleLogout} />}
      <NewAuditModal open={newAuditPreset !== null} repos={reposState?.repositories ?? []} initialRepoUrl={newAuditPreset?.url ?? ''} initialBranch={newAuditPreset?.branch ?? 'main'} onClose={() => setNewAuditPreset(null)} onNotify={notify} onSubmitted={(created) => { setJobs((prev) => [created, ...prev]); setInspectedJob(created); }} />
      <AuditInspectorModal job={inspectedJob} onClose={() => setInspectedJob(null)} onMutated={() => void fetchDashboardData(true)} onNotify={notify} />
      <ToastStack toasts={toasts} onDismiss={dismiss} />
    </ConsoleShell>
  );
}

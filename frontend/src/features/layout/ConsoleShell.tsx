import { type ReactNode, lazy, Suspense, useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  FolderGit2,
  ListChecks,
  ShieldAlert,
  Settings,
  Plus,
  LogOut,
  RefreshCw,
  HelpCircle,
  Menu,
  X,
} from 'lucide-react';
import { BrandMark } from '../../BrandMark';
import { Dropdown, DropdownItem } from '../../dashboard';
import { BackendStatusIndicator } from '../../api/BackendStatusIndicator';
import type { UserProfile } from '../../hooks/useSession';
import { useOnboardingTour } from '../../hooks/useOnboardingTour';

// driver.js is only fetched when a visitor actually starts the tour.
const ProductTour = lazy(() => import('../onboarding/ProductTour').then((m) => ({ default: m.ProductTour })));

export type ConsoleWindow = 'overview' | 'repositories' | 'audits' | 'findings' | 'settings';

export const CONSOLE_NAV: ReadonlyArray<{
  id: ConsoleWindow;
  label: string;
  title: string;
  subtitle: string;
}> = [
  { id: 'overview', label: 'Overview', title: 'Overview', subtitle: 'Deterministic repository security posture and scanner telemetry' },
  { id: 'repositories', label: 'Repositories', title: 'Repositories', subtitle: 'GitHub App connections and repository audit history' },
  { id: 'audits', label: 'Scans', title: 'Scans & reports', subtitle: 'Immutable execution history, live scanner progress, and SARIF exports' },
  { id: 'findings', label: 'Findings', title: 'Findings', subtitle: 'Deterministic findings, remediation guidance, and correlation graphs' },
  { id: 'settings', label: 'Settings', title: 'Settings', subtitle: 'Account, authentication, and workspace details' },
];

const NAV_ICON: Record<ConsoleWindow, typeof LayoutDashboard> = {
  overview: LayoutDashboard,
  repositories: FolderGit2,
  audits: ListChecks,
  findings: ShieldAlert,
  settings: Settings,
};

interface ConsoleShellProps {
  activeWindow: ConsoleWindow;
  user: UserProfile;
  refreshing: boolean;
  onSelectWindow: (w: ConsoleWindow) => void;
  onNewAudit: () => void;
  onRefresh: () => void;
  onLogout: () => void;
  children: ReactNode;
}

export function ConsoleShell({
  activeWindow,
  user,
  refreshing,
  onSelectWindow,
  onNewAudit,
  onRefresh,
  onLogout,
  children,
}: ConsoleShellProps) {
  const meta = CONSOLE_NAV.find((n) => n.id === activeWindow) ?? CONSOLE_NAV[0];
  const [drawerOpen, setDrawerOpen] = useState(false);

  const { isRunning, startTour, endTour, steps } = useOnboardingTour(user.user_id);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setDrawerOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen]);

  const handleSelectNav = useCallback(
    (w: ConsoleWindow) => {
      setDrawerOpen(false);
      onSelectWindow(w);
    },
    [onSelectWindow],
  );

  useEffect(() => {
    setDrawerOpen(false);
  }, [activeWindow]);

  const handleStartTour = useCallback(() => {
    setDrawerOpen(false);
    startTour();
  }, [startTour]);

  const handleEndTour = useCallback(() => {
    endTour(false);
  }, [endTour]);

  const handleCompleteTour = useCallback(() => {
    endTour(true);
  }, [endTour]);

  return (
    <div className="shell">
      {isRunning && (
        <Suspense fallback={null}>
          <ProductTour
            isRunning={isRunning}
            steps={steps}
            onComplete={handleCompleteTour}
            onDismiss={handleEndTour}
          />
        </Suspense>
      )}

      {/* Mobile header bar */}
      <header className="mobile-topbar">
        <div className="mobile-topbar-brand">
          <button
            type="button"
            className="fc-btn fc-btn-ghost fc-btn-sm"
            aria-label={drawerOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={drawerOpen}
            aria-controls="workspace-nav-drawer"
            onClick={() => setDrawerOpen((open) => !open)}
          >
            {drawerOpen ? <X size={18} aria-hidden="true" /> : <Menu size={18} aria-hidden="true" />}
          </button>
          <BrandMark size={22} />
          <span>Fire Crow</span>
        </div>
        <div className="mobile-topbar-actions">
          <button
            type="button"
            className="fc-btn fc-btn-primary fc-btn-sm"
            onClick={onNewAudit}
          >
            <Plus size={14} aria-hidden="true" />
            <span>Scan</span>
          </button>
        </div>
      </header>

      {drawerOpen && (
        <button
          type="button"
          className="drawer-backdrop"
          aria-label="Close navigation menu"
          onClick={() => setDrawerOpen(false)}
        />
      )}

      <nav
        id="workspace-nav-drawer"
        className={`dyn-island${drawerOpen ? ' is-drawer-open' : ''}`}
        aria-label="Workspace navigation"
        data-tour="sidebar-nav"
      >
        <div className="dyn-brand">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <BrandMark size={24} />
            <span className="dyn-brand-name">Fire Crow</span>
          </div>
          {drawerOpen && (
            <button
              type="button"
              className="fc-btn fc-btn-ghost fc-btn-sm"
              aria-label="Close navigation menu"
              onClick={() => setDrawerOpen(false)}
            >
              <X size={16} aria-hidden="true" />
            </button>
          )}
        </div>

        <button
          type="button"
          className="dyn-audit fc-btn fc-btn-sm"
          onClick={() => {
            setDrawerOpen(false);
            onNewAudit();
          }}
          data-tour="new-audit-btn"
        >
          <Plus size={14} aria-hidden="true" />
          <span className="dyn-audit-label">Start New Scan</span>
        </button>

        <div className="dyn-sep" aria-hidden="true" />

        <div className="dyn-options">
          {CONSOLE_NAV.map((item) => {
            const Icon = NAV_ICON[item.id];
            const isActive = item.id === activeWindow;
            return (
              <button
                key={item.id}
                type="button"
                className={`dyn-item${isActive ? ' active' : ''}`}
                aria-current={isActive ? 'page' : undefined}
                onClick={() => handleSelectNav(item.id)}
              >
                <Icon size={15} aria-hidden="true" />
                <span className="dyn-item-label">{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="dyn-user">
          <Dropdown
            align="start"
            label="Account menu"
            triggerLabel="Account menu"
            trigger={
              <span
                className="fc-muted-sm"
                style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
              >
                {user.username}
              </span>
            }
          >
            <DropdownItem asHeader>{user.email || user.username}</DropdownItem>
            <DropdownItem onSelect={() => onSelectWindow('settings')} icon={<Settings size={14} />}>
              Settings
            </DropdownItem>
            <DropdownItem onSelect={handleStartTour} icon={<HelpCircle size={14} />}>
              Replay Tour
            </DropdownItem>
            <DropdownItem onSelect={onLogout} icon={<LogOut size={14} />}>
              Sign out
            </DropdownItem>
          </Dropdown>
        </div>
      </nav>

      <main className="main-content">
        <div className="page-body">
          <header className="page-head">
            <div>
              <div className="page-eyebrow">Next Lab · Fire Crow</div>
              <h1 className="page-head-title">{meta.title}</h1>
              <p className="fc-muted-sm">{meta.subtitle}</p>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <div data-tour="backend-status">
                <BackendStatusIndicator />
              </div>
              <button
                type="button"
                className="fc-btn fc-btn-secondary fc-btn-sm"
                onClick={onRefresh}
                disabled={refreshing}
                aria-label="Refresh audits"
              >
                <RefreshCw size={13} aria-hidden="true" />
                {refreshing ? 'Refreshing…' : 'Refresh'}
              </button>
              <button
                type="button"
                className="fc-btn fc-btn-ghost fc-btn-sm"
                onClick={handleStartTour}
                aria-label="Help"
                title="Show product tour"
              >
                <HelpCircle size={14} aria-hidden="true" />
              </button>
            </div>
          </header>

          <div className="console-window" key={activeWindow}>
            {children}
          </div>
        </div>
      </main>
    </div>
  );
}

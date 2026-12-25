import { type ReactNode, useCallback } from 'react';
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
} from 'lucide-react';
import { BrandMark } from '../../BrandMark';
import { Dropdown, DropdownItem } from '../../dashboard';
import { BackendStatusIndicator } from '../../api/BackendStatusIndicator';
import type { UserProfile } from '../../hooks/useSession';
import { useOnboardingTour } from '../../hooks/useOnboardingTour';
import { ProductTour } from '../onboarding/ProductTour';

export type ConsoleWindow = 'overview' | 'repositories' | 'audits' | 'findings' | 'settings';

export const CONSOLE_NAV: ReadonlyArray<{
  id: ConsoleWindow;
  label: string;
  title: string;
  subtitle: string;
}> = [
  { id: 'overview', label: 'Overview', title: 'Overview', subtitle: 'Audit posture and attention queue' },
  { id: 'repositories', label: 'Repositories', title: 'Repositories', subtitle: 'Audit history grouped by repository' },
  { id: 'audits', label: 'Audits', title: 'Audits', subtitle: 'Immutable execution history and live status' },
  { id: 'findings', label: 'Findings', title: 'Findings', subtitle: 'Deterministic findings and correlation graphs' },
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
  
  const { isRunning, startTour, endTour, steps } = useOnboardingTour(user.user_id);
  
  const handleStartTour = useCallback(() => {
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
      <ProductTour
        isRunning={isRunning}
        steps={steps}
        onComplete={handleCompleteTour}
        onDismiss={handleEndTour}
      />
      
      <nav className="dyn-island" aria-label="Workspace navigation" data-tour="sidebar-nav">
        <div className="dyn-brand">
          <BrandMark size={26} />
          <span className="dyn-brand-name">Fire Crow</span>
        </div>

        <button 
          type="button" 
          className="dyn-audit fc-btn fc-btn-sm" 
          onClick={onNewAudit}
          data-tour="new-audit-btn"
        >
          <Plus size={15} aria-hidden="true" />
          <span className="dyn-audit-label">Start an audit</span>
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
                onClick={() => onSelectWindow(item.id)}
              >
                <Icon size={16} aria-hidden="true" />
                <span className="dyn-item-label">{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="dyn-user">
          <Dropdown
            align="end"
            label="Account menu"
            triggerLabel="Account menu"
            trigger={
              <span className="fc-muted-sm" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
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
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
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
                <RefreshCw size={14} aria-hidden="true" />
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

          {children}
        </div>
      </main>
    </div>
  );
}

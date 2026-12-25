import { Link } from 'react-router-dom';
import type { UserProfile } from '../../hooks/useSession';

interface SettingsViewProps {
  user: UserProfile;
  onLogout: () => void;
}

export function SettingsView({ user, onLogout }: SettingsViewProps) {
  return (
    <div className="fc-settings-grid">
      <section className="panel" aria-labelledby="account-heading">
        <div className="panel-head">
          <h2 id="account-heading" className="panel-title">Account</h2>
        </div>
        <div className="panel-body">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: '0.875rem' }}>
            <div><strong>Username:</strong> {user.username}</div>
            <div><strong>Email:</strong> {user.email || 'Not provided'}</div>
            <div><strong>Status:</strong> {user.is_active ? 'Active' : 'Inactive'}</div>
          </div>
          <div style={{ display: 'flex', gap: 10, marginTop: 16, flexWrap: 'wrap' }}>
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onLogout}>
              Sign out
            </button>
            <Link to="/account/deletion-request" className="fc-btn fc-btn-secondary fc-btn-sm">
              Request account deletion
            </Link>
          </div>
        </div>
      </section>

      <section className="panel" aria-labelledby="mfa-heading">
        <div className="panel-head">
          <h2 id="mfa-heading" className="panel-title">Two-factor authentication</h2>
        </div>
        <div className="panel-body">
          <p className="fc-muted-sm" style={{ margin: 0 }}>
            TOTP two-factor authentication is enforced during sign-in whenever enabled on your account.
          </p>
        </div>
      </section>

      <section className="panel" aria-labelledby="about-heading">
        <div className="panel-head">
          <h2 id="about-heading" className="panel-title">About this workspace</h2>
        </div>
        <div className="panel-body">
          <p className="fc-muted-sm" style={{ margin: 0 }}>
            Fire Crow runs deterministic Semgrep, Gitleaks, and OSV analysis with canonical reporting,
            cross-scanner correlation graphs, and SARIF 2.1.0 exports. AI summaries are strictly optional
            and never alter scanner findings or severity.
          </p>
        </div>
      </section>
    </div>
  );
}

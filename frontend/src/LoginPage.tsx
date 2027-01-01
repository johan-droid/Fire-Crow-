import { useState, type FormEvent } from 'react';
import { AlertCircle } from 'lucide-react';
import { BrandMark } from './BrandMark';
import { BackendStatusIndicator } from './api/BackendStatusIndicator';
import { NextLabSymbol } from './landing/components/BrandLogos';
import './login-site.css';

/**
 * FC-SEC: Open redirect protection helper re-exported for convenience.
 */
export function sanitizeReturnTarget(target: unknown, fallback = '/console/overview'): string {
  if (typeof target !== 'string') return fallback;
  const trimmed = target.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return fallback;
  }
  if (/[\r\n\t\\]/.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}

const GitHubIcon = ({ size = 19 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <path
      fillRule="evenodd"
      clipRule="evenodd"
      d="M12 2C6.477 2 2 6.477 2 12c0 4.42 2.865 8.166 6.839 9.489.5.092.682-.217.682-.482 0-.237-.008-.866-.013-1.7-2.782.603-3.369-1.34-3.369-1.34-.454-1.156-1.11-1.464-1.11-1.464-.908-.62.069-.608.069-.608 1.003.07 1.531 1.03 1.531 1.03.892 1.529 2.341 1.087 2.91.831.092-.646.35-1.086.636-1.336-2.22-.253-4.555-1.11-4.555-4.943 0-1.091.39-1.984 1.029-2.683-.103-.253-.446-1.27.098-2.647 0 0 .84-.269 2.75 1.025A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.294 2.747-1.025 2.747-1.025.546 1.377.203 2.394.1 2.647.64.699 1.028 1.592 1.028 2.683 0 3.842-2.339 4.687-4.566 4.935.359.309.678.919.678 1.852 0 1.336-.012 2.415-.012 2.743 0 .267.18.579.688.481C19.137 20.162 22 16.418 22 12c0-5.523-4.477-10-10-10z"
    />
  </svg>
);

export interface LoginPageProps {
  onNavigateLanding: () => void;
  onGitHubLogin: () => void;
  /**
   * P0-A: present only when an MFA-enabled account completed GitHub OAuth and
   * the backend requires a second factor before minting a session.
   */
  mfaToken?: string | null;
  onMfaVerify?: (code: string) => Promise<void>;
  onMfaCancel?: () => void;
  sessionCheckFailed?: boolean;
  onRetrySession?: () => void;
  error: string;
  isSubmitting?: boolean;
}

/* ─── Login Page Component ─────────────────────────────────── */
export default function LoginPage({
  onNavigateLanding,
  onGitHubLogin,
  mfaToken,
  onMfaVerify,
  onMfaCancel,
  sessionCheckFailed = false,
  onRetrySession,
  error,
  isSubmitting: parentSubmitting = false,
}: LoginPageProps) {
  const [mfaCode, setMfaCode] = useState('');
  const [localSubmitting, setLocalSubmitting] = useState(false);
  const [fieldError, setFieldError] = useState('');

  const isSubmitting = parentSubmitting || localSubmitting;

  // P0-A: redeem the held MFA challenge with a TOTP or recovery code.
  const handleMfaSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const code = mfaCode.trim();
    if (!code) {
      setFieldError('Please enter your authentication code.');
      return;
    }
    setFieldError('');
    if (onMfaVerify) {
      setLocalSubmitting(true);
      try {
        await onMfaVerify(code);
        setMfaCode('');
      } finally {
        setLocalSubmitting(false);
      }
    }
  };

  const handleMfaCancel = () => {
    setMfaCode('');
    setFieldError('');
    onMfaCancel?.();
  };

  return (
    <div className="lg">
      <main className="lg-grid" aria-labelledby="lg-heading">
        <section className="lg-form-side">
          <button
            type="button"
            className="lg-brand"
            onClick={onNavigateLanding}
            aria-label="Fire Crow home"
          >
            <BrandMark />
            <span>Fire Crow</span>
            <small className="lg-brand-parent"><NextLabSymbol size={13} />by Next Lab</small>
          </button>

          <div className="lg-card">
            <h1 id="lg-heading">
              {mfaToken ? 'Two-factor authentication' : 'Sign in'}
            </h1>
            <p className="lg-sub">
              {mfaToken
                ? 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.'
                : 'Continue with GitHub to run repository audits and read reports you can verify.'}
            </p>

            {error && (
              <div className="lg-error" role="alert">
                <AlertCircle size={16} aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            {sessionCheckFailed && !mfaToken && (
              <div className="lg-error" role="alert">
                <AlertCircle size={16} aria-hidden="true" />
                <div className="lg-session-check-content">
                  <span>Unable to verify the current session. Check backend status, then retry before starting a new sign-in.</span>
                  {onRetrySession && (
                    <button type="button" className="lg-link" onClick={onRetrySession}>
                      Retry session check
                    </button>
                  )}
                </div>
              </div>
            )}

            {mfaToken ? (
              <form className="lg-form" onSubmit={handleMfaSubmit} noValidate>
                <div className="lg-field">
                  <label htmlFor="lg-mfa-code">Authentication code</label>
                  <input
                    id="lg-mfa-code"
                    name="one-time-code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    disabled={isSubmitting}
                    aria-invalid={Boolean(fieldError)}
                    aria-describedby={fieldError ? 'lg-mfa-code-err' : undefined}
                    required
                    autoFocus
                  />
                  {fieldError && (
                    <span id="lg-mfa-code-err" className="lg-field-error" role="alert">
                      <AlertCircle size={14} aria-hidden="true" />
                      <span>{fieldError}</span>
                    </span>
                  )}
                </div>
                <button type="submit" className="lg-submit" disabled={isSubmitting}>
                  {isSubmitting ? 'Verifying…' : 'Verify'}
                </button>
                <button type="button" className="lg-link" onClick={handleMfaCancel} disabled={isSubmitting}>
                  Back to sign in
                </button>
              </form>
            ) : (
              <>
                <button
                  type="button"
                  onClick={onGitHubLogin}
                  className="lg-github"
                  disabled={isSubmitting}
                >
                  <GitHubIcon />
                  <span>Continue with GitHub</span>
                </button>
                <p className="lg-note">You&rsquo;ll be redirected to GitHub to sign in.</p>
              </>
            )}
          </div>

          {/* FC-OPS-EMAIL-001: truthful backend status. Deliberately on the
              login surface, not the console: the workspace stays free of
              infrastructure widgets (tests/dashboard.test.ts enforces it), and
              this is where a cold backend is first felt — sign-in cannot
              succeed until it wakes. Observes the real /health endpoint on a
              bounded cadence; never a hardcoded state. */}
          <div className="lg-backend-status">
            <BackendStatusIndicator />
          </div>
        </section>
      </main>
    </div>
  );
}

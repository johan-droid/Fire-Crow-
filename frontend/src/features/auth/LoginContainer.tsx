import { useState } from 'react';
import { api, getApiBase } from '../../api/client';
import { LoginPage } from './index';

interface LoginContainerProps {
  mfaToken: string | null;
  onMfaChallenge: (token: string | null) => void;
  onNavigateLanding: () => void;
  onSignedIn: (profile?: { user_id?: string; username?: string; email?: string | null }) => Promise<void>;
  sessionCheckFailed: boolean;
  onRetrySession: () => void;
}

export function LoginContainer({
  mfaToken,
  onMfaChallenge,
  onNavigateLanding,
  onSignedIn,
  sessionCheckFailed,
  onRetrySession,
}: LoginContainerProps) {
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleGitHubLogin = () => {
    setError('');
    window.location.href = `${getApiBase()}/auth/github`;
  };

  const handleMfaVerify = async (code: string) => {
    if (!mfaToken) return;
    setError('');
    setIsSubmitting(true);
    try {
      const res = await api.loginMfa(mfaToken, code);
      onMfaChallenge(null);
      await onSignedIn(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid verification code.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <LoginPage
      onNavigateLanding={onNavigateLanding}
      onGitHubLogin={handleGitHubLogin}
      mfaToken={mfaToken}
      onMfaVerify={handleMfaVerify}
      onMfaCancel={() => {
        setError('');
        onMfaChallenge(null);
      }}
      error={error}
      isSubmitting={isSubmitting}
      sessionCheckFailed={sessionCheckFailed}
      onRetrySession={onRetrySession}
    />
  );
}

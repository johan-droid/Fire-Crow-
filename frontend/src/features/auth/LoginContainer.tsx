import { useState } from 'react';
import { api, getApiBase } from '../../api/client';
import { LoginPage } from './index';

interface LoginContainerProps {
  mfaToken: string | null;
  onMfaChallenge: (token: string | null) => void;
  onNavigateLanding: () => void;
  onSignedIn: (profile?: { user_id?: string; username?: string; email?: string | null }) => Promise<void>;
}

export function LoginContainer({
  mfaToken,
  onMfaChallenge,
  onNavigateLanding,
  onSignedIn,
}: LoginContainerProps) {
  const [error, setError] = useState('');
  const [authFormError, setAuthFormError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const clearErrors = () => {
    setError('');
    setAuthFormError('');
  };

  const handleGitHubLogin = () => {
    window.location.href = `${getApiBase()}/auth/github`;
  };

  const handlePasswordLogin = async (identifier: string, password: string) => {
    clearErrors();
    setIsSubmitting(true);
    try {
      const res = await api.login(identifier, password);
      if (res.status === 'mfa_required' && res.mfa_token) {
        onMfaChallenge(res.mfa_token);
        return;
      }
      await onSignedIn(res);
    } catch (err) {
      setAuthFormError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRegister = async (username: string, email: string, password: string) => {
    clearErrors();
    setIsSubmitting(true);
    try {
      await api.register(username, email, password);
      const res = await api.login(username, password);
      if (res.status === 'mfa_required' && res.mfa_token) {
        onMfaChallenge(res.mfa_token);
        return;
      }
      await onSignedIn(res);
    } catch (err) {
      setAuthFormError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleMfaVerify = async (code: string) => {
    if (!mfaToken) return;
    clearErrors();
    setIsSubmitting(true);
    try {
      const res = await api.loginMfa(mfaToken, code);
      onMfaChallenge(null);
      await onSignedIn(res);
    } catch (err) {
      setAuthFormError(err instanceof Error ? err.message : 'Invalid verification code.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <LoginPage
      onNavigateLanding={onNavigateLanding}
      onGitHubLogin={handleGitHubLogin}
      onPasswordLogin={handlePasswordLogin}
      onRegister={handleRegister}
      mfaToken={mfaToken}
      onMfaVerify={handleMfaVerify}
      onMfaCancel={() => onMfaChallenge(null)}
      error={error}
      authFormError={authFormError}
      clearErrors={clearErrors}
      isSubmitting={isSubmitting}
    />
  );
}

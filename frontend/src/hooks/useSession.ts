import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import type { ToastTone } from '../api/toast';

export interface UserProfile {
  user_id: string;
  username: string;
  email: string;
  is_active: boolean;
  credit_balance: number;
}

export interface SignedInProfile {
  user_id?: string;
  username?: string;
  email?: string | null;
}

export interface UseSessionResult {
  user: UserProfile | null;
  setUser: (u: UserProfile | null) => void;
  sessionChecked: boolean;
  exchanging: boolean;
  sessionError: string | null;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

/**
 * Auth session lifecycle hook.
 * - Verifies HttpOnly cookie session via `GET /auth/me`
 * - Redeems single-use GitHub OAuth `?code=` exchange codes
 * - Handles explicit logout and cleans OAuth params from browser history
 */
export function useSession(
  onMfaChallenge?: (mfaToken: string, username: string) => void,
  onSignedIn?: (profile?: SignedInProfile) => void,
  onNotify?: (tone: ToastTone, message: string) => void,
): UseSessionResult {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [sessionChecked, setSessionChecked] = useState(false);
  const [exchanging, setExchanging] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).has('code');
    } catch {
      return false;
    }
  });
  const [sessionError, setSessionError] = useState<string | null>(null);
  const bootstrappedRef = useRef(false);
  const callbacksRef = useRef({ onMfaChallenge, onSignedIn, onNotify });
  callbacksRef.current = { onMfaChallenge, onSignedIn, onNotify };

  const refreshSession = useCallback(async () => {
    try {
      const me = await api.me();
      const nextUser: UserProfile = {
        user_id: me.user_id,
        username: me.username,
        email: me.email ?? '',
        is_active: me.is_active ?? true,
        credit_balance: me.credit_balance ?? 0,
      };
      setUser((prev) =>
        prev &&
        prev.user_id === nextUser.user_id &&
        prev.username === nextUser.username &&
        prev.email === nextUser.email &&
        prev.is_active === nextUser.is_active &&
        prev.credit_balance === nextUser.credit_balance
          ? prev
          : nextUser,
      );
      setSessionError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setSessionError(null);
      } else {
        // Session verification indeterminate (429/5xx/network): never clear
        // the signed-in user without an explicit 401 from the server.
        setSessionError(err instanceof Error ? err.message : 'Unable to verify session.');
      }
    } finally {
      setSessionChecked(true);
    }
  }, []);

  useEffect(() => {
    // Run mount/OAuth bootstrap once even if parent callbacks change identity
    // or React StrictMode double-invokes effects in development.
    if (bootstrappedRef.current) return;
    bootstrappedRef.current = true;

    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const authError = params.get('oauth_error') ?? params.get('error');

    if (authError) {
      callbacksRef.current.onNotify?.('error', `Sign-in failed: ${authError}`);
      params.delete('oauth_error');
      params.delete('error');
      const next = params.toString();
      window.history.replaceState({}, '', `${window.location.pathname}${next ? `?${next}` : ''}`);
      void refreshSession();
      return;
    }

    if (code) {
      // Remove the single-use code immediately so it never leaks via Referer or reloads.
      setExchanging(true);
      params.delete('code');
      const next = params.toString();
      window.history.replaceState({}, '', `${window.location.pathname}${next ? `?${next}` : ''}`);
      void (async () => {
        try {
          const res = await api.exchangeCode(code);
          if (res.status === 'mfa_required' && res.mfa_token) {
            callbacksRef.current.onMfaChallenge?.(res.mfa_token, res.username ?? '');
            setSessionChecked(true);
            return;
          }
          // Trust the exchange response that just minted the session cookies,
          // then verify in the background. Waiting on a second /auth/me here
          // made a slow or cold backend bounce the user back to /login.
          if (res.user_id) {
            setUser({
              user_id: res.user_id,
              username: res.username ?? '',
              email: res.email ?? '',
              is_active: true,
              credit_balance: 0,
            });
            setSessionChecked(true);
            void refreshSession();
          } else {
            await refreshSession();
          }
          callbacksRef.current.onSignedIn?.({
            user_id: res.user_id,
            username: res.username,
            email: res.email,
          });
        } catch (err) {
          callbacksRef.current.onNotify?.('error', err instanceof Error ? err.message : 'GitHub sign-in failed.');
          setSessionChecked(true);
        } finally {
          setExchanging(false);
        }
      })();
      return;
    }

    void refreshSession();
  }, [refreshSession]);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session state even if network logout fails.
    } finally {
      setUser(null);
      setSessionError(null);
    }
  }, []);

  return { user, setUser, sessionChecked, exchanging, sessionError, logout, refreshSession };
}

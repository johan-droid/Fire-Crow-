import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// Session-verification contract: a throttled or failed session read
// (429/5xx/network) is indeterminate, never proof of sign-out. Only an
// explicit 401 may clear the user.
const hook = readFileSync(join(process.cwd(), 'src', 'hooks', 'useSession.ts'), 'utf8');
const app = readFileSync(join(process.cwd(), 'src', 'App.tsx'), 'utf8');
const loginContainer = readFileSync(join(process.cwd(), 'src', 'features', 'auth', 'LoginContainer.tsx'), 'utf8');
const loginPage = readFileSync(join(process.cwd(), 'src', 'LoginPage.tsx'), 'utf8');
const toast = readFileSync(join(process.cwd(), 'src', 'api', 'toast.ts'), 'utf8');

describe('session verification sign-out contract', () => {
  it('signs out only on an explicit 401 from the session check', () => {
    assert.ok(
      hook.includes('err instanceof ApiError && err.status === 401'),
      '401-only sign-out guard missing from session verification',
    );
    assert.ok(
      hook.includes('Session verification indeterminate'),
      'indeterminate session reads must surface error, not sign-out',
    );
  });
  it('never clears the user on an indeterminate session read', () => {
    const idx = hook.indexOf('Session verification indeterminate');
    assert.ok(idx > 0, 'indeterminate branch missing');
    const window = hook.slice(idx, idx + 400);
    assert.ok(
      !window.includes('setUser(null)'),
      'indeterminate session read must not clear the signed-in user',
    );
  });
  it('shows an indeterminate session check and offers a real retry action', () => {
    assert.ok(app.includes('sessionCheckFailed={Boolean(sessionError)}'), 'App must pass an indeterminate check to sign-in');
    assert.ok(app.includes('onRetrySession={() => void refreshSession()}'), 'retry must rerun session verification');
    assert.ok(loginContainer.includes('sessionCheckFailed={sessionCheckFailed}'), 'login container must forward the check state');
    assert.ok(loginPage.includes('Unable to verify the current session.'), 'sign-in must distinguish API failure from signed-out');
    assert.ok(loginPage.includes('Retry session check'), 'retry action must be visible and named');
  });
  it('runs session bootstrap once without re-firing on unstable callbacks', () => {
    assert.ok(
      hook.includes('bootstrappedRef.current'),
      'session bootstrap must be guarded so /auth/me is not re-fetched on re-render',
    );
    assert.ok(
      hook.includes('}, [refreshSession]);'),
      'bootstrap effect must not depend on caller callback identities',
    );
    assert.ok(
      toast.includes('const dismiss = useCallback(') && toast.includes('const push = useCallback('),
      'useToasts handlers must be memoized with useCallback',
    );
  });
});

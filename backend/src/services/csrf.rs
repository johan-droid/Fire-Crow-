use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

const CSRF_COOKIE_NAME: &str = "firecrow_csrf_token";
const CSRF_HEADER_NAME: &str = "x-csrf-token";

#[derive(Debug, Clone)]
pub struct CsrfStore {
    tokens: Arc<RwLock<Vec<String>>>,
}

/// Constant-time byte comparison (no early-exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).unwrap_u8() == 1
}

/// Derive a deterministic, session-bound CSRF token using HMAC-SHA256.
///
/// Stateless so it survives free-tier sleep/restart cycles and works cleanly
/// in cross-origin topologies (`vercel.app` <-> `onrender.com`) where JS
/// cannot read third-party cookies via `document.cookie`.
pub fn derive_csrf_token(secret_key: &str, session_cookie_value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(format!("firecrow-csrf:{secret_key}").as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(session_cookie_value.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verify a candidate `X-CSRF-Token` header against any active auth cookie
/// value in constant time.
pub fn verify_csrf_token_against_cookies(
    secret_key: &str,
    cookie_values: &[&str],
    candidate: &str,
) -> bool {
    let candidate = candidate.trim();
    if candidate.is_empty() || cookie_values.is_empty() {
        return false;
    }
    let mut matched: u8 = 0;
    for val in cookie_values {
        if !val.is_empty() {
            let expected = derive_csrf_token(secret_key, val);
            matched |= expected.as_bytes().ct_eq(candidate.as_bytes()).unwrap_u8();
        }
    }
    matched == 1
}

impl CsrfStore {
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(RwLock::new(Vec::new())),
        }
    }
    pub async fn generate_token(&self) -> String {
        let token: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        let mut tokens = self.tokens.write().await;
        tokens.push(token.clone());
        let len = tokens.len();
        if len > 1000 {
            tokens.drain(0..len - 1000);
        }
        token
    }
    pub async fn validate(&self, token: &str) -> bool {
        let mut tokens = self.tokens.write().await;
        if let Some(pos) = tokens
            .iter()
            .position(|t| constant_time_eq(t.as_bytes(), token.as_bytes()))
        {
            tokens.remove(pos);
            true
        } else {
            false
        }
    }
    pub fn set_cookie_header(&self, token: &str, secure: bool) -> String {
        self.set_cookie_header_with_samesite(token, secure, "Strict")
    }
    pub fn set_cookie_header_with_samesite(
        &self,
        token: &str,
        secure: bool,
        same_site: &str,
    ) -> String {
        let secure_flag = if secure || same_site.eq_ignore_ascii_case("none") {
            "Secure; "
        } else {
            ""
        };
        let ss = match same_site.to_ascii_lowercase().as_str() {
            "none" => "None",
            "lax" => "Lax",
            _ => "Strict",
        };
        format!(
            "{CSRF_COOKIE_NAME}={token}; Path=/; HttpOnly; {secure_flag}SameSite={ss}; Max-Age=3600"
        )
    }
}
impl Default for CsrfStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_csrf_token_verifies_in_constant_time_and_rejects_mismatch() {
        let secret = "test-secret-key-at-least-32-bytes-long!!";
        let tok = derive_csrf_token(secret, "session-cookie-abc");
        assert!(verify_csrf_token_against_cookies(
            secret,
            &["session-cookie-abc"],
            &tok
        ));
        assert!(verify_csrf_token_against_cookies(
            secret,
            &["other-cookie", "session-cookie-abc"],
            &tok
        ));
        assert!(!verify_csrf_token_against_cookies(
            secret,
            &["session-cookie-xyz"],
            &tok
        ));
        assert!(!verify_csrf_token_against_cookies(
            secret,
            &["session-cookie-abc"],
            ""
        ));
    }

    #[test]
    fn set_cookie_header_uses_valid_httponly_and_samesite() {
        let store = CsrfStore::new();
        let h = store.set_cookie_header_with_samesite("tok123", false, "none");
        assert!(h.contains("HttpOnly;"));
        assert!(!h.contains("HttpOnly=true"));
        assert!(h.contains("Secure;"));
        assert!(h.contains("SameSite=None"));
    }
}

use crate::error::{AppError, Result};
use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use percent_encoding::utf8_percent_encode;
use std::sync::Arc;

pub mod exchange;
pub mod mfa;
pub mod oauth;
pub mod register;
pub mod session;

pub use exchange::*;
pub use mfa::*;
pub use oauth::*;
pub use register::*;
pub use session::*;

pub fn router() -> Router<Arc<crate::AppState>> {
    // Two buckets, split by what a request costs the server:
    //
    // - Credential and state-changing routes keep the strict 5/minute
    //   per-IP ceiling (brute-force protection for login/register).
    // - The read-only session checks get their own 30/minute bucket. The SPA
    //   follows a successful login with an immediate GET /auth/me; when both
    //   shared one bucket, that follow-up could be rejected with 429 while the
    //   session cookie was already valid, so the UI reported a login failure
    //   for a login that had succeeded.
    let credential_routes = Router::new()
        .route("/exchange", post(exchange_token))
        .route("/refresh", post(refresh_token))
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/login/mfa", post(login_mfa))
        .route("/logout", post(logout))
        .route("/account/deletion-request", post(request_account_deletion))
        // State-changing cancellation is a POST, not a GET: a GET link in a
        // confirmation email can be prefetched or triggered by an email
        // security scanner, and GETs are exempt from CSRF. The frontend renders
        // a confirmation page (a safe GET) that issues this deliberate POST.
        .route("/account/deletion-cancel", post(cancel_account_deletion))
        .route("/webhooks/resend", post(resend_webhook))
        .route("/github", get(github_login))
        .route("/github/callback", get(github_callback))
        .layer(crate::middleware::rate_limit::rate_limiter("5/minute"));

    let session_read_routes = Router::new()
        .route("/me", get(get_me))
        .route("/session", get(get_session))
        .route("/activities", get(get_activities))
        .route("/csrf", get(get_csrf_token))
        .layer(crate::middleware::rate_limit::rate_limiter("30/minute"));

    credential_routes.merge(session_read_routes)
}

pub(crate) fn resolve_lockout_keys(
    peer_is_proxy: bool,
    direct_peer_trusted: bool,
    client_ip: &str,
    normalized: &str,
) -> (String, Option<String>) {
    let account_key = format!("login:{}", normalized);
    let ip_key = if peer_is_proxy || direct_peer_trusted {
        Some(format!("login_ip:{}", client_ip))
    } else {
        None
    };
    (account_key, ip_key)
}

pub async fn get_csrf_token(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
) -> Json<serde_json::Value> {
    let cookie_name = &state.settings().auth_cookie_name;
    let token = jar
        .get(cookie_name)
        .or_else(|| jar.get(&format!("{cookie_name}_refresh")))
        .or_else(|| jar.get("refresh_token"))
        .map(|c| crate::services::csrf::derive_csrf_token(&state.settings().secret_key, c.value()));
    Json(serde_json::json!({ "csrf_token": token }))
}

pub(crate) async fn session_response(
    state: &crate::AppState,
    jar: CookieJar,
    user_id: &str,
    username: &str,
    tenant_id: &str,
    email: Option<String>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    session_response_with_assurance(
        state,
        jar,
        user_id,
        username,
        tenant_id,
        email,
        vec!["pwd".into()],
        false,
        Some(chrono::Utc::now().timestamp()),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn session_response_with_assurance(
    state: &crate::AppState,
    jar: CookieJar,
    user_id: &str,
    username: &str,
    tenant_id: &str,
    email: Option<String>,
    amr: Vec<String>,
    mfa_verified: bool,
    auth_time: Option<i64>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    // One session family shared by both tokens (see exchange_token): a
    // single family revocation (logout, replay containment, account deletion)
    // kills the whole session.
    let token_family = uuid::Uuid::new_v4().to_string();
    let expires_at = chrono::Utc::now().naive_utc()
        + chrono::Duration::seconds(crate::services::auth::REFRESH_TOKEN_TTL_SECONDS);
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, token_family, ip_hash, user_agent_hash, expires_at, is_revoked)
         VALUES ($1, $2, $3, $4, $5, $6, false)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(&token_family)
    .bind("unavailable")
    .bind("unavailable")
    .bind(expires_at)
    .execute(state.pool())
    .await
    .map_err(AppError::Database)?;

    let (access_token_str, _) = crate::services::auth::create_access_token_with_assurance(
        user_id,
        username,
        &state.settings().secret_key,
        tenant_id,
        &token_family,
        state.settings().jwt_access_token_expire_minutes,
        amr.clone(),
        mfa_verified,
        auth_time,
    )?;
    let (refresh_token_str, _) = crate::services::auth::create_refresh_token_with_assurance(
        user_id,
        username,
        &state.settings().secret_key,
        tenant_id,
        &token_family,
        amr,
        mfa_verified,
        auth_time,
    )?;

    let cookie_name = state.settings().auth_cookie_name.clone();
    let samesite = get_cookie_samesite(state);
    let is_secure = is_cookie_secure(state, samesite);
    let csrf_token =
        crate::services::csrf::derive_csrf_token(&state.settings().secret_key, &access_token_str);
    let access_cookie = Cookie::build((cookie_name.clone(), access_token_str))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    let refresh_cookie = Cookie::build((format!("{}_refresh", cookie_name), refresh_token_str))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    let jar = jar.add(access_cookie).add(refresh_cookie);
    Ok((
        jar,
        Json(serde_json::json!({
            "token_type": "bearer",
            "username": username,
            "user_id": user_id,
            "email": email,
            "csrf_token": csrf_token
        })),
    ))
}

/// P0-A (ZT-01-23): the Turnstile credential-abuse gate. Default-off keeps
/// dev/test dependency-free; when enabled the client token is mandatory and
/// a missing secret key is a hard error — an enabled control never silently
/// approves unverified requests.
pub(crate) async fn enforce_turnstile(
    state: &crate::AppState,
    payload: &serde_json::Value,
) -> Result<()> {
    if !state.settings().cf_turnstile_enabled {
        return Ok(());
    }
    let token = payload
        .get("turnstile_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::Forbidden("Turnstile challenge required".into()))?;
    let svc = crate::services::turnstile::TurnstileService::new(
        state.settings().cf_turnstile_secret_key.clone(),
        true,
    );
    svc.verify_token(token, None).await.map(|_| ())
}

const RFC3986_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub(crate) fn urlencoding(s: &str) -> String {
    utf8_percent_encode(s, RFC3986_ENCODE_SET).to_string()
}

pub(crate) fn is_allowed_origin(origin: &str, state: &crate::AppState) -> bool {
    let frontend_base = state.settings().frontend_url.trim_end_matches('/');
    if origin == frontend_base {
        return true;
    }
    let cors_origins: Vec<&str> = state
        .settings()
        .cors_origins
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .collect();
    if cors_origins.contains(&origin) {
        return true;
    }
    // security_p0_3: localhost was previously accepted in every environment, so a
    // `Referer: http://localhost:8000` header made `github_login` store
    // `oauth_redirect_origin` on the victim's browser and then deliver the
    // single-use session code to whatever host that cookie named. Local origins
    // are now a development-only allowance.
    if state.settings().debug {
        return matches!(
            origin,
            "http://localhost:3000"
                | "http://127.0.0.1:3000"
                | "http://localhost:5173"
                | "http://127.0.0.1:5173"
                | "http://localhost:8000"
                | "http://127.0.0.1:8000"
        );
    }
    false
}

pub(crate) fn get_cookie_samesite(
    state: &crate::AppState,
) -> axum_extra::extract::cookie::SameSite {
    match state
        .settings()
        .auth_cookie_samesite
        .to_lowercase()
        .as_str()
    {
        "lax" => axum_extra::extract::cookie::SameSite::Lax,
        "none" => axum_extra::extract::cookie::SameSite::None,
        _ => axum_extra::extract::cookie::SameSite::Strict,
    }
}

pub(crate) fn is_cookie_secure(
    state: &crate::AppState,
    samesite: axum_extra::extract::cookie::SameSite,
) -> bool {
    state.settings().auth_cookie_secure
        || !state.settings().debug
        || samesite == axum_extra::extract::cookie::SameSite::None
}

#[cfg(test)]
mod lockout_key_tests {
    use super::resolve_lockout_keys;

    /// No topology may ever alias the IP key to the account key: aliasing
    /// double-records each failure and halves the documented lockout limit
    /// (FC-RELEASE-017 finding 2).
    fn assert_no_alias(account: &str, ip: &Option<String>) {
        assert_ne!(
            ip.as_deref(),
            Some(account),
            "IP key must never equal the account key"
        );
    }

    #[test]
    fn trusted_proxy_peer_enables_a_distinct_ip_key() {
        let (account, ip) = resolve_lockout_keys(true, false, "203.0.113.7", "analyst");
        assert_eq!(account, "login:analyst");
        assert_eq!(ip.as_deref(), Some("login_ip:203.0.113.7"));
        assert_no_alias(&account, &ip);
    }

    #[test]
    fn attested_direct_deploy_enables_a_distinct_ip_key() {
        let (account, ip) = resolve_lockout_keys(false, true, "198.51.100.9", "analyst");
        assert_eq!(ip.as_deref(), Some("login_ip:198.51.100.9"));
        assert_no_alias(&account, &ip);
    }

    #[test]
    fn unrecognized_shared_ingress_has_no_ip_key() {
        // The finding-1 topology: peer is a load balancer nobody configured
        // (not a trusted proxy, no direct-deploy attestation). The peer
        // address is identical for every caller, so any IP key here would be
        // a GLOBAL lockout — hence None.
        let (account, ip) = resolve_lockout_keys(false, false, "10.0.4.21", "analyst");
        assert_eq!(account, "login:analyst");
        assert_eq!(ip, None);
    }

    #[test]
    fn render_style_topology_has_no_ip_key() {
        // Same rule, no RENDER special-case needed: a shared-ingress peer is
        // simply never a proven client, with or without the env signal.
        let (account, ip) = resolve_lockout_keys(false, false, "10.0.4.21", "victim");
        assert_eq!(ip, None);
        assert_no_alias(&account, &ip);
    }
}

#[cfg(test)]
mod resend_webhook_tests {
    use super::{parse_resend_signature, verify_resend_signature};

    fn sign(secret: &str, timestamp: &str, body: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type H = Hmac<Sha256>;
        let mut mac = H::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        format!(
            "t={timestamp},v1={}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn signature_round_trip_verifies() {
        let secret = "test-webhook-secret";
        let timestamp = "1700000000";
        let body = br#"{"id":"msg_123","type":"email.delivered"}"#;
        let signature = sign(secret, timestamp, body);
        assert!(verify_resend_signature(secret, &signature, body));
    }

    #[test]
    fn signature_rejects_wrong_secret() {
        let timestamp = "1700000000";
        let body = br#"{"id":"msg_123"}"#;
        let signature = sign("correct-secret", timestamp, body);
        assert!(!verify_resend_signature("wrong-secret", &signature, body));
    }

    #[test]
    fn signature_rejects_tampered_body() {
        let secret = "test-webhook-secret";
        let timestamp = "1700000000";
        let signature = sign(secret, timestamp, br#"{"id":"msg_123"}"#);
        assert!(!verify_resend_signature(
            secret,
            &signature,
            br#"{"id":"msg_999"}"#
        ));
    }

    #[test]
    fn signature_rejects_malformed_header() {
        assert!(!verify_resend_signature("secret", "", br#"{}"#));
        assert!(!verify_resend_signature("secret", "t=123", br#"{}"#));
        assert!(!verify_resend_signature("secret", "v1=abc", br#"{}"#));
        assert!(!verify_resend_signature("secret", "garbage", br#"{}"#));
    }

    #[test]
    fn parse_resend_signature_is_order_tolerant() {
        assert_eq!(
            parse_resend_signature("t=1700000000,v1=deadbeef"),
            Some(("1700000000", "deadbeef"))
        );
        assert_eq!(
            parse_resend_signature("v1=deadbeef,t=1700000000"),
            Some(("1700000000", "deadbeef"))
        );
        assert_eq!(parse_resend_signature("t=1700000000"), None);
        assert_eq!(parse_resend_signature("v1=deadbeef"), None);
        assert_eq!(parse_resend_signature(""), None);
    }
}

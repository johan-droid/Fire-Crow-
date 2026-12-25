//! F4: CSRF origin policy for cookie-authenticated mutations.
//!
//! Documents and enforces the policy written in `middleware/csrf.rs`:
//! an allowed Origin passes, a disallowed Origin is 403, a cookie-bearing
//! mutation without an Origin is 403, and cookie-less callers (bearer-token
//! clients, health probes) are unaffected. Read-only methods stay exempt.

mod support;

use axum_test::TestServer;
use firecrow_backend::app::{build_app, build_state};
use firecrow_backend::config::Settings;
use firecrow_backend::state::AppState;
use sqlx::PgPool;
use std::sync::Arc;

const ALLOWED_ORIGIN: &str = "https://app.firecrow.test";

async fn csrf_app(pool: PgPool) -> (TestServer, Arc<AppState>) {
    let settings = Settings {
        csrf_enabled: true,
        ..support::test_settings()
    };
    let state = build_state(settings, pool, None)
        .await
        .expect("state must build");
    let app = TestServer::new(build_app(state.clone(), false)).expect("test server");
    (app, state)
}

/// An allowed Origin lets the mutation reach the handler (its own validation
/// answers 400 for the empty body — not the CSRF gate's 403).
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_allowed_origin_mutation_passes_the_csrf_gate(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        res.status_code(),
        400,
        "an allowed Origin must reach the handler"
    );
}

/// A disallowed Origin on a cookie-capable mutation is refused outright.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_disallowed_origin_mutation_is_rejected(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", "https://evil.example")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 403, "a foreign Origin must be refused");
}

/// `Origin: null` (sandboxed iframe / redirect) is not an allowed origin.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_null_origin_mutation_is_rejected(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", "null")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 403);
}

/// A mutation carrying the auth cookie but no Origin is a non-browser client
/// forging a browser-shaped request: refused.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_cookie_bearing_mutation_without_origin_is_rejected(pool: PgPool) {
    let (app, state) = csrf_app(pool).await;
    let name = state.settings().auth_cookie_name.clone();
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("cookie", format!("{name}=forged-garbage-token"))
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        res.status_code(),
        403,
        "a cookie-authenticated mutation without Origin must be refused"
    );
}

/// The refresh cookie counts as an auth cookie for the same reason.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_refresh_cookie_mutation_without_origin_is_rejected(pool: PgPool) {
    let (app, state) = csrf_app(pool).await;
    let name = state.settings().auth_cookie_name.clone();
    let res = app
        .post("/api/v1/auth/refresh")
        .add_header("cookie", format!("{name}_refresh=forged-garbage-token"))
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 403);
}

/// ZT-03-15: the legacy refresh cookie — literally named `refresh_token`,
/// still accepted by the refresh endpoint — must count as an auth cookie
/// too. A mutation carrying only the legacy cookie and no Origin is the same
/// forged browser-shaped request as the derived-name variant above.
#[sqlx::test(migrations = "./migrations")]
async fn security_zt_03_15_legacy_refresh_cookie_mutation_without_origin_is_rejected(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .post("/api/v1/auth/refresh")
        .add_header("cookie", "refresh_token=forged-garbage-token")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        res.status_code(),
        403,
        "the legacy refresh_token cookie must trigger the no-Origin refusal"
    );
}

/// Cookie-less callers without an Origin are not a CSRF vector and keep
/// working: a cross-site page cannot attach an `Authorization` header.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_cookieless_mutation_without_origin_passes(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    for headers in [None, Some(("authorization", "Bearer forged-garbage"))] {
        let mut req = app.post("/api/v1/auth/exchange");
        if let Some((k, v)) = headers {
            req = req.add_header(k, v);
        }
        let res = req.json(&serde_json::json!({})).await;
        assert_eq!(
            res.status_code(),
            400,
            "a cookie-less caller must reach the handler"
        );
    }
    // Non-auth cookies are not session credentials and do not trigger the rule.
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("cookie", "theme=dark")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 400);
}

/// Read-only traffic (health probe, OAuth callback) is exempt regardless of
/// Origin — CSRF applies to state changes only.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_read_only_requests_ignore_the_origin_policy(pool: PgPool) {
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .get("/health")
        .add_header("origin", "https://evil.example")
        .await;
    assert_eq!(res.status_code(), 200, "/health must stay reachable");
}

/// Preflight on a decoupled (Vercel -> Render) topology answers with the
/// exact-origin echo, a cacheable max-age (cold starts must not pay a
/// preflight per call), and exposes Retry-After so browser JS can honor the
/// documented backoff contract.
#[sqlx::test(migrations = "./migrations")]
async fn security_f4_preflight_carries_free_tier_cors_contract(pool: PgPool) {
    use axum::http::Method;
    let (app, _state) = csrf_app(pool).await;
    let res = app
        .method(Method::OPTIONS, "/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("access-control-request-method", "POST")
        .await;
    assert_eq!(
        res.status_code(),
        200,
        "allowed-origin preflight must succeed"
    );
    let headers = res.headers();
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap()),
        Some(ALLOWED_ORIGIN),
        "exact origin echo, never a wildcard with credentials"
    );
    assert!(
        headers.contains_key("access-control-max-age"),
        "preflight must be cacheable for cold-start frugality"
    );
    let exposed = app
        .get("/health")
        .add_header("origin", ALLOWED_ORIGIN)
        .await
        .headers()
        .get("access-control-expose-headers")
        .map(|v| v.to_str().unwrap().to_lowercase())
        .unwrap_or_default();
    assert!(
        exposed.contains("retry-after"),
        "Retry-After must be readable by browser JS for backoff: {exposed}"
    );
    assert!(
        exposed.contains("x-csrf-token"),
        "X-CSRF-Token must be readable by cross-origin SPAs: {exposed}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn security_check02_samesite_none_requires_valid_csrf_token(pool: PgPool) {
    let settings = Settings {
        csrf_enabled: true,
        auth_cookie_samesite: "none".into(),
        auth_cookie_secure: true,
        ..support::test_settings()
    };
    let state = build_state(settings, pool, None)
        .await
        .expect("state must build");
    let app = TestServer::new(build_app(state.clone(), false)).expect("test server");
    let name = state.settings().auth_cookie_name.clone();
    let cookie_val = "session-cookie-value-123";
    let valid_token = firecrow_backend::services::csrf::derive_csrf_token(
        &state.settings().secret_key,
        cookie_val,
    );

    // Missing X-CSRF-Token -> 403 even with allowed Origin.
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("cookie", format!("{name}={cookie_val}"))
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 403, "missing X-CSRF-Token must be 403");

    // Wrong X-CSRF-Token -> 403.
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("cookie", format!("{name}={cookie_val}"))
        .add_header("x-csrf-token", "forged-token")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(res.status_code(), 403, "wrong X-CSRF-Token must be 403");

    // Valid X-CSRF-Token + allowed Referer fallback -> reaches handler (400 empty body).
    let res = app
        .post("/api/v1/auth/exchange")
        .add_header("referer", format!("{ALLOWED_ORIGIN}/dashboard"))
        .add_header("cookie", format!("{name}={cookie_val}"))
        .add_header("x-csrf-token", valid_token)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        res.status_code(),
        400,
        "valid X-CSRF-Token with allowed Referer must reach handler"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn security_oauth_exchange_with_legacy_refresh_cookie_bootstraps_via_csrf_endpoint(
    pool: PgPool,
) {
    let settings = Settings {
        csrf_enabled: true,
        auth_cookie_samesite: "none".into(),
        auth_cookie_secure: true,
        ..support::test_settings()
    };
    let state = build_state(settings, pool, None)
        .await
        .expect("state must build");
    let app = TestServer::new(build_app(state.clone(), false)).expect("test server");

    // Without bootstrapping X-CSRF-Token, a stale legacy refresh_token cookie
    // causes POST /auth/exchange to fail with 403 (exact production symptom).
    let blocked = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("cookie", "refresh_token=stale-legacy-cookie")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(blocked.status_code(), 403);

    // Bootstrapping via GET /auth/csrf returns the matching token in BOTH
    // the JSON body and the x-csrf-token response header.
    let csrf_res = app
        .get("/api/v1/auth/csrf")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("cookie", "refresh_token=stale-legacy-cookie")
        .await;
    assert_eq!(csrf_res.status_code(), 200);
    let header_tok = csrf_res
        .headers()
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .expect("x-csrf-token header must be present")
        .to_string();
    let body_json: serde_json::Value = csrf_res.json();
    let body_tok = body_json
        .get("csrf_token")
        .and_then(|v| v.as_str())
        .expect("csrf_token JSON field must be populated for legacy refresh_token");
    assert_eq!(header_tok, body_tok);

    // Replaying POST /auth/exchange with that token passes CSRF and reaches
    // the handler (400 Missing code).
    let unblocked = app
        .post("/api/v1/auth/exchange")
        .add_header("origin", ALLOWED_ORIGIN)
        .add_header("cookie", "refresh_token=stale-legacy-cookie")
        .add_header("x-csrf-token", header_tok)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        unblocked.status_code(),
        400,
        "bootstrapped X-CSRF-Token must let exchange reach handler"
    );
}

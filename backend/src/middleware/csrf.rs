//! CSRF protection middleware.
//!
//! Auth-cookie `SameSite` is configuration, not a constant: the backend
//! default is `Strict` (same-origin topology), but cross-origin deployments —
//! Vercel frontend + Render backend, see `render.yaml` and
//! `docs/api/topology.md` — run with `AUTH_COOKIE_SAMESITE=none`
//! (+ `Secure`), which makes browsers send the session cookies on cross-site
//! requests. **SameSite must therefore never be treated as the CSRF control.**
//! This middleware is the actual control for cookie-authenticated
//! state-changing requests (F4):
//!
//! - `GET`/`HEAD`/`OPTIONS` pass through unchanged. They are read-only, and
//!   this covers `/health` and the GET-based OAuth callback.
//! - When an `Origin` header is present it must be in the configured origin
//!   allowlist (`Settings::cors_origins`); anything else is rejected with
//!   403. Browsers attach `Origin` to every cross-site request and to
//!   same-origin `POST`/`PUT`/`PATCH`/`DELETE`, so an allowlisted Origin is
//!   positive evidence the request came from our own frontend.
//! - When `Origin` is absent, a request that carries the auth session
//!   cookies is rejected: a legitimate browser mutation always carries
//!   `Origin`, so a cookie-bearing mutation without one is a non-browser
//!   client forging a browser-shaped request. Cookie-less callers
//!   (bearer-token API clients, workers, probes) pass through — a cross-site
//!   page cannot attach an `Authorization` header, so they are not a CSRF
//!   vector.
//!
//! CORS (middleware/cors.rs) is a separate concern: a permissive CORS policy
//! is not CSRF protection, and a restrictive one is not required for this
//! check to hold.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;

/// Explicit non-cookie webhook endpoints authenticated by HMAC-SHA256 over the
/// raw body (never by session cookies).
const HMAC_WEBHOOK_PATHS: &[&str] = &[
    "/api/v1/github/webhook",
    "/api/v1/auth/webhooks/resend",
];

/// Extract values of auth session cookies (access, `{access}_refresh`, legacy `refresh_token`).
fn extract_auth_cookie_values<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Vec<&'a str> {
    let Some(cookie_header) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
    else {
        return Vec::new();
    };
    let access = format!("{cookie_name}=");
    let refresh = format!("{cookie_name}_refresh=");
    let legacy_refresh = "refresh_token=";
    let mut values = Vec::new();
    for pair in cookie_header.split(';') {
        let pair = pair.trim();
        if let Some(val) = pair
            .strip_prefix(&access)
            .or_else(|| pair.strip_prefix(&refresh))
            .or_else(|| pair.strip_prefix(legacy_refresh))
        {
            if !val.is_empty() {
                values.push(val);
            }
        }
    }
    values
}

/// Parse the origin (`scheme://host[:port]`) from a `Referer` header URL.
fn referer_origin(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::REFERER)
        .and_then(|v| v.to_str().ok())?;
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    let base = format!("{}://{}", parsed.scheme(), host);
    Some(match parsed.port() {
        Some(port) => format!("{base}:{port}"),
        None => base,
    })
}

pub async fn csrf_middleware(
    State(state): State<Arc<crate::AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, axum::http::StatusCode> {
    let method = req.method().clone();
    let settings = state.settings();
    let auth_cookies: Vec<String> =
        extract_auth_cookie_values(req.headers(), &settings.auth_cookie_name)
            .into_iter()
            .map(ToString::to_string)
            .collect();

    if method == axum::http::Method::GET
        || method == axum::http::Method::HEAD
        || method == axum::http::Method::OPTIONS
    {
        let mut resp = next.run(req).await;
        // Emit the session-bound CSRF token header so cross-origin SPAs can
        // keep it in memory without reading third-party cookies.
        if let Some(first) = auth_cookies.first() {
            let token = crate::services::csrf::derive_csrf_token(&settings.secret_key, first);
            if let Ok(val) = HeaderValue::from_str(&token) {
                resp.headers_mut().insert("x-csrf-token", val);
            }
        }
        return Ok(resp);
    }

    let path = req.uri().path();
    if auth_cookies.is_empty() && HMAC_WEBHOOK_PATHS.contains(&path) {
        return Ok(next.run(req).await);
    }

    // (a) Strict exact-allowlist check on Origin, or Referer origin fallback.
    let origin_candidate = req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_end_matches('/').to_string())
        .or_else(|| referer_origin(req.headers()));

    if let Some(origin) = origin_candidate {
        let allowed = settings.cors_origins();
        if !allowed.contains(&origin) {
            return Err(axum::http::StatusCode::FORBIDDEN);
        }
    } else if !auth_cookies.is_empty() {
        // No Origin/Referer header on a cookie-authenticated mutation.
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    // (b) When running with SameSite=None cookies, ALSO enforce a constant-time
    // session-bound X-CSRF-Token header on every cookie-authenticated mutation.
    let samesite_none = settings.auth_cookie_samesite.eq_ignore_ascii_case("none");
    if samesite_none && !auth_cookies.is_empty() {
        let candidate = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let refs: Vec<&str> = auth_cookies.iter().map(String::as_str).collect();
        if !crate::services::csrf::verify_csrf_token_against_cookies(
            &settings.secret_key,
            &refs,
            candidate,
        ) {
            return Err(axum::http::StatusCode::FORBIDDEN);
        }
    }

    Ok(next.run(req).await)
}

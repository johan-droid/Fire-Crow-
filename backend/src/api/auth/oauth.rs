use super::{get_cookie_samesite, is_allowed_origin, is_cookie_secure, urlencoding};
use crate::error::{AppError, Result};
use axum::extract::{Query, State};
use axum::response::Redirect;
use axum_extra::extract::cookie::{Cookie, CookieJar};
use serde::Deserialize;
use std::sync::Arc;
use tracing::{error, info};

#[derive(Deserialize)]
pub struct OAuthCallbackQuery {
    code: String,
    state: String,
}

#[derive(serde::Deserialize)]
struct GitHubTokenResponse {
    access_token: String,
}

#[derive(serde::Deserialize)]
struct GitHubUser {
    id: i64,
    login: String,
    email: Option<String>,
}

/// P1-A (ZT-04-6): public for the `resolve_backend_base_url_ignores_forwarded_headers`
/// regression test — the OAuth redirect base must come only from operator config
/// or Render's env, never from request headers.
pub fn resolve_backend_base_url(
    state: &crate::AppState,
    _headers: &axum::http::HeaderMap,
) -> String {
    let configured = state.settings().backend_base_url.trim_end_matches('/');
    if !configured.is_empty() && configured != "http://localhost:8000" {
        return configured.to_string();
    }
    if let Ok(render_url) = std::env::var("RENDER_EXTERNAL_URL") {
        let r = render_url.trim().trim_end_matches('/');
        if !r.is_empty() {
            return r.to_string();
        }
    }
    // P1-A (ZT-04-6): the old fallback built the OAuth `redirect_uri` from
    // raw `X-Forwarded-Host`/`X-Forwarded-Proto`. Those headers are
    // attacker-controlled unless a trusted proxy rewrites them, so a forged
    // value could steer the callback URL. The only remaining sources are the
    // operator-configured `backend_base_url` and Render's own env var; local
    // dev falls back to the configured localhost default (fail-closed: an
    // unconfigured production deployment produces a redirect GitHub rejects
    // rather than one an attacker can steer).
    configured.to_string()
}

pub async fn github_login(
    State(state): State<Arc<crate::AppState>>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
) -> Result<(CookieJar, Redirect)> {
    let settings = state.settings();
    if settings.github_client_id.trim().is_empty()
        || settings.github_client_secret.trim().is_empty()
    {
        return Err(AppError::Unavailable(
            "GitHub OAuth is not configured on this server (missing GITHUB_CLIENT_ID or GITHUB_CLIENT_SECRET)"
                .into(),
        ));
    }
    let oauth_state = crate::services::auth::create_oauth_state();
    let samesite = get_cookie_samesite(&state);
    let cookie_samesite = if samesite == axum_extra::extract::cookie::SameSite::None {
        axum_extra::extract::cookie::SameSite::None
    } else {
        axum_extra::extract::cookie::SameSite::Lax
    };
    let is_secure = is_cookie_secure(&state, cookie_samesite);
    let cookie = Cookie::build(("oauth_state", oauth_state.clone()))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(cookie_samesite)
        .build();

    let mut jar = jar.add(cookie);

    let referer = headers
        .get(axum::http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !referer.is_empty() {
        if let Ok(url) = url::Url::parse(referer) {
            let origin = format!("{}://{}", url.scheme(), url.host_str().unwrap_or(""));
            let origin = if let Some(port) = url.port() {
                format!("{}:{}", origin, port)
            } else {
                origin
            };

            let allowed = is_allowed_origin(&origin, &state);

            if allowed {
                let redirect_cookie = Cookie::build(("oauth_redirect_origin", origin))
                    .path("/")
                    .http_only(true)
                    .secure(is_secure)
                    .same_site(cookie_samesite)
                    .build();
                jar = jar.add(redirect_cookie);
            }
        }
    }

    let base_url = resolve_backend_base_url(&state, &headers);
    let auth_url = format!(
        // Identity only: read:user + user:email. Repository access is granted
        // separately through the GitHub App installation flow, never by login.
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}/api/v1/auth/github/callback&state={}&scope=read:user,user:email",
        state.settings().github_client_id,
        base_url,
        oauth_state
    );
    Ok((jar, Redirect::temporary(&auth_url)))
}

pub async fn github_callback(
    State(state): State<Arc<crate::AppState>>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
    Query(query): Query<OAuthCallbackQuery>,
) -> (CookieJar, Redirect) {
    let redirect_origin = jar
        .get("oauth_redirect_origin")
        .map(|c| c.value().to_string());
    let jar = jar.remove(
        Cookie::build(("oauth_redirect_origin", ""))
            .path("/")
            .build(),
    );

    let frontend_base = redirect_origin
        .filter(|o| is_allowed_origin(o, &state))
        .unwrap_or_else(|| {
            state
                .settings()
                .frontend_url
                .trim_end_matches('/')
                .to_string()
        });
    let error_redirect = |msg: &str| {
        error!("GitHub OAuth error: {}", msg);
        let url = format!("{}/login?oauth_error={}", frontend_base, urlencoding(msg));
        Redirect::temporary(&url)
    };

    let stored_state = match jar.get("oauth_state").map(|c| c.value().to_string()) {
        Some(s) => s,
        None => return (jar, error_redirect("Missing OAuth state cookie")),
    };
    if !crate::services::csrf::constant_time_eq(query.state.as_bytes(), stored_state.as_bytes()) {
        return (jar, error_redirect("Invalid OAuth state"));
    }
    let jar = jar.remove(Cookie::build(("oauth_state", "")).path("/").build());

    let base_url = resolve_backend_base_url(&state, &headers);
    let redirect_uri = format!("{}/api/v1/auth/github/callback", base_url);

    // security_s_16: `Client::new()` has no timeout, so a stalled peer
    // pins a connection from a small pool for as long as it likes. The
    // unauthenticated GitHub endpoints were the worst case: ~40 stalled
    // callbacks exhaust the pool.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default();
    let token_res = client
        .post("https://github.com/login/oauth/access_token")
        .header("Accept", "application/json")
        .header("User-Agent", "Fire-Crow-Backend")
        .form(&[
            ("client_id", state.settings().github_client_id.as_str()),
            (
                "client_secret",
                state.settings().github_client_secret.as_str(),
            ),
            ("code", query.code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
        ])
        .send()
        .await;

    let token_body = match token_res {
        Ok(r) => match r.text().await {
            Ok(t) => t,
            Err(e) => {
                return (
                    jar,
                    error_redirect(&format!("Failed to read token response: {e}")),
                )
            }
        },
        Err(e) => {
            return (
                jar,
                error_redirect(&format!("GitHub token request failed: {e}")),
            )
        }
    };

    let token_data: GitHubTokenResponse = match serde_json::from_str(&token_body) {
        Ok(t) => t,
        Err(e) => {
            return (
                jar,
                error_redirect(&format!("GitHub token parse error: {e}")),
            )
        }
    };

    let user_res = client
        .get("https://api.github.com/user")
        .header("User-Agent", "Fire-Crow-Backend")
        .header("Accept", "application/vnd.github.v3+json")
        .header(
            "Authorization",
            format!("Bearer {}", token_data.access_token),
        )
        .send()
        .await;

    let user_body = match user_res {
        Ok(r) => match r.text().await {
            Ok(t) => t,
            Err(e) => {
                return (
                    jar,
                    error_redirect(&format!("Failed to read user response: {e}")),
                )
            }
        },
        Err(e) => {
            return (
                jar,
                error_redirect(&format!("GitHub user request failed: {e}")),
            )
        }
    };

    let gh_user: GitHubUser = match serde_json::from_str(&user_body) {
        Ok(u) => u,
        Err(e) => {
            return (
                jar,
                error_redirect(&format!("GitHub user parse error: {e}")),
            )
        }
    };

    let github_id_str = gh_user.id.to_string();

    let db_user_opt =
        sqlx::query_as::<_, crate::models::User>("SELECT * FROM users WHERE github_id = $1")
            .bind(&github_id_str)
            .fetch_optional(state.pool())
            .await;

    let db_user = match db_user_opt {
        Ok(u) => u,
        Err(e) => {
            error!("DB error looking up github_id: {}", e);
            return (
                jar,
                error_redirect("Authentication service error. Please try again."),
            );
        }
    };

    // security_p0_5: there is deliberately NO email-based account lookup here.
    // An email address returned by an OAuth provider is not proof of ownership:
    // GitHub permits unverified addresses on non-protected domains, so matching on
    // it let anyone who registered a victim's address on GitHub bind their token
    // to the victim's row and receive a session for it. Identity is now keyed on
    // the immutable provider subject (`github_id`) alone. Linking a GitHub
    // identity to an existing FireCrow account must happen from inside an
    // authenticated session, which does not exist yet - see the follow-up note
    // in the commit message.

    let user = if let Some(mut existing) = db_user {
        let encrypted = match state.crypto().encrypt_secret(&token_data.access_token) {
            Ok(e) => e,
            Err(e) => {
                error!("OAuth token encryption failed: {}", e);
                return (
                    jar,
                    error_redirect("Authentication failed while securing session."),
                );
            }
        };
        if let Err(e) =
            sqlx::query("UPDATE users SET github_id = $1, github_access_token = $2 WHERE id = $3")
                .bind(&github_id_str)
                .bind(&encrypted)
                .bind(&existing.id)
                .execute(state.pool())
                .await
        {
            // security_p0_5: this used to be `let _ = ...`, so a failed write
            // still produced a session. The account would be authenticated with
            // an OAuth token the server never stored.
            error!(
                "Failed to persist GitHub identity for user {}: {}",
                existing.id, e
            );
            return (
                jar,
                error_redirect("Could not link this GitHub account. Please try again."),
            );
        }
        existing.github_id = Some(github_id_str);
        existing.github_access_token = Some(token_data.access_token);
        existing
    } else {
        let new_id = uuid::Uuid::new_v4().to_string();
        let username = format!(
            "{}_{}",
            gh_user.login,
            new_id.chars().take(4).collect::<String>()
        );
        let now = chrono::Utc::now().naive_utc();
        let encrypted = match state.crypto().encrypt_secret(&token_data.access_token) {
            Ok(e) => e,
            Err(e) => {
                error!("OAuth token encryption failed: {}", e);
                return (
                    jar,
                    error_redirect("Authentication failed while securing session."),
                );
            }
        };
        match sqlx::query(
            "INSERT INTO users (id, username, email, is_active, credit_balance, github_id, github_access_token, created_at) VALUES ($1, $2, $3, true, 0.0, $4, $5, $6)")
            .bind(&new_id).bind(&username).bind(&gh_user.email)
            .bind(&github_id_str).bind(&encrypted).bind(now)
            .execute(state.pool()).await {
            Ok(_) => {},
            Err(_) => {
                // `users.email` is UNIQUE. Without the email-match fallback above,
                // an address already in use means someone else holds the account,
                // so say so rather than leaking the constraint name.
                if gh_user.email.is_some() {
                    // Phase 20: the sqlx error embeds `Key (email)=(…)` — the
                    // claimant's address must not reach the log. The GitHub
                    // subject identifies the collision without PII.
                    error!(
                        "GitHub signup collided with an existing email for github_id {}",
                        gh_user.id
                    );
                    return (jar, error_redirect(
                        "An account already exists for this email address. Sign in with your password instead.",
                    ));
                }
                return (jar, error_redirect("Could not create an account. Please try again."));
            }
        };
        match sqlx::query_as::<_, crate::models::User>("SELECT * FROM users WHERE id = $1")
            .bind(&new_id)
            .fetch_one(state.pool())
            .await
        {
            Ok(u) => u,
            Err(e) => {
                return (
                    jar,
                    error_redirect(&format!("Failed to fetch new user: {e}")),
                )
            }
        }
    };

    // P0-A (ZT-01-1 / ZT-01-5): the callback does NOT mint session cookies.
    // It only proves the GitHub OAuth step succeeded and issues a one-time
    // exchange code; the session (or the MFA challenge, for MFA-enabled
    // accounts) is issued by POST /auth/exchange. Minting cookies here would
    // hand a full session to an MFA-enabled account with no second factor.
    let exchange_code = uuid::Uuid::new_v4().to_string();
    // The exchange flow only consumes user_id/username (the session is minted
    // fresh in POST /auth/exchange), so no token material needs to be stored —
    // a plain placeholder goes in; create_exchange_code encrypts it at rest.
    if let Err(e) = crate::services::auth::create_exchange_code(
        state.pool(),
        &exchange_code,
        &user.id,
        &user.username,
        "oauth-exchange-no-token",
        120,
        state.crypto(),
    )
    .await
    {
        return (
            jar,
            error_redirect(&format!("Exchange code creation failed: {e}")),
        );
    }

    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.id),
        None,
        "oauth_github_success",
        None,
        None,
    )
    .await;

    let frontend_redirect = format!("{}/login?code={}", frontend_base, exchange_code);
    info!(
        "GitHub OAuth success for user: {}, redirecting to frontend",
        user.username
    );
    (jar, Redirect::temporary(&frontend_redirect))
}

// HIGH-08: previously cast `char as u8`, corrupting any non-ASCII character.
// Uses RFC 3986 percent-encoding over UTF-8 bytes instead (preserves -_.~).

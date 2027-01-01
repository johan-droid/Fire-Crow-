use super::{get_cookie_samesite, is_allowed_origin, is_cookie_secure};
use crate::error::{AppError, Result};
use axum::extract::{Query, State};
use axum::response::Redirect;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::{error, info};

/// RFC 3986 unreserved characters are left intact; everything else is percent-encoded.
const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const OAUTH_COOKIE_MAX_AGE_SECONDS: i64 = 600;
const OAUTH_PKCE_COOKIE_NAME: &str = "oauth_pkce_verifier";

fn encode_query_component(value: &str) -> String {
    utf8_percent_encode(value, QUERY_ENCODE_SET).to_string()
}

fn generate_pkce_pair() -> (String, String) {
    let mut verifier_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = pkce_s256_challenge(&verifier);
    (verifier, challenge)
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

fn oauth_cookie_samesite(state: &crate::AppState) -> SameSite {
    let samesite = get_cookie_samesite(state);
    if samesite == SameSite::None {
        SameSite::None
    } else {
        SameSite::Lax
    }
}

fn build_short_lived_cookie(
    name: &'static str,
    value: String,
    is_secure: bool,
    same_site: SameSite,
) -> Cookie<'static> {
    let base = Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(same_site)
        .build();
    let with_max_age = format!("{}; Max-Age={OAUTH_COOKIE_MAX_AGE_SECONDS}", base);
    Cookie::parse_encoded(with_max_age)
        .map(|c| c.into_owned())
        .unwrap_or(base)
}

fn build_removal_cookie(
    name: &'static str,
    is_secure: bool,
    same_site: SameSite,
) -> Cookie<'static> {
    let mut cookie = Cookie::build((name, ""))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(same_site)
        .build();
    cookie.make_removal();
    cookie
}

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
    let (pkce_verifier, pkce_challenge) = generate_pkce_pair();
    let cookie_samesite = oauth_cookie_samesite(&state);
    let is_secure = is_cookie_secure(&state, cookie_samesite);
    let cookie = build_short_lived_cookie(
        "oauth_state",
        oauth_state.clone(),
        is_secure,
        cookie_samesite,
    );
    let pkce_cookie = build_short_lived_cookie(
        OAUTH_PKCE_COOKIE_NAME,
        pkce_verifier,
        is_secure,
        cookie_samesite,
    );

    let mut jar = jar.add(cookie).add(pkce_cookie);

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
                let redirect_cookie = build_short_lived_cookie(
                    "oauth_redirect_origin",
                    origin,
                    is_secure,
                    cookie_samesite,
                );
                jar = jar.add(redirect_cookie);
            }
        }
    }

    let base_url = resolve_backend_base_url(&state, &headers);
    let redirect_uri = format!("{}/api/v1/auth/github/callback", base_url);
    let auth_url = format!(
        // Identity only: read:user + user:email. Repository access is granted
        // separately through the GitHub App installation flow, never by login.
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&state={}&scope=read:user,user:email&code_challenge={}&code_challenge_method=S256",
        encode_query_component(&state.settings().github_client_id),
        encode_query_component(&redirect_uri),
        encode_query_component(&oauth_state),
        encode_query_component(&pkce_challenge),
    );
    Ok((jar, Redirect::temporary(&auth_url)))
}

pub async fn github_callback(
    State(state): State<Arc<crate::AppState>>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
    Query(query): Query<OAuthCallbackQuery>,
) -> (CookieJar, Redirect) {
    let cookie_samesite = oauth_cookie_samesite(&state);
    let is_secure = is_cookie_secure(&state, cookie_samesite);

    let redirect_origin = jar
        .get("oauth_redirect_origin")
        .map(|c| c.value().to_string());
    let pkce_verifier = jar
        .get(OAUTH_PKCE_COOKIE_NAME)
        .map(|c| c.value().to_string());
    let jar = jar
        .add(build_removal_cookie(
            "oauth_redirect_origin",
            is_secure,
            cookie_samesite,
        ))
        .add(build_removal_cookie(
            OAUTH_PKCE_COOKIE_NAME,
            is_secure,
            cookie_samesite,
        ));

    let frontend_base = redirect_origin
        .filter(|o| is_allowed_origin(o, &state))
        .unwrap_or_else(|| {
            state
                .settings()
                .frontend_url
                .trim_end_matches('/')
                .to_string()
        });
    let error_redirect = |public_msg: &str| {
        let url = format!(
            "{}/login?oauth_error={}",
            frontend_base,
            encode_query_component(public_msg)
        );
        Redirect::temporary(&url)
    };

    let stored_state = match jar.get("oauth_state").map(|c| c.value().to_string()) {
        Some(s) => s,
        None => {
            error!("GitHub OAuth error: missing oauth_state cookie");
            return (
                jar.add(build_removal_cookie(
                    "oauth_state",
                    is_secure,
                    cookie_samesite,
                )),
                error_redirect("Invalid OAuth session. Please try again."),
            );
        }
    };
    let jar = jar.add(build_removal_cookie(
        "oauth_state",
        is_secure,
        cookie_samesite,
    ));
    if !crate::services::csrf::constant_time_eq(query.state.as_bytes(), stored_state.as_bytes()) {
        error!("GitHub OAuth error: state mismatch");
        return (
            jar,
            error_redirect("Invalid OAuth session. Please try again."),
        );
    }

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
    let verifier = match pkce_verifier.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => {
            error!("GitHub OAuth error: missing oauth_pkce_verifier cookie");
            return (
                jar,
                error_redirect("Invalid OAuth session. Please try again."),
            );
        }
    };
    let token_form: Vec<(&str, &str)> = vec![
        ("client_id", state.settings().github_client_id.as_str()),
        (
            "client_secret",
            state.settings().github_client_secret.as_str(),
        ),
        ("code", query.code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", verifier),
    ];
    let token_res = client
        .post("https://github.com/login/oauth/access_token")
        .header("Accept", "application/json")
        .header("User-Agent", "Fire-Crow-Backend")
        .form(&token_form)
        .send()
        .await;

    let token_body = match token_res {
        Ok(r) => match r.text().await {
            Ok(t) => t,
            Err(e) => {
                error!("GitHub OAuth failed to read token response: {e}");
                return (
                    jar,
                    error_redirect("Unable to complete GitHub authentication. Please try again."),
                );
            }
        },
        Err(e) => {
            error!("GitHub OAuth token request failed: {e}");
            return (
                jar,
                error_redirect("Unable to complete GitHub authentication. Please try again."),
            );
        }
    };

    let token_data: GitHubTokenResponse = match serde_json::from_str(&token_body) {
        Ok(t) => t,
        Err(e) => {
            error!("GitHub OAuth token parse error: {e}");
            return (
                jar,
                error_redirect("Unable to complete GitHub authentication. Please try again."),
            );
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
                error!("GitHub OAuth failed to read user response: {e}");
                return (
                    jar,
                    error_redirect("Unable to fetch GitHub profile. Please try again."),
                );
            }
        },
        Err(e) => {
            error!("GitHub OAuth user request failed: {e}");
            return (
                jar,
                error_redirect("Unable to fetch GitHub profile. Please try again."),
            );
        }
    };

    let gh_user: GitHubUser = match serde_json::from_str(&user_body) {
        Ok(u) => u,
        Err(e) => {
            error!("GitHub OAuth user parse error: {e}");
            return (
                jar,
                error_redirect("Unable to fetch GitHub profile. Please try again."),
            );
        }
    };

    let github_id_str = gh_user.id.to_string();

    let db_user_opt = sqlx::query_as::<_, (String, String, bool, Option<chrono::NaiveDateTime>)>(
        "SELECT id, username, is_active, deleted_at FROM users WHERE github_id = $1",
    )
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

    let (user_id, user_username) = if let Some((
        existing_id,
        existing_username,
        is_active,
        deleted_at,
    )) = db_user
    {
        if !is_active || deleted_at.is_some() {
            error!(
                "GitHub OAuth blocked for inactive/deleted user {}",
                existing_id
            );
            return (
                jar,
                error_redirect("This account is deactivated or has been deleted."),
            );
        }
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
                .bind(&existing_id)
                .execute(state.pool())
                .await
        {
            // security_p0_5: this used to be `let _ = ...`, so a failed write
            // still produced a session. The account would be authenticated with
            // an OAuth token the server never stored.
            error!(
                "Failed to persist GitHub identity for user {}: {}",
                existing_id, e
            );
            return (
                jar,
                error_redirect("Could not link this GitHub account. Please try again."),
            );
        }
        (existing_id, existing_username)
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
        let normalized_email = gh_user
            .email
            .as_deref()
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty());
        match sqlx::query(
            "INSERT INTO users (id, username, email, is_active, credit_balance, github_id, github_access_token, created_at) VALUES ($1, $2, $3, true, 0.0, $4, $5, $6)")
            .bind(&new_id).bind(&username).bind(&normalized_email)
            .bind(&github_id_str).bind(&encrypted).bind(now)
            .execute(state.pool()).await {
            Ok(_) => {},
            Err(_) => {
                // `users.email` is UNIQUE. Without the email-match fallback above,
                // an address already in use means someone else holds the account,
                // so say so rather than leaking the constraint name.
                if normalized_email.is_some() {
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
                error!("GitHub signup failed for github_id {}", gh_user.id);
                return (jar, error_redirect("Could not create an account. Please try again."));
            }
        };
        match sqlx::query_as::<_, (String, String)>("SELECT id, username FROM users WHERE id = $1")
            .bind(&new_id)
            .fetch_one(state.pool())
            .await
        {
            Ok(u) => u,
            Err(e) => {
                error!(
                    "GitHub OAuth failed to fetch newly created user {}: {e}",
                    new_id
                );
                return (
                    jar,
                    error_redirect("Authentication service error. Please try again."),
                );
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
        &user_id,
        &user_username,
        "oauth-exchange-no-token",
        120,
        state.crypto(),
    )
    .await
    {
        error!(
            "GitHub OAuth exchange code creation failed for user {}: {e}",
            user_id
        );
        return (
            jar,
            error_redirect("Could not complete sign-in. Please try again."),
        );
    }

    if let Err(e) = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user_id),
        None,
        "oauth_github_success",
        None,
        None,
    )
    .await
    {
        error!(
            "Failed to record oauth_github_success security event for user {}: {e}",
            user_id
        );
    }

    let frontend_redirect = format!("{}/login?code={}", frontend_base, exchange_code);
    info!(
        "GitHub OAuth success for user: {}, redirecting to frontend",
        user_username
    );
    (jar, Redirect::temporary(&frontend_redirect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_query_component_encodes_reserved_and_unicode() {
        assert_eq!(
            encode_query_component("https://api.example.com/callback?a=1&b=2"),
            "https%3A%2F%2Fapi.example.com%2Fcallback%3Fa%3D1%26b%3D2"
        );
        assert_eq!(encode_query_component("azAZ09-_.~"), "azAZ09-_.~");
        assert_eq!(encode_query_component("a b"), "a%20b");
    }

    #[test]
    fn short_lived_cookie_sets_max_age_and_security_flags() {
        let cookie =
            build_short_lived_cookie("oauth_state", "state123".into(), true, SameSite::None);
        assert_eq!(cookie.name(), "oauth_state");
        assert_eq!(cookie.value(), "state123");
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::None));
        assert!(cookie.to_string().contains("Max-Age=600"));
    }

    #[test]
    fn removal_cookie_preserves_security_and_samesite_flags() {
        let cookie = build_removal_cookie("oauth_state", true, SameSite::None);
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::None));
        assert!(cookie.to_string().contains("Max-Age=0"));
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_s256() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }
}

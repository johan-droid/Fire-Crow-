//! GitHub App installation flow and authorized-repository APIs.
//!
//! Identity (GitHub OAuth login, `read:user`) and repository authorization
//! (GitHub App installation, repository metadata/contents read) are separate:
//! signing in to Fire Crow never grants private repository access, and a
//! repository shown in the dashboard is always backed by a persisted
//! installation authorization verified against GitHub.
//!
//! ```text
//!   signed-in user -> GET /github/app/install -> short-lived single-use state
//!     -> GitHub installation screen (user chooses repos) -> /github/app/callback
//!     -> validate + consume state -> verify user membership -> verify
//!        installation via App JWT -> persist installation + repositories
//!     -> redirect to dashboard
//! ```
//!
//! No installation token, App private key, or user OAuth token is ever
//! returned by these routes.

use crate::error::{AppError, Result};
use crate::middleware::auth::AuthenticatedUser;
use crate::services::github_app::{
    consume_installation_state, create_installation_state, exchange_installation_token,
    fetch_installation_info, fetch_installation_repositories,
    list_installation_repositories_for_user, list_user_authorized_repositories,
    list_user_installations, remove_installation, set_installation_suspended,
    sync_installation_repositories, verify_installation_access_for_user, AppIdentity,
};
use axum::{
    extract::{Path, Query, State},
    response::Redirect,
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/app/install", get(app_install_start))
        .route("/app/callback", get(app_install_callback))
        .route("/installations", get(list_installations))
        .route(
            "/installations/:installation_id",
            delete(disconnect_installation),
        )
        .route(
            "/installations/:installation_id/repositories",
            get(list_installation_repositories),
        )
        .route(
            "/installations/:installation_id/verify",
            post(verify_installation),
        )
        .route("/repositories", get(list_authorized_repositories))
}

/// Only same-origin dashboard paths are accepted as post-install return paths.
pub fn sanitize_return_path(raw: Option<&str>) -> String {
    let candidate = raw.map(str::trim).unwrap_or("");
    if candidate.starts_with("/console")
        && !candidate.starts_with("//")
        && !candidate.contains('\\')
        && !candidate.contains('\r')
        && !candidate.contains('\n')
        && candidate.len() <= 300
    {
        candidate.to_string()
    } else {
        "/console/repositories".to_string()
    }
}

fn frontend_redirect(frontend: &str, path: &str, params: &[(&str, String)]) -> Redirect {
    let mut url = format!("{}{}", frontend.trim_end_matches('/'), path);
    if !params.is_empty() {
        let query = params
            .iter()
            .map(|(key, value)| format!("{}={}", key, crate::api::auth::urlencoding(value)))
            .collect::<Vec<_>>()
            .join("&");
        url.push('?');
        url.push_str(&query);
    }
    Redirect::temporary(&url)
}

#[derive(Debug, Deserialize)]
pub struct InstallQuery {
    #[serde(default)]
    return_to: Option<String>,
}

/// Validate a GitHub App slug so it can never inject path or query characters
/// into the installation redirect URL.
pub fn is_valid_app_slug(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Start the official GitHub App installation flow. Requires a linked GitHub
/// account because the callback proves user membership through that account's
/// OAuth token.
pub async fn app_install_start(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
    Query(query): Query<InstallQuery>,
) -> Result<Redirect> {
    let settings = state.settings();
    let frontend = settings.frontend_url.trim_end_matches('/');
    let return_path = sanitize_return_path(query.return_to.as_deref());

    if AppIdentity::from_settings(settings)?.is_none()
        || !is_valid_app_slug(&settings.github_app_slug)
    {
        return Ok(frontend_redirect(
            frontend,
            &return_path,
            &[(
                "github_error",
                "The GitHub App is not configured on this server yet. Ask the operator to set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY, and GITHUB_APP_SLUG.".to_string(),
            )],
        ));
    }

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT github_access_token FROM users WHERE id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let linked_token = row
        .and_then(|(token,)| token)
        .and_then(|encrypted| state.crypto().decrypt_secret(&encrypted).ok())
        .filter(|token| !token.trim().is_empty());
    if linked_token.is_none() {
        return Ok(frontend_redirect(
            frontend,
            &return_path,
            &[(
                "github_error",
                "Sign in with GitHub once to link your GitHub account before connecting repositories.".to_string(),
            )],
        ));
    }

    let state_token =
        create_installation_state(state.pool(), &user.user_id, Some(return_path.as_str())).await?;
    let install_url = format!(
        "https://github.com/apps/{}/installations/new?state={}",
        settings.github_app_slug.trim(),
        state_token
    );
    Ok(Redirect::temporary(&install_url))
}

#[derive(Debug, Deserialize)]
pub struct InstallCallbackQuery {
    #[serde(default)]
    installation_id: Option<i64>,
    #[serde(default)]
    setup_action: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// GitHub redirects here after the user completes (or cancels) installation.
/// The backend independently verifies the state, user membership, and the
/// installation via GitHub before persisting anything.
pub async fn app_install_callback(
    State(state): State<Arc<crate::AppState>>,
    Query(query): Query<InstallCallbackQuery>,
) -> Redirect {
    let frontend = state
        .settings()
        .frontend_url
        .trim_end_matches('/')
        .to_string();
    let mut return_path = "/console/repositories".to_string();

    // Validate and consume state BEFORE acting on any callback query parameters,
    // and never reflect attacker-supplied `error_description` into the redirect URL.
    let state_token = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(state_token) = state_token else {
        return frontend_redirect(
            &frontend,
            &return_path,
            &[(
                "github_error",
                "Missing authorization state. Start the GitHub connection again.".to_string(),
            )],
        );
    };
    let consumed = match consume_installation_state(state.pool(), state_token).await {
        Ok(value) => value,
        Err(_) => {
            return frontend_redirect(
                &frontend,
                &return_path,
                &[(
                    "github_error",
                    "Could not verify the authorization state. Please try again.".to_string(),
                )],
            )
        }
    };
    let Some((user_id, stored_return_path)) = consumed else {
        return frontend_redirect(
            &frontend,
            &return_path,
            &[("github_error", "Authorization state is invalid, expired, or already used. Start the GitHub connection again.".to_string())],
        );
    };
    return_path = sanitize_return_path(stored_return_path.as_deref());

    if let Some(error) = query.error.as_deref().filter(|e| !e.trim().is_empty()) {
        let message = match error.trim() {
            "access_denied" => "GitHub authorization was cancelled.",
            _ => "GitHub authorization was not completed. Please try again.",
        };
        return frontend_redirect(
            &frontend,
            &return_path,
            &[("github_error", message.to_string())],
        );
    }

    if query.setup_action.as_deref() == Some("request") {
        return frontend_redirect(
            &frontend,
            &return_path,
            &[("github", "approval_pending".to_string())],
        );
    }
    let Some(installation_id) = query.installation_id.filter(|id| *id > 0) else {
        return frontend_redirect(
            &frontend,
            &return_path,
            &[(
                "github_error",
                "GitHub did not return an installation ID. Start the connection again.".to_string(),
            )],
        );
    };

    let result: std::result::Result<usize, String> = async {
        let identity = AppIdentity::from_settings(state.settings())
            .map_err(|_| "GitHub App is not configured correctly on this server.".to_string())?
            .ok_or_else(|| "GitHub App is not configured on this server.".to_string())?;

        type InstallUserTokenRow = (
            Option<String>,
            Option<String>,
            bool,
            Option<chrono::NaiveDateTime>,
        );
        let user_token_row: Option<InstallUserTokenRow> =
            sqlx::query_as(
                "SELECT github_access_token, github_id, is_active, deleted_at FROM users WHERE id = $1",
            )
            .bind(&user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(|_| "Could not load your GitHub connection status.".to_string())?;
        let Some((encrypted_token, github_id_raw, is_active, deleted_at)) = user_token_row else {
            return Err("Your account is no longer active.".to_string());
        };
        if !is_active || deleted_at.is_some() {
            return Err("Your account is deactivated or has been deleted.".to_string());
        }
        let user_token = encrypted_token
            .and_then(|encrypted| state.crypto().decrypt_secret(&encrypted).ok())
            .filter(|token| !token.trim().is_empty())
            .ok_or_else(|| {
                "Sign in with GitHub once to link your GitHub account before connecting repositories."
                    .to_string()
            })?;
        let user_github_id = github_id_raw
            .as_deref()
            .and_then(|raw| raw.trim().parse::<i64>().ok())
            .filter(|id| *id > 0);

        let api_base = crate::agents::fetch::github_api_base();
        let info = fetch_installation_info(&api_base, &identity, installation_id)
            .await
            .map_err(|_| "GitHub could not verify this installation. Please try again.".to_string())?;
        verify_installation_access_for_user(
            state.pool(),
            &api_base,
            &user_id,
            user_github_id,
            &user_token,
            &info,
        )
        .await
        .map_err(|error| match error {
            AppError::Forbidden(_) | AppError::Unauthorized(_) => error.to_string(),
            _ => "Could not verify your access to this GitHub installation. Please try again."
                .to_string(),
        })?;
        crate::services::github_app::register_installation_preserving_active_owner(
            state.pool(),
            installation_id,
            info.account_id,
            &info.account_login,
            &info.account_type,
            &user_id,
        )
        .await
        .map_err(|error| match error {
            AppError::Conflict(_) => error.to_string(),
            _ => "Could not save the GitHub installation.".to_string(),
        })?;
        set_installation_suspended(state.pool(), installation_id, info.suspended)
            .await
            .map_err(|_| "Could not save the GitHub installation status.".to_string())?;

        let repos = fetch_installation_repositories(&api_base, &identity, installation_id)
            .await
            .map_err(|_| "Could not list repositories for this GitHub installation. Please retry verification.".to_string())?;
        sync_installation_repositories(state.pool(), installation_id, &repos)
            .await
            .map_err(|_| "Could not save authorized repositories.".to_string())?;
        Ok(repos.len())
    }
    .await;

    match result {
        Ok(count) => frontend_redirect(
            &frontend,
            &return_path,
            &[
                ("github", "connected".to_string()),
                ("installation_id", installation_id.to_string()),
                ("repositories", count.to_string()),
            ],
        ),
        Err(message) => frontend_redirect(&frontend, &return_path, &[("github_error", message)]),
    }
}

/// List the authenticated user's GitHub App installations and status.
pub async fn list_installations(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let installations = list_user_installations(state.pool(), &user.user_id).await?;
    let app_configured = AppIdentity::from_settings(state.settings())?.is_some()
        && !state.settings().github_app_slug.trim().is_empty();
    Ok(Json(serde_json::json!({
        "status": if installations.is_empty() { "not_connected" } else { "ok" },
        "app_configured": app_configured,
        "app_slug": state.settings().github_app_slug.trim(),
        "install_path": "/github/app/install",
        "installations": installations,
    })))
}

async fn require_owned_installation(
    state: &crate::AppState,
    user_id: &str,
    installation_id: i64,
) -> Result<crate::models::github_installation::GithubInstallation> {
    let installation = crate::services::github_app::get_installation(state.pool(), installation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("GitHub installation not found".into()))?;
    if installation.installed_by_user_id != user_id {
        return Err(AppError::NotFound("GitHub installation not found".into()));
    }
    Ok(installation)
}

/// Authorized repositories for one owned installation.
pub async fn list_installation_repositories(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
    Path(installation_id): Path<i64>,
) -> Result<Json<serde_json::Value>> {
    let installation = require_owned_installation(&state, &user.user_id, installation_id).await?;
    let repositories =
        list_installation_repositories_for_user(state.pool(), &user.user_id, installation_id)
            .await?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "installation_id": installation_id,
        "suspended": installation.suspended,
        "repositories": repositories,
    })))
}

/// Re-verify an installation against GitHub and refresh its repository list.
/// Use before scanning when access may have changed.
pub async fn verify_installation(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
    Path(installation_id): Path<i64>,
) -> Result<Json<serde_json::Value>> {
    let installation = require_owned_installation(&state, &user.user_id, installation_id).await?;
    if installation.suspended {
        return Err(AppError::Forbidden(
            "This GitHub installation is suspended. Unsuspend it in GitHub and reconnect.".into(),
        ));
    }
    let identity = AppIdentity::from_settings(state.settings())?.ok_or_else(|| {
        AppError::Unavailable("GitHub App is not configured on this server".into())
    })?;
    let api_base = crate::agents::fetch::github_api_base();
    let info = fetch_installation_info(&api_base, &identity, installation_id).await?;
    let user_token_row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT github_access_token, github_id FROM users WHERE id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let (encrypted_opt, github_id_raw) = user_token_row.ok_or_else(|| {
        AppError::Forbidden(
            "Sign in with GitHub once to link your GitHub account before verifying installations."
                .into(),
        )
    })?;
    let user_token = encrypted_opt
        .and_then(|enc| state.crypto().decrypt_secret(&enc).ok())
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            AppError::Forbidden(
                "Sign in with GitHub once to link your GitHub account before verifying installations."
                    .into(),
            )
        })?;
    let user_github_id = github_id_raw
        .as_deref()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|id| *id > 0);
    verify_installation_access_for_user(
        state.pool(),
        &api_base,
        &user.user_id,
        user_github_id,
        &user_token,
        &info,
    )
    .await?;
    set_installation_suspended(state.pool(), installation_id, info.suspended).await?;
    if info.suspended {
        return Err(AppError::Forbidden(
            "This GitHub installation is suspended. Unsuspend it in GitHub and reconnect.".into(),
        ));
    }
    let repos = fetch_installation_repositories(&api_base, &identity, installation_id).await?;
    sync_installation_repositories(state.pool(), installation_id, &repos).await?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "installation_id": installation_id,
        "repositories": repos,
        "authorized_repository_count": repos.len(),
        "verified_at": chrono::Utc::now().to_rfc3339(),
    })))
}

/// Disconnect an installation, revoking future scans. Historical audit reports
/// stay intact; new submissions for its repositories require reauthorization.
pub async fn disconnect_installation(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
    Path(installation_id): Path<i64>,
) -> Result<Json<serde_json::Value>> {
    let _installation = require_owned_installation(&state, &user.user_id, installation_id).await?;
    let removed = remove_installation(state.pool(), installation_id).await?;
    Ok(Json(serde_json::json!({
        "status": "disconnected",
        "installation_id": installation_id,
        "removed": removed,
    })))
}

/// Every repository currently authorized for this user's installations. Only
/// backend-verified repositories are returned; never repositories from an
/// unverified frontend list.
pub async fn list_authorized_repositories(
    State(state): State<Arc<crate::AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let repositories = list_user_authorized_repositories(state.pool(), &user.user_id).await?;
    let installations = list_user_installations(state.pool(), &user.user_id).await?;
    let status = if installations.is_empty() {
        "not_connected"
    } else {
        "ok"
    };
    Ok(Json(serde_json::json!({
        "status": status,
        "installations": installations.len(),
        "count": repositories.len(),
        "repositories": repositories,
    })))
}

/// Helper used by the submit path: obtain an installation token for fetch.
pub async fn installation_fetch_token(
    state: &crate::AppState,
    installation_id: i64,
) -> Result<String> {
    let identity = AppIdentity::from_settings(state.settings())?.ok_or_else(|| {
        AppError::Unavailable("GitHub App is not configured on this server".into())
    })?;
    let token = exchange_installation_token(
        &crate::agents::fetch::github_api_base(),
        &identity,
        installation_id,
    )
    .await?;
    Ok(token.token().to_string())
}

#[cfg(test)]
mod tests {
    use super::is_valid_app_slug;

    #[test]
    fn app_slug_rejects_injection_and_accepts_valid_slugs() {
        assert!(is_valid_app_slug("fire-crow-scanner"));
        assert!(is_valid_app_slug("FireCrow123"));
        assert!(!is_valid_app_slug(""));
        assert!(!is_valid_app_slug("bad/slug"));
        assert!(!is_valid_app_slug("bad?x=1"));
        assert!(!is_valid_app_slug("bad#frag"));
        assert!(!is_valid_app_slug(&"a".repeat(65)));
    }
}

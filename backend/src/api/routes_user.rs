use crate::error::{AppError, Result};
use axum::{
    extract::State,
    routing::{delete, get},
    Json, Router,
};
use std::sync::Arc;

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/export", get(export_user_data))
        .route("/delete", delete(delete_user))
        .route("/repos", get(list_github_repos))
}

pub async fn export_user_data(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    crate::middleware::auth::require_mfa_assurance(state.pool(), &user).await?;
    let activities =
        crate::services::user_activity::list_user_activities(state.pool(), &user.user_id, 1000)
            .await?;
    Ok(Json(
        serde_json::json!({"user_id": user.user_id, "username": user.username, "activities": activities}),
    ))
}

pub async fn delete_user(
    State(state): State<Arc<crate::AppState>>,
    jar: axum_extra::extract::cookie::CookieJar,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<(
    axum_extra::extract::cookie::CookieJar,
    Json<serde_json::Value>,
)> {
    use axum_extra::extract::cookie::Cookie;

    crate::middleware::auth::require_mfa_assurance(state.pool(), &user).await?;

    let family_ttl = crate::services::auth::REFRESH_TOKEN_TTL_SECONDS + 3600;
    let access_ttl = state.settings().jwt_access_token_expire_minutes * 60;
    let expires_at = chrono::Utc::now().naive_utc() + chrono::Duration::seconds(family_ttl);

    let mut tx = state.pool().begin().await.map_err(AppError::Database)?;

    // Gather all session families before revoking so both DB and Redis revocations cover them.
    let session_families: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT token_family FROM user_sessions WHERE user_id = $1")
            .bind(&user.user_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(AppError::Database)?;

    let mut families = std::collections::BTreeSet::new();
    families.insert(user.token_family.clone());
    for fam in session_families {
        if !fam.is_empty() {
            families.insert(fam);
        }
    }

    sqlx::query(
        "UPDATE users
            SET is_active = false,
                deleted_at = NOW(),
                email = NULL,
                username = 'deleted_' || id,
                password_hash = NULL,
                github_access_token = NULL,
                mfa_secret = NULL,
                github_id = NULL,
                mfa_enabled = false,
                updated_at = NOW()
          WHERE id = $1",
    )
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    sqlx::query(
        "UPDATE user_sessions
            SET is_revoked = true, revocation_reason = 'account deleted'
          WHERE user_id = $1 AND is_revoked = false",
    )
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    // Revoke presenting access token jti + token family in DB.
    sqlx::query(
        "INSERT INTO token_revocations (id, jti, token_family, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (jti) DO NOTHING",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&user.jti)
    .bind(&user.token_family)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    for family in &families {
        sqlx::query(
            "INSERT INTO token_revocations (id, jti, token_family, expires_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(format!("deleted:{family}"))
        .bind(family)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    }

    sqlx::query(
        "DELETE FROM mfa_recovery_codes
          WHERE mfa_config_id IN (SELECT id FROM mfa_configurations WHERE user_id = $1)",
    )
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    sqlx::query("DELETE FROM mfa_configurations WHERE user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    sqlx::query("DELETE FROM auth_exchange_codes WHERE user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    sqlx::query("DELETE FROM github_installation_states WHERE user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    sqlx::query(
        "UPDATE account_deletion_requests
            SET status = 'cancelled', cancelled_at = NOW()
          WHERE user_id = $1 AND status = 'requested'",
    )
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    sqlx::query("DELETE FROM github_installations WHERE installed_by_user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    sqlx::query("DELETE FROM domain_verifications WHERE user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    sqlx::query(
        "UPDATE audit_jobs
            SET status = 'cancelled',
                cancel_requested = true,
                finished_at = NOW(),
                error_message = 'Account deleted'
          WHERE user_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    tx.commit().await.map_err(AppError::Database)?;

    if let Some(redis) = state.redis() {
        let _ = crate::services::auth::revoke_token_jti(redis, &user.jti, access_ttl).await;
        for family in &families {
            let _ = crate::services::auth::revoke_token_family(redis, family, family_ttl).await;
        }
    }

    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.user_id),
        if user.tenant_id.is_empty() {
            None
        } else {
            Some(user.tenant_id.as_str())
        },
        "account_deleted",
        None,
        None,
    )
    .await;

    let cookie_name = state.settings().auth_cookie_name.clone();
    let samesite = crate::api::auth::get_cookie_samesite(&state);
    let is_secure = crate::api::auth::is_cookie_secure(&state, samesite);

    let mut access_cookie = Cookie::build((cookie_name.clone(), ""))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    access_cookie.make_removal();

    let mut refresh_cookie = Cookie::build((format!("{cookie_name}_refresh"), ""))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    refresh_cookie.make_removal();

    let jar = jar.add(access_cookie).add(refresh_cookie);
    Ok((jar, Json(serde_json::json!({"status": "deleted"}))))
}

pub async fn list_github_repos(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let db_user = sqlx::query_as::<_, crate::models::User>("SELECT * FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_one(state.pool())
        .await
        .map_err(AppError::Database)?;

    // FC-AUTH-04 fix: Never fall back to operator PAT. If the user has no
    // linked GitHub account (or the stored token is blank/undecodable), return
    // `not_connected` immediately.  Falling back to `state.settings().github_token`
    // would expose the operator's private repository list to arbitrary users.
    let token = match db_user.github_access_token.as_deref() {
        Some(enc) if !enc.is_empty() => match state.crypto().decrypt_secret(enc) {
            Ok(t) if !t.is_empty() => t,
            _ => {
                return Ok(Json(serde_json::json!({
                    "status": "not_connected",
                    "message": "GitHub account not connected. Please sign in with GitHub.",
                    "repositories": []
                })));
            }
        },
        _ => {
            return Ok(Json(serde_json::json!({
                "status": "not_connected",
                "message": "GitHub account not connected. Please sign in with GitHub.",
                "repositories": []
            })));
        }
    };

    // security_s_16: `Client::new()` has no timeout, so a stalled peer
    // pins a connection from a small pool for as long as it likes. The
    // unauthenticated GitHub endpoints were the worst case: ~40 stalled
    // callbacks exhaust the pool.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default();
    let res = client.get("https://api.github.com/user/repos?sort=updated&per_page=100&affiliation=owner,collaborator,organization_member")
        .header("User-Agent", "Fire-Crow-Backend")
        .header("Accept", "application/vnd.github.v3+json")
        .header("Authorization", format!("Bearer {}", token))
        .send().await;

    let response = match res {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            let status = r.status();
            let body = r.text().await.unwrap_or_default();
            tracing::warn!(
                user_id = %user.user_id,
                http_status = status.as_u16(),
                body_len = body.len(),
                "GitHub API /user/repos returned non-success status"
            );
            return Ok(Json(serde_json::json!({
                "status": "github_error",
                "message": format!("GitHub API request failed (HTTP {})", status.as_u16()),
                "repositories": []
            })));
        }
        Err(e) => {
            tracing::warn!(
                user_id = %user.user_id,
                error = %e,
                "Failed to connect to GitHub API /user/repos"
            );
            return Ok(Json(serde_json::json!({
                "status": "network_error",
                "message": "Failed to connect to GitHub API. Please try again later.",
                "repositories": []
            })));
        }
    };

    let repos_json: Vec<serde_json::Value> = response.json().await.map_err(|e| {
        tracing::warn!(
            user_id = %user.user_id,
            error = %e,
            "Failed to parse GitHub /user/repos response"
        );
        AppError::Internal("Failed to parse GitHub repositories response".into())
    })?;

    let repositories: Vec<serde_json::Value> = repos_json
        .into_iter()
        .map(|repo| {
            serde_json::json!({
                "id": repo["id"],
                "name": repo["name"],
                "full_name": repo["full_name"],
                "clone_url": repo["clone_url"],
                "html_url": repo["html_url"],
                "private": repo["private"],
                "description": repo["description"],
                "default_branch": repo["default_branch"].as_str().unwrap_or("main"),
                "updated_at": repo["updated_at"]
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "status": "ok",
        "count": repositories.len(),
        "repositories": repositories
    })))
}

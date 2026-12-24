use super::session_response;
use crate::error::{AppError, Result};
use axum::extract::State;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use std::sync::Arc;

pub async fn login_mfa(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
    Json(payload): Json<serde_json::Value>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    let challenge = payload
        .get("mfa_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing MFA challenge".into()))?;
    let code = payload
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing MFA code".into()))?;

    // Signature + expiry + anti-replay (Redis with authoritative DB
    // fallback), then purpose: an access or refresh token presented here is
    // rejected, and a redeemed challenge can never be replayed.
    let claims = crate::services::auth::validate_token_with_anti_replay(
        challenge,
        &state.settings().secret_key,
        state.redis(),
        state.pool(),
    )
    .await?;
    crate::services::auth::require_token_type(
        &claims,
        crate::services::auth::TokenType::Mfachallenge,
    )?;

    let user: Option<crate::models::User> =
        sqlx::query_as::<_, crate::models::User>("SELECT * FROM users WHERE id = $1")
            .bind(&claims.claims.sub)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let user = user.ok_or(AppError::InvalidCredentials)?;
    if !user.is_active {
        return Err(AppError::Forbidden("Account is deactivated".into()));
    }
    // Challenges are only minted for MFA-enabled accounts. If MFA was
    // disabled between mint and redemption, fail closed — never downgrade to
    // a password-only session.
    if !user.mfa_enabled {
        return Err(AppError::Forbidden(
            "MFA is no longer enabled for this account".into(),
        ));
    }

    let rl_key = format!("mfa_login:{}", user.id);
    if crate::services::auth::check_login_lockout(state.pool(), &rl_key, 10, 5).await? {
        return Err(AppError::RateLimited);
    }

    let totp_ok = match user.mfa_secret.as_deref() {
        Some(encrypted) => match state.crypto().decrypt_secret(encrypted) {
            Ok(secret) => crate::services::mfa_service::MfaService::verify_totp(&secret, code),
            // Malformed secret state: TOTP cannot verify, but recovery
            // codes remain a valid second factor (never a bypass). Finding 8:
            // this fail-closed state (key rotation, corrupt row) used to be
            // silent — emit an event so it is visible in the audit trail.
            Err(e) => {
                let _ = crate::services::security_log::record_security_event(
                    state.pool(),
                    Some(&user.id),
                    None,
                    "mfa_secret_decrypt_failed",
                    Some(&serde_json::json!({ "reason": e.to_string() }).to_string()),
                    None,
                )
                .await;
                false
            }
        },
        None => false,
    };
    let factor_ok = if totp_ok {
        true
    } else {
        crate::api::routes_mfa::try_consume_recovery_code(state.pool(), &user.id, code).await?
    };
    if !factor_ok {
        let _ = crate::services::auth::record_login_failure(state.pool(), &rl_key).await;
        let _ = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.id),
            None,
            "mfa_login_failed",
            None,
            None,
        )
        .await;
        return Err(AppError::InvalidCredentials);
    }
    crate::services::auth::clear_login_failures(state.pool(), &rl_key).await?;

    // Single-use: retire the challenge family so the same challenge cannot
    // mint a second session (replay protection beyond the 5-minute TTL).
    let family = &claims.claims.token_family;
    let challenge_ttl = crate::services::auth::MFA_CHALLENGE_TTL_MINUTES * 60 + 3600;
    // Finding 7: validation above is a READ — two concurrent redemptions with
    // a valid code could both pass it and both reach session issuance.
    // consume_jti_once is atomic (SET NX / INSERT ... ON CONFLICT DO
    // NOTHING), so exactly one caller claims the challenge; the loser fails
    // with a replay error even though its factor verified.
    let claimed = crate::services::auth::consume_jti_once(
        state.redis(),
        state.pool(),
        &claims.claims.jti,
        family,
        challenge_ttl,
    )
    .await?;
    if !claimed {
        return Err(AppError::TokenRevoked);
    }
    if let Some(redis) = state.redis() {
        let _ =
            crate::services::auth::revoke_token_jti(redis, &claims.claims.jti, challenge_ttl).await;
        let _ = crate::services::auth::revoke_token_family(redis, family, challenge_ttl).await;
    }
    let _ = crate::services::auth::revoke_token_in_db(
        state.pool(),
        &claims.claims.jti,
        family,
        challenge_ttl,
    )
    .await;

    sqlx::query("UPDATE users SET last_login_at=$1 WHERE id=$2")
        .bind(chrono::Utc::now().naive_utc())
        .bind(&user.id)
        .execute(state.pool())
        .await
        .ok();
    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.id),
        None,
        "mfa_login_success",
        None,
        None,
    )
    .await;
    let tenant_id = user.tenant_id.clone().unwrap_or_default();
    session_response(
        &state,
        jar,
        &user.id,
        &user.username,
        &tenant_id,
        user.email.clone(),
    )
}

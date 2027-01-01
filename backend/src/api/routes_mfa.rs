use crate::error::{AppError, Result};
use crate::services::mfa_service::MfaService;
use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/enroll", post(enroll_mfa))
        .route("/activate", post(activate_mfa))
        .route("/verify", post(verify_mfa))
        .route("/recovery", post(use_recovery_code))
        .route("/regenerate-codes", post(regenerate_codes))
        .route("/disable", post(disable_mfa))
        .route("/status", get(mfa_status))
        .route("/admin/compliance", get(admin_compliance))
        .route("/admin/enforce", post(admin_enforce))
}

fn tenant_opt(tenant_id: &str) -> Option<&str> {
    if tenant_id.is_empty() {
        None
    } else {
        Some(tenant_id)
    }
}

fn parse_optional_json(body: &axum::body::Bytes) -> Result<serde_json::Value> {
    if body.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|_| AppError::BadRequest("Invalid JSON request body".into()))
}

/// Atomically verify a TOTP code and advance `mfa_configurations.last_totp_step`
/// so a valid 30-second code can never be replayed (`LOW-03`).
pub(crate) async fn consume_totp_step_once(
    pool: &sqlx::PgPool,
    user_id: &str,
    secret: &str,
    token: &str,
) -> Result<bool> {
    let Some(step) = MfaService::verify_totp_step(secret, token) else {
        return Ok(false);
    };
    let updated = sqlx::query(
        "UPDATE mfa_configurations
            SET last_totp_step = $1, last_verified_at = NOW()
          WHERE user_id = $2
            AND (last_totp_step IS NULL OR last_totp_step < $1)",
    )
    .bind(step)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(AppError::Database)?
    .rows_affected();
    Ok(updated == 1)
}

/// Revoke every active session family for `user_id` except `keep_family` so
/// MFA activation/deactivation immediately invalidates pre-change sessions.
async fn revoke_other_session_families(
    state: &crate::AppState,
    user_id: &str,
    keep_family: &str,
    reason: &str,
) -> Result<()> {
    let family_ttl = crate::services::auth::REFRESH_TOKEN_TTL_SECONDS + 3600;
    let revoked_families: Vec<String> = sqlx::query_scalar(
        "UPDATE user_sessions
            SET is_revoked = true, revocation_reason = $3
          WHERE user_id = $1 AND token_family <> $2 AND is_revoked = false
      RETURNING token_family",
    )
    .bind(user_id)
    .bind(keep_family)
    .bind(reason)
    .fetch_all(state.pool())
    .await
    .map_err(AppError::Database)?;
    for family in &revoked_families {
        crate::services::auth::revoke_token_in_db(
            state.pool(),
            &format!("mfa-change:{user_id}:{family}"),
            family,
            family_ttl,
        )
        .await?;
        if let Some(redis) = state.redis() {
            if let Err(e) =
                crate::services::auth::revoke_token_family(redis, family, family_ttl).await
            {
                tracing::error!(
                    "Failed to mirror MFA session revocation for family {family} in Redis: {e}"
                );
            }
        }
    }
    Ok(())
}

async fn verify_mfa_step_up(
    state: &crate::AppState,
    user_id: &str,
    db_user: &crate::models::User,
    payload: &serde_json::Value,
) -> Result<()> {
    let rl_key = format!("mfa_stepup:{user_id}");
    if crate::services::auth::check_login_lockout(state.pool(), &rl_key, 10, 5).await? {
        return Err(AppError::RateLimited);
    }

    let totp_code = payload
        .get("code")
        .or_else(|| payload.get("token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let recovery_code = payload
        .get("recovery_code")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let password = payload
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let verified = if let Some(code) = totp_code {
        let encrypted = db_user
            .mfa_secret
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("MFA not configured".into()))?;
        let secret = state.crypto().decrypt_secret(encrypted)?;
        consume_totp_step_once(state.pool(), user_id, &secret, code).await?
    } else if let Some(code) = recovery_code {
        try_consume_recovery_code(state.pool(), user_id, code).await?
    } else {
        // Never allow password-only step-up to bypass an active second factor.
        // Callers must present a valid TOTP code/token or recovery_code.
        return Err(AppError::Forbidden(
            "Step-up verification required: provide a TOTP code/token or recovery_code".into(),
        ));
    };

    // If a caller also supplied a password alongside the second factor, verify it too.
    let verified = if verified {
        if let Some(pw) = password {
            match db_user.password_hash.as_deref().filter(|h| !h.is_empty()) {
                Some(hash) => crate::services::auth::verify_password(pw, hash)?,
                None => false,
            }
        } else {
            true
        }
    } else {
        false
    };

    if verified {
        let _ = crate::services::auth::clear_login_failures(state.pool(), &rl_key).await;
        Ok(())
    } else {
        let _ = crate::services::auth::record_login_failure(state.pool(), &rl_key).await;
        Err(AppError::MfaVerificationFailed)
    }
}

pub async fn enroll_mfa(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    // HIGH-02: never silently overwrite an active MFA secret.
    let mfa_enabled: Option<bool> =
        sqlx::query_scalar("SELECT mfa_enabled FROM users WHERE id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    if mfa_enabled == Some(true) {
        return Err(AppError::Conflict(
            "MFA is already enabled. Disable MFA before enrolling a new secret.".into(),
        ));
    }

    let (secret, uri) =
        MfaService::generate_secret(&user.username, &state.settings().mfa_totp_issuer);
    // CRIT-07: the MFA secret must be stored encrypted, never in plaintext.
    let encrypted_secret = state.crypto().encrypt_secret(&secret)?;
    sqlx::query("UPDATE users SET mfa_secret = $1 WHERE id = $2")
        .bind(&encrypted_secret)
        .bind(&user.user_id)
        .execute(state.pool())
        .await
        .map_err(AppError::Database)?;
    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.user_id),
        tenant_opt(&user.tenant_id),
        "mfa_enrolled",
        None,
        None,
    )
    .await;
    Ok(Json(serde_json::json!({"secret": secret, "qr_uri": uri})))
}

pub async fn activate_mfa(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>> {
    let token = payload
        .get("token")
        .or_else(|| payload.get("code"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing MFA token".into()))?;
    let rl_key = format!("mfa_activate:{}", user.user_id);
    if crate::services::auth::check_login_lockout(state.pool(), &rl_key, 10, 5).await? {
        return Err(AppError::RateLimited);
    }
    let db_user: Option<crate::models::User> = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?;
    let db_user = db_user.ok_or_else(|| AppError::NotFound("User not found".into()))?;
    if db_user.mfa_enabled {
        return Err(AppError::Conflict(
            "MFA is already enabled. Disable MFA before activating a new secret.".into(),
        ));
    }
    let encrypted = db_user
        .mfa_secret
        .ok_or_else(|| AppError::BadRequest("MFA secret not set. Please enroll first.".into()))?;
    let secret = state.crypto().decrypt_secret(&encrypted)?;

    if let Some(step) = MfaService::verify_totp_step(&secret, token) {
        let _ = crate::services::auth::clear_login_failures(state.pool(), &rl_key).await;
        let (codes, code_hashes) =
            MfaService::generate_recovery_codes(state.settings().mfa_recovery_code_count);

        // MED-06: run activation atomically and use the returned config ID on
        // ON CONFLICT so recovery codes never fail with a foreign-key error.
        let mut tx = state.pool().begin().await.map_err(AppError::Database)?;

        sqlx::query("UPDATE users SET mfa_enabled = true WHERE id = $1")
            .bind(&user.user_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        let new_config_id = uuid::Uuid::new_v4().to_string();
        let config_id: String = sqlx::query_scalar(
            "INSERT INTO mfa_configurations (id, user_id, enabled, secret, backup_codes_consumed, last_totp_step, last_verified_at, created_at)
             VALUES ($1, $2, true, $3, 0, $5, $4, $4)
             ON CONFLICT (user_id) DO UPDATE
                 SET enabled = true,
                     secret = EXCLUDED.secret,
                     backup_codes_consumed = 0,
                     last_totp_step = EXCLUDED.last_totp_step,
                     last_verified_at = EXCLUDED.last_verified_at
             RETURNING id",
        )
        .bind(&new_config_id)
        .bind(&user.user_id)
        .bind(&encrypted)
        .bind(chrono::Utc::now().naive_utc())
        .bind(step)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        sqlx::query("DELETE FROM mfa_recovery_codes WHERE mfa_config_id = $1")
            .bind(&config_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        persist_recovery_codes_tx(&mut tx, &config_id, &code_hashes).await?;
        tx.commit().await.map_err(AppError::Database)?;

        revoke_other_session_families(&state, &user.user_id, &user.token_family, "mfa_activated")
            .await?;

        let _ = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.user_id),
            tenant_opt(&user.tenant_id),
            "mfa_activated",
            None,
            None,
        )
        .await;

        Ok(Json(
            serde_json::json!({"status": "activated", "backup_codes": codes}),
        ))
    } else {
        let _ = crate::services::auth::record_login_failure(state.pool(), &rl_key).await;
        Err(AppError::BadRequest(
            "Invalid MFA verification token".into(),
        ))
    }
}

pub async fn verify_mfa(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>> {
    let token = payload
        .get("token")
        .or_else(|| payload.get("code"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing MFA token".into()))?;

    // LOW-03: enforce the same 5-failure / 10-minute lockout as recovery codes.
    let rl_key = format!("mfa_verify:{}", user.user_id);
    if crate::services::auth::check_login_lockout(state.pool(), &rl_key, 10, 5).await? {
        return Err(AppError::RateLimited);
    }

    let db_user: Option<crate::models::User> = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?;
    let db_user = db_user.ok_or_else(|| AppError::BadRequest("MFA not configured".into()))?;
    if !db_user.mfa_enabled {
        return Err(AppError::BadRequest("MFA is not enabled".into()));
    }
    let encrypted = db_user
        .mfa_secret
        .ok_or_else(|| AppError::BadRequest("MFA not configured".into()))?;
    let secret = state.crypto().decrypt_secret(&encrypted)?;

    let is_valid = consume_totp_step_once(state.pool(), &user.user_id, &secret, token).await?;
    if is_valid {
        let _ = crate::services::auth::clear_login_failures(state.pool(), &rl_key).await;
    } else {
        let _ = crate::services::auth::record_login_failure(state.pool(), &rl_key).await;
    }
    Ok(Json(serde_json::json!({"valid": is_valid})))
}

pub async fn use_recovery_code(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>> {
    let code = payload
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing recovery code".into()))?;

    // HIGH-09: enforce a 5-failure / 10-minute lockout on recovery code guesses.
    let rl_key = format!("mfa_recovery:{}", user.user_id);
    if crate::services::auth::check_login_lockout(state.pool(), &rl_key, 10, 5).await? {
        return Err(AppError::RateLimited);
    }

    let mfa_config: Option<crate::models::MfaConfiguration> =
        sqlx::query_as("SELECT * FROM mfa_configurations WHERE user_id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;

    let mfa_config = mfa_config.ok_or_else(|| AppError::BadRequest("MFA not configured".into()))?;

    let unused: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM mfa_recovery_codes WHERE mfa_config_id = $1 AND used_at IS NULL",
    )
    .bind(&mfa_config.id)
    .fetch_one(state.pool())
    .await
    .map_err(AppError::Database)?;
    if unused.0 == 0 {
        return Err(AppError::BadRequest("No recovery codes available".into()));
    }

    // P0-A: consumption is delegated to the shared atomic helper so the
    // login-time redemption path and this endpoint cannot drift apart.
    if try_consume_recovery_code(state.pool(), &user.user_id, code).await? {
        crate::services::auth::clear_login_failures(state.pool(), &rl_key).await?;
        let _ = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.user_id),
            None,
            "mfa_recovery_code_used",
            None,
            None,
        )
        .await;
        Ok(Json(
            serde_json::json!({"valid": true, "message": "Recovery code used successfully"}),
        ))
    } else {
        let _ = crate::services::auth::record_login_failure(state.pool(), &rl_key).await;
        Err(AppError::BadRequest("Invalid recovery code".into()))
    }
}

pub async fn regenerate_codes(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>> {
    let payload = parse_optional_json(&body)?;
    let db_user: crate::models::User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?
        .ok_or_else(|| AppError::NotFound("User not found".into()))?;
    crate::middleware::auth::require_mfa_assurance(state.pool(), &user).await?;
    if db_user.mfa_enabled {
        verify_mfa_step_up(&state, &user.user_id, &db_user, &payload).await?;
    }

    let mfa_config: Option<crate::models::MfaConfiguration> =
        sqlx::query_as("SELECT * FROM mfa_configurations WHERE user_id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let mfa_config = mfa_config.ok_or_else(|| AppError::BadRequest("MFA not configured".into()))?;

    let (codes, code_hashes) =
        MfaService::generate_recovery_codes(state.settings().mfa_recovery_code_count);

    let mut tx = state.pool().begin().await.map_err(AppError::Database)?;
    sqlx::query("DELETE FROM mfa_recovery_codes WHERE mfa_config_id = $1")
        .bind(&mfa_config.id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    sqlx::query("UPDATE mfa_configurations SET backup_codes_consumed = 0 WHERE id = $1")
        .bind(&mfa_config.id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    persist_recovery_codes_tx(&mut tx, &mfa_config.id, &code_hashes).await?;
    tx.commit().await.map_err(AppError::Database)?;

    revoke_other_session_families(
        &state,
        &user.user_id,
        &user.token_family,
        "mfa_recovery_codes_regenerated",
    )
    .await?;

    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.user_id),
        tenant_opt(&user.tenant_id),
        "mfa_recovery_codes_regenerated",
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({"codes": codes})))
}

pub async fn disable_mfa(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>> {
    let payload = parse_optional_json(&body)?;
    let db_user: crate::models::User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?
        .ok_or_else(|| AppError::NotFound("User not found".into()))?;
    let mfa_enforced: bool = sqlx::query_scalar("SELECT mfa_enforced FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_one(state.pool())
        .await
        .map_err(AppError::Database)?;
    if mfa_enforced {
        return Err(AppError::Forbidden(
            "MFA is enforced by policy and cannot be disabled".into(),
        ));
    }
    crate::middleware::auth::require_mfa_assurance(state.pool(), &user).await?;
    if db_user.mfa_enabled {
        verify_mfa_step_up(&state, &user.user_id, &db_user, &payload).await?;
    }

    // HIGH-02: perform all MFA teardown deletes in a single transaction with no swallowed errors.
    let mut tx = state.pool().begin().await.map_err(AppError::Database)?;
    sqlx::query("UPDATE users SET mfa_enabled = false, mfa_secret = NULL WHERE id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    if let Some(cfg) = sqlx::query_as::<_, crate::models::MfaConfiguration>(
        "SELECT * FROM mfa_configurations WHERE user_id = $1",
    )
    .bind(&user.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::Database)?
    {
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE mfa_config_id = $1")
            .bind(&cfg.id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;
        sqlx::query("DELETE FROM mfa_configurations WHERE id = $1")
            .bind(&cfg.id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;
    }
    tx.commit().await.map_err(AppError::Database)?;

    revoke_other_session_families(&state, &user.user_id, &user.token_family, "mfa_disabled")
        .await?;

    let _ = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.user_id),
        tenant_opt(&user.tenant_id),
        "mfa_disabled",
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({"status": "disabled"})))
}

pub async fn mfa_status(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let flags: Option<(bool, bool)> =
        sqlx::query_as("SELECT mfa_enabled, mfa_enforced FROM users WHERE id = $1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let (enabled, mfa_enforced) = flags.unwrap_or((false, false));
    // Report the real number of unused recovery codes (was hardcoded to 8).
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mfa_recovery_codes rc \
         JOIN mfa_configurations cfg ON rc.mfa_config_id = cfg.id \
         WHERE cfg.user_id = $1 AND rc.used_at IS NULL",
    )
    .bind(&user.user_id)
    .fetch_one(state.pool())
    .await
    .map_err(AppError::Database)?;
    Ok(Json(serde_json::json!({
        "enabled": enabled,
        "mfa_enforced": mfa_enforced,
        "backup_codes_remaining": remaining
    })))
}

pub async fn admin_compliance(
    State(state): State<Arc<crate::AppState>>,
    _admin: crate::middleware::auth::AdminUser,
) -> Result<Json<serde_json::Value>> {
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE is_active=true")
        .fetch_one(state.pool())
        .await
        .map_err(AppError::Database)?;
    let (enabled,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM users WHERE is_active=true AND mfa_enabled=true")
            .fetch_one(state.pool())
            .await
            .map_err(AppError::Database)?;
    let rate = if total > 0 {
        (enabled as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    Ok(Json(
        serde_json::json!({"total_users": total, "mfa_enabled_count": enabled, "compliance_rate": rate}),
    ))
}

pub async fn admin_enforce(
    State(state): State<Arc<crate::AppState>>,
    _admin: crate::middleware::auth::AdminUser,
) -> Result<Json<serde_json::Value>> {
    // Actually enforce MFA for all active users rather than being a no-op.
    let affected = sqlx::query("UPDATE users SET mfa_enforced = true WHERE is_active = true")
        .execute(state.pool())
        .await
        .map_err(AppError::Database)?;
    Ok(Json(
        serde_json::json!({"status": "enforced", "users_affected": affected.rows_affected()}),
    ))
}

/// P0-A: shared recovery-code redemption, used by the authenticated recovery
/// endpoint and by login-time MFA redemption (`POST /auth/login/mfa`).
/// Returns `true` when a matching unused code was found and consumed; the
/// caller owns lockout/rate-limit policy so failures are counted uniformly.
pub(crate) async fn try_consume_recovery_code(
    pool: &sqlx::PgPool,
    user_id: &str,
    code: &str,
) -> Result<bool> {
    let mfa_config: Option<crate::models::MfaConfiguration> =
        sqlx::query_as("SELECT * FROM mfa_configurations WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .map_err(AppError::Database)?;
    let Some(mfa_config) = mfa_config else {
        return Ok(false);
    };
    let code_hash = crate::services::mfa_service::MfaService::hash_recovery_code(code);
    // Atomic single-use: the WHERE clause makes concurrent redemptions of the
    // same code race-safe — only one UPDATE can flip used_at.
    let consumed = sqlx::query(
        "UPDATE mfa_recovery_codes SET used_at = NOW()
          WHERE mfa_config_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(&mfa_config.id)
    .bind(&code_hash)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    if consumed.rows_affected() == 0 {
        return Ok(false);
    }
    // FC-RELEASE-017 (review finding 6): the counter increments atomically in
    // the database. The old read-modify-write bound `backup_codes_consumed + 1`
    // from a value fetched before the UPDATE, so concurrent redemptions of
    // different codes lost increments and the remaining-codes report drifted.
    // (Consumption itself was already safe: the `used_at IS NULL` UPDATE above
    // is the single-flight gate.)
    let _ = sqlx::query(
        "UPDATE mfa_configurations SET backup_codes_consumed = backup_codes_consumed + 1 WHERE id = $1",
    )
    .bind(&mfa_config.id)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    Ok(true)
}

async fn persist_recovery_codes_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    config_id: &str,
    code_hashes: &[String],
) -> Result<()> {
    for hash in code_hashes {
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO mfa_recovery_codes (id, mfa_config_id, code_hash) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(config_id)
        .bind(hash)
        .execute(&mut **tx)
        .await
        .map_err(AppError::Database)?;
    }
    Ok(())
}

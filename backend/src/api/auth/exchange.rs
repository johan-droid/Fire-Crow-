use super::{get_cookie_samesite, is_cookie_secure, session_response};
use crate::error::{AppError, Result};
use axum::body::to_bytes;
use axum::extract::{Query, Request, State};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::Arc;

pub async fn exchange_token(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
    Json(payload): Json<serde_json::Value>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    let code = payload
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing code".into()))?;
    let (user_id, username, _encrypted_access_token) =
        crate::services::auth::verify_and_consume_exchange_code(state.pool(), code, state.crypto())
            .await?
            .ok_or_else(|| AppError::BadRequest("Invalid or expired exchange code".into()))?;

    type ExchangeUserRow = (
        bool,
        Option<chrono::NaiveDateTime>,
        bool,
        Option<String>,
        Option<String>,
    );
    let db_user: Option<ExchangeUserRow> = sqlx::query_as(
        "SELECT is_active, deleted_at, mfa_enabled, tenant_id, email FROM users WHERE id = $1",
    )
    .bind(&user_id)
    .fetch_optional(state.pool())
    .await
    .map_err(AppError::Database)?;
    let Some((is_active, deleted_at, user_mfa_enabled, tenant_opt, email)) = db_user else {
        return Err(AppError::InvalidCredentials);
    };
    if !is_active || deleted_at.is_some() {
        return Err(AppError::Forbidden("Account is deactivated".into()));
    }
    let tenant_id = tenant_opt.unwrap_or_default();

    // P0-A (ZT-01-1 / ZT-01-5): cookies only; tokens are never echoed in the
    // body. An exchange code is only a *first* factor (it proves the caller
    // completed the upstream OAuth step), so an MFA-enabled account must still
    // redeem a second factor before a session is minted — otherwise GitHub
    // login would bypass TOTP entirely. Mirrors the login() MFA branch.
    if user_mfa_enabled {
        let (challenge, _) = crate::services::auth::create_mfa_challenge_token(
            &user_id,
            &username,
            &state.settings().secret_key,
            &tenant_id,
        )?;
        if let Err(e) = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user_id),
            None,
            "mfa_challenge_issued",
            Some("{\"via\":\"exchange\"}"),
            None,
        )
        .await
        {
            tracing::error!(
                "Failed to record mfa_challenge_issued security event for {}: {e}",
                user_id
            );
        }
        return Ok((
            jar,
            Json(serde_json::json!({
                "status": "mfa_required",
                "mfa_token": challenge,
                "username": username,
            })),
        ));
    }

    // `session_response` mints the shared-family token pair, records the session
    // family in `user_sessions`, and sets both cookies.
    session_response(&state, jar, &user_id, &username, &tenant_id, email).await
}

pub async fn refresh_token(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
    Json(payload): Json<serde_json::Value>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    // The refresh cookie is written as `{cookie}_refresh`; the literal
    // `refresh_token` name is accepted as a legacy fallback so sessions
    // minted before the cookie-name fix keep refreshing.
    let derived_name = format!("{}_refresh", state.settings().auth_cookie_name);
    let token = payload
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .or_else(|| jar.get(&derived_name).map(|c| c.value()))
        .or_else(|| jar.get("refresh_token").map(|c| c.value()))
        .unwrap_or("");
    // V1+V2: signature, `Refresh` purpose, single-use rotation, and session
    // liveness are enforced atomically. Replays fail closed (rotated families
    // are already retired; consumed jtis never re-validate); access tokens
    // presented here are rejected.
    let claims = crate::services::auth::consume_refresh_token(
        token,
        &state.settings().secret_key,
        state.redis(),
        state.pool(),
    )
    .await?;

    // Verify the account is still active and not deleted, and refresh tenant_id
    // from the database rather than trusting a potentially stale claim.
    let user_row: Option<(bool, Option<chrono::NaiveDateTime>, Option<String>)> =
        sqlx::query_as("SELECT is_active, deleted_at, tenant_id FROM users WHERE id = $1")
            .bind(&claims.claims.sub)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let Some((is_active, deleted_at, tenant_opt)) = user_row else {
        return Err(AppError::InvalidCredentials);
    };
    if !is_active || deleted_at.is_some() {
        return Err(AppError::Forbidden("Account is deactivated".into()));
    }

    // HIGH-01: preserve `token_family` across rotations so replaying an older
    // refresh token from this chain triggers family-wide revocation in
    // `consume_refresh_token`, invalidating the active successor session too.
    // The predecessor refresh `jti` was already consumed durably by
    // `consume_refresh_token`; extend the `user_sessions` expiry in place.
    let token_family = claims.claims.token_family.clone();
    let new_expires_at = chrono::Utc::now().naive_utc()
        + chrono::Duration::seconds(crate::services::auth::REFRESH_TOKEN_TTL_SECONDS);
    let updated = sqlx::query(
        "UPDATE user_sessions SET expires_at = $1 WHERE token_family = $2 AND is_revoked = false",
    )
    .bind(new_expires_at)
    .bind(&token_family)
    .execute(state.pool())
    .await
    .map_err(AppError::Database)?;
    if updated.rows_affected() == 0 {
        return Err(AppError::TokenRevoked);
    }

    let tenant_id = tenant_opt.unwrap_or_default();
    // Propagate session assurance strictly from the validated refresh token:
    // refresh rotation never upgrades `mfa_verified` from false to true.
    let amr = if claims.claims.amr.is_empty() {
        vec!["pwd".into()]
    } else {
        claims.claims.amr.clone()
    };
    let (access_token_str, _) = crate::services::auth::create_access_token_with_assurance(
        &claims.claims.sub,
        &claims.claims.username,
        &state.settings().secret_key,
        &tenant_id,
        &token_family,
        state.settings().jwt_access_token_expire_minutes,
        amr.clone(),
        claims.claims.mfa_verified,
        claims.claims.auth_time,
    )?;
    let (refresh_token_str, _) = crate::services::auth::create_refresh_token_with_assurance(
        &claims.claims.sub,
        &claims.claims.username,
        &state.settings().secret_key,
        &tenant_id,
        &token_family,
        amr,
        claims.claims.mfa_verified,
        claims.claims.auth_time,
    )?;

    let cookie_name = state.settings().auth_cookie_name.clone();
    let samesite = get_cookie_samesite(&state);
    let is_secure = is_cookie_secure(&state, samesite);
    let csrf_token =
        crate::services::csrf::derive_csrf_token(&state.settings().secret_key, &access_token_str);
    let access_cookie = Cookie::build((cookie_name.clone(), access_token_str.clone()))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();

    let refresh_cookie = Cookie::build((
        format!("{}_refresh", cookie_name),
        refresh_token_str.clone(),
    ))
    .path("/")
    .http_only(true)
    .secure(is_secure)
    .same_site(samesite)
    .build();

    let jar = jar.add(access_cookie).add(refresh_cookie);

    // P0-A (ZT-01-5, finding 5): tokens live only in HttpOnly cookies, like
    // every other session-issuing path — refresh bodies no longer echo them.
    Ok((
        jar,
        Json(serde_json::json!({
            "token_type": "bearer",
            "username": claims.claims.username,
            "user_id": claims.claims.sub,
            "csrf_token": csrf_token
        })),
    ))
}

pub async fn request_account_deletion(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let (deadline, token) = crate::services::deletion_lifecycle::request_deletion(
        state.pool(),
        &user.user_id,
        state.settings(),
    )
    .await?;
    let frontend = state.settings().frontend_url.trim_end_matches('/');
    Ok(Json(serde_json::json!({
        "status": "requested",
        "deadline": deadline,
        "cancel_url": format!("{}/account/deletion-cancel?token={}", frontend, token),
    })))
}

/// Cancel a deletion request. The `token` is a single-purpose capability bound
/// to the request; it must belong to the authenticated account and the request
/// must still be `requested`.
///
/// Accepts `token` from the JSON request body (`{"token": "..."}`), falling
/// back to the `?token=...` query parameter for backward compatibility.
///
/// This is a POST (state-changing), so it is CSRF-protected and cannot be
/// triggered by merely loading a link. The email confirmation link opens a
/// frontend confirmation page (a safe GET), which issues this POST only after
/// the user deliberately confirms.
pub async fn cancel_account_deletion(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Query(params): Query<OptionalCancelDeletionParams>,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>> {
    let body_token = if body.is_empty() {
        None
    } else {
        serde_json::from_slice::<CancelDeletionParams>(&body)
            .ok()
            .map(|p| p.token)
    };
    let token = body_token
        .or(params.token)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| AppError::BadRequest("Missing cancellation token".into()))?;
    let cancelled =
        crate::services::deletion_lifecycle::cancel_deletion(state.pool(), &user.user_id, &token)
            .await?;
    Ok(Json(serde_json::json!({
        "status": if cancelled { "cancelled" } else { "not_found" },
    })))
}

#[derive(serde::Deserialize)]
pub struct CancelDeletionParams {
    pub token: String,
}

#[derive(serde::Deserialize)]
pub struct OptionalCancelDeletionParams {
    pub token: Option<String>,
}

/// Resend delivery webhook.
///
/// Resend signs webhooks with an HMAC over the raw body using the configured
/// `RESEND_WEBHOOK_SECRET`. Only provider-confirmed terminal events transition
/// the delivery state machine:
///
/// - `email.delivered` → inbox delivery (trustworthy evidence, distinct from
///   mere provider acceptance `email.sent`, which is not recorded here).
/// - `email.bounced` / `email.complained` → failure.
///
/// The freeze-once-sent trigger plus the non-terminal guard make duplicate or
/// replayed webhooks safe: a `sent` record is never moved back, and an already
/// terminal delivery is ignored.
///
/// NOTE: Resend's exact webhook header names and signing canonicalization must
/// be confirmed against Resend's current documentation before enabling this in
/// production; this implementation follows the documented `t=`/`v1=` shape and
/// is unverified against a live Resend account.
pub async fn resend_webhook(
    State(state): State<Arc<crate::AppState>>,
    request: Request,
) -> Result<Json<serde_json::Value>> {
    let secret = state.settings().resend_webhook_secret.trim();
    if secret.is_empty() {
        return Err(AppError::Delivery(
            crate::error::DeliveryError::NotConfigured,
        ));
    }

    let (parts, body) = request.into_parts();
    let signature = parts
        .headers
        .get("resend-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let body_bytes = to_bytes(body, 1_000_000)
        .await
        .map_err(|_| AppError::BadRequest("Unable to read webhook body".into()))?
        .to_vec();

    if !verify_resend_signature_at(
        secret,
        signature,
        &body_bytes,
        chrono::Utc::now().timestamp(),
    ) {
        return Err(AppError::BadRequest(
            "Invalid Resend webhook signature".into(),
        ));
    }

    let event: serde_json::Value = serde_json::from_slice(&body_bytes)
        .map_err(|_| AppError::BadRequest("Invalid webhook payload".into()))?;
    let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let message_id = event
        .get("data")
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if message_id.is_empty() {
        return Err(AppError::BadRequest(
            "Webhook event missing message id".into(),
        ));
    }

    let (status, failure_class) = match event_type {
        "email.delivered" => ("sent", None),
        "email.bounced" | "email.complained" => ("failed", Some(event_type.to_string())),
        _ => return Ok(Json(serde_json::json!({"status": "ignored"}))),
    };

    let _ = sqlx::query(
        "UPDATE audit_deliveries
             SET status = $1, completed_at = NOW(), failure_class = $2
           WHERE provider_message_id = $3
             AND status NOT IN ('sent', 'failed')",
    )
    .bind(status)
    .bind(failure_class)
    .bind(message_id)
    .execute(state.pool())
    .await
    .map_err(AppError::Database)?;

    Ok(Json(serde_json::json!({"status": "processed"})))
}

/// Maximum allowed clock skew / replay window for Resend webhook timestamps.
const RESEND_WEBHOOK_MAX_SKEW_SECONDS: i64 = 300;

/// Verify a Resend webhook signature and enforce a ±300 second timestamp window.
pub(crate) fn verify_resend_signature_at(
    secret: &str,
    signature: &str,
    body: &[u8],
    now_ts: i64,
) -> bool {
    let Some((timestamp, _)) = parse_resend_signature(signature) else {
        return false;
    };
    let Ok(ts) = timestamp.parse::<i64>() else {
        return false;
    };
    let Some(delta) = now_ts.checked_sub(ts) else {
        return false;
    };
    if delta.saturating_abs() > RESEND_WEBHOOK_MAX_SKEW_SECONDS {
        return false;
    }
    verify_resend_signature(secret, signature, body)
}

/// Verify a Resend webhook signature.
///
/// Expects `Resend-Signature: t=<timestamp>,v1=<hex>` where `v1` is
/// HMAC-SHA256(secret, `"{timestamp}.{raw_body}"`).
pub(crate) fn verify_resend_signature(secret: &str, signature: &str, body: &[u8]) -> bool {
    let Some((timestamp, sig_hex)) = parse_resend_signature(signature) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Parse `t=<timestamp>,v1=<hex>` (order tolerant).
pub(crate) fn parse_resend_signature(signature: &str) -> Option<(&str, &str)> {
    let mut timestamp = None;
    let mut sig = None;
    for part in signature.split(',') {
        if let Some(ts) = part.strip_prefix("t=") {
            timestamp = Some(ts);
        } else if let Some(s) = part.strip_prefix("v1=") {
            sig = Some(s);
        }
    }
    timestamp.zip(sig)
}

/// HMAC-SHA256 type alias for webhook verification.
type HmacSha256 = Hmac<Sha256>;

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC key");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        format!(
            "t={timestamp},v1={}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn resend_timestamp_within_window_is_accepted() {
        let now = 1_750_000_000;
        let body = br#"{"type":"email.delivered","data":{"id":"msg_1"}}"#;
        let sig = sign("whsec_test", &(now - 299).to_string(), body);
        assert!(verify_resend_signature_at("whsec_test", &sig, body, now));

        let sig_future = sign("whsec_test", &(now + 300).to_string(), body);
        assert!(verify_resend_signature_at(
            "whsec_test",
            &sig_future,
            body,
            now
        ));
    }

    #[test]
    fn resend_timestamp_outside_window_or_invalid_is_rejected() {
        let now = 1_750_000_000;
        let body = br#"{"type":"email.delivered","data":{"id":"msg_1"}}"#;
        let stale = sign("whsec_test", &(now - 301).to_string(), body);
        assert!(!verify_resend_signature_at("whsec_test", &stale, body, now));

        let too_future = sign("whsec_test", &(now + 301).to_string(), body);
        assert!(!verify_resend_signature_at(
            "whsec_test",
            &too_future,
            body,
            now
        ));

        let bad_ts = sign("whsec_test", "not-a-timestamp", body);
        assert!(!verify_resend_signature_at(
            "whsec_test",
            &bad_ts,
            body,
            now
        ));
    }
}

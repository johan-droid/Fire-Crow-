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

    let db_user: Option<crate::models::User> = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(&user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?;
    let tenant_id = db_user
        .as_ref()
        .and_then(|u| u.tenant_id.clone())
        .unwrap_or_default();

    // P0-A (ZT-01-1 / ZT-01-5): cookies only; tokens are never echoed in the
    // body. An exchange code is only a *first* factor (it proves the caller
    // completed the upstream OAuth step), so an MFA-enabled account must still
    // redeem a second factor before a session is minted — otherwise GitHub
    // login would bypass TOTP entirely. Mirrors the login() MFA branch.
    let user_mfa_enabled = db_user.as_ref().map(|u| u.mfa_enabled).unwrap_or(false);
    if user_mfa_enabled {
        let (challenge, _) = crate::services::auth::create_mfa_challenge_token(
            &user_id,
            &username,
            &state.settings().secret_key,
            &tenant_id,
        )?;
        let _ = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user_id),
            None,
            "mfa_challenge_issued",
            Some("{\"via\":\"exchange\"}"),
            None,
        )
        .await;
        return Ok((
            jar,
            Json(serde_json::json!({
                "status": "mfa_required",
                "mfa_token": challenge,
                "username": username,
            })),
        ));
    }

    // `session_response` mints the shared-family token pair and both cookies.
    let email = db_user.as_ref().and_then(|u| u.email.clone());
    session_response(&state, jar, &user_id, &username, &tenant_id, email)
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

    // Rotation retires the whole predecessor family (including the previous
    // access token, which shares it since V2) with a TTL covering the
    // longest-lived token the family can hold.
    let old_family = claims.claims.token_family.clone();
    let family_ttl = crate::services::auth::REFRESH_TOKEN_TTL_SECONDS + 3600;
    if let Some(redis) = state.redis() {
        let _ = crate::services::auth::revoke_token_family(redis, &old_family, family_ttl).await;
    }
    let _ = crate::services::auth::revoke_token_in_db(
        state.pool(),
        &claims.claims.jti,
        &old_family,
        family_ttl,
    )
    .await;

    let new_family = uuid::Uuid::new_v4().to_string();
    let tenant_id = claims.claims.tenant_id.clone();
    let (access_token_str, _) = crate::services::auth::create_access_token(
        &claims.claims.sub,
        &claims.claims.username,
        &state.settings().secret_key,
        &tenant_id,
        &new_family,
        state.settings().jwt_access_token_expire_minutes,
    )?;
    let (refresh_token_str, _) = crate::services::auth::create_refresh_token(
        &claims.claims.sub,
        &claims.claims.username,
        &state.settings().secret_key,
        &tenant_id,
        &new_family,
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
    let base = state.settings().backend_base_url.trim_end_matches('/');
    Ok(Json(serde_json::json!({
        "status": "requested",
        "deadline": deadline,
        "cancel_url": format!("{}/auth/account/deletion-cancel?token={}", base, token),
    })))
}

/// Cancel a deletion request. The `token` is a single-purpose capability bound
/// to the request; it must belong to the authenticated account and the request
/// must still be `requested`.
///
/// This is a POST (state-changing), so it is CSRF-protected and cannot be
/// triggered by merely loading a link. The email confirmation link opens a
/// frontend confirmation page (a safe GET), which issues this POST only after
/// the user deliberately confirms.
pub async fn cancel_account_deletion(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Query(params): Query<CancelDeletionParams>,
) -> Result<Json<serde_json::Value>> {
    let cancelled = crate::services::deletion_lifecycle::cancel_deletion(
        state.pool(),
        &user.user_id,
        &params.token,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "status": if cancelled { "cancelled" } else { "not_found" },
    })))
}

#[derive(serde::Deserialize)]
pub struct CancelDeletionParams {
    pub token: String,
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

    if !verify_resend_signature(secret, signature, &body_bytes) {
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

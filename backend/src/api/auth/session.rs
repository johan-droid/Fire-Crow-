use super::{
    enforce_turnstile, get_cookie_samesite, is_cookie_secure, resolve_lockout_keys,
    session_response,
};
use crate::error::{AppError, Result};
use axum::extract::{ConnectInfo, State};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar};
use std::sync::Arc;

pub async fn login(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    connect_info: Option<ConnectInfo<std::net::SocketAddr>>,
    Json(payload): Json<serde_json::Value>,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    // P0-A (ZT-01-23): mandatory credential-abuse gate when enabled.
    enforce_turnstile(&state, &payload).await?;
    let username = payload
        .get("username")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = payload
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;
    let normalized = username.trim().to_lowercase();
    // P2-B (ZT-01-16): layered lockout — per-account (targeted brute force)
    // AND per verified client IP. The IP is derived through the trusted-proxy
    // rules, never blindly from spoofable headers.
    //
    // FC-RELEASE-017 (review findings 1+2, plus the independent-review catch
    // below): the extractor MUST be the bare `ConnectInfo` that
    // `into_make_service_with_connect_info` inserts — wrapping it in
    // `Extension` never matches, silently yields `None` on every request, and
    // would turn the attested path into a global `login_ip:unresolved` key.
    let peer_ip = connect_info.map(|ci| ci.0.ip());
    let client_ip = crate::middleware::cloudflare::resolve_client_ip(&headers, peer_ip);
    // P1-B follow-up: the per-IP lockout is only meaningful when `client_ip`
    // identifies a single client. When the peer is a shared ingress, every
    // user resolves to the SAME address, so an IP-keyed lockout becomes a
    // GLOBAL lockout. In that configuration the per-account key still
    // enforces the lockout and the 5/min rate limiter still throttles, so the
    // IP dimension is skipped rather than made global. When proxies ARE
    // configured the IP key is per-client and is enforced.
    let peer_is_proxy = peer_ip
        .map(|ip| {
            crate::middleware::cloudflare::is_cloudflare_peer(ip)
                || crate::middleware::cloudflare::is_trusted_proxy_ip(
                    ip,
                    crate::middleware::cloudflare::trusted_proxies(),
                )
        })
        .unwrap_or(false);
    // A raw (non-proxy) peer is the real client on a direct deploy, but it is
    // Render's SHARED ingress when TRUSTED_PROXY_CIDRS is empty — identical
    // for every caller, so an IP-keyed lockout there would be a global
    // lockout. The RENDER signal is the same one config.rs uses to warn about
    // this topology; without it we assume a direct deploy and keep the IP
    // dimension. (Other platforms with an unrecognized shared ingress keep the
    // existing coarse-but-spoof-proof posture; documented in the campaign
    // report.)
    // FC-RELEASE-017 (review findings 1+2): the per-IP lockout dimension exists
    // only when the client identity is PROVEN — the peer is a trusted proxy /
    // Cloudflare edge (so `client_ip` is XFF-derived through a trustworthy
    // hop), or the operator explicitly attests a direct deploy with
    // TRUST_DIRECT_PEER set to a truthy value (`1`/`true`/`yes`; presence
    // alone is NOT enough, so `TRUST_DIRECT_PEER=0` cannot enable it by
    // accident). Otherwise there is NO IP key at all (`None`):
    // behind an unrecognized shared ingress the peer address is identical
    // for every caller, so an IP key would be a GLOBAL lockout; and aliasing
    // the IP key to the account key double-records each failure and halves
    // the documented limit. The per-account key and the rate limiter still
    // enforce in every topology. This rule subsumes the old RENDER
    // special-case: a shared ingress peer is simply never a proven client.
    let direct_peer_trusted = std::env::var("TRUST_DIRECT_PEER")
        .map(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let (lockout_key, ip_lockout_key) =
        resolve_lockout_keys(peer_is_proxy, direct_peer_trusted, &client_ip, &normalized);
    for key in std::iter::once(&lockout_key).chain(ip_lockout_key.as_ref()) {
        if crate::services::auth::check_login_lockout(
            state.pool(),
            key,
            state.settings().login_failure_window_minutes,
            state.settings().login_failure_limit,
        )
        .await?
        {
            if let Err(e) = crate::services::security_log::record_security_event(
                state.pool(),
                None,
                None,
                "login_lockout",
                // P2-D companion (finding 6): the key embeds the submitted
                // username, which is attacker-controlled — build the JSON
                // through serde so quotes/backslashes can't forge the field.
                Some(&serde_json::json!({ "key": key }).to_string()),
                None,
            )
            .await
            {
                tracing::error!("Failed to record login_lockout security event: {e}");
            }
            return Err(AppError::AccountLocked);
        }
    }
    let user: Option<crate::models::User> = sqlx::query_as::<_, crate::models::User>(
        "SELECT * FROM users WHERE LOWER(username)=$1 OR LOWER(email)=$1",
    )
    .bind(&normalized)
    .fetch_optional(state.pool())
    .await
    .map_err(AppError::Database)?;
    let user = match user {
        Some(u) => u,
        None => {
            crate::services::auth::record_login_failure(state.pool(), &lockout_key).await?;
            // The IP dimension records only when it exists (`Some`): recording
            // an aliased-or-shared key twice is exactly the double-count and
            // global-lockout defects this resolution removed.
            if let Some(ip_key) = &ip_lockout_key {
                if let Err(e) =
                    crate::services::auth::record_login_failure(state.pool(), ip_key).await
                {
                    tracing::error!("Failed to record IP login failure: {e}");
                }
            }
            if let Err(e) = crate::services::security_log::record_security_event(
                state.pool(),
                None,
                None,
                "login_failed",
                // FC-RELEASE-017 (independent review): built through serde like
                // the neighboring lockout event — one refactor away from an
                // injection if this ever stops being an IpAddr/`"unresolved"`.
                Some(
                    &serde_json::json!({ "identifier_found": false, "ip": client_ip }).to_string(),
                ),
                None,
            )
            .await
            {
                tracing::error!("Failed to record login_failed security event: {e}");
            }
            return Err(AppError::InvalidCredentials);
        }
    };
    let deleted_at: Option<chrono::NaiveDateTime> =
        sqlx::query_scalar("SELECT deleted_at FROM users WHERE id = $1")
            .bind(&user.id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?
            .flatten();
    if !user.is_active || deleted_at.is_some() {
        crate::services::auth::record_login_failure(state.pool(), &lockout_key).await?;
        if let Some(ip_key) = &ip_lockout_key {
            if let Err(e) = crate::services::auth::record_login_failure(state.pool(), ip_key).await
            {
                tracing::error!("Failed to record IP login failure: {e}");
            }
        }
        if let Err(e) = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.id),
            None,
            "login_failed",
            Some("{\"reason\":\"deactivated\"}"),
            None,
        )
        .await
        {
            tracing::error!("Failed to record login_failed security event: {e}");
        }
        return Err(AppError::Forbidden("Account is deactivated".into()));
    }
    let password_hash = user.password_hash.as_deref().unwrap_or("");
    if !crate::services::auth::verify_password(password, password_hash)? {
        crate::services::auth::record_login_failure(state.pool(), &lockout_key).await?;
        if let Some(ip_key) = &ip_lockout_key {
            if let Err(e) = crate::services::auth::record_login_failure(state.pool(), ip_key).await
            {
                tracing::error!("Failed to record IP login failure: {e}");
            }
        }
        if let Err(e) = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.id),
            None,
            "login_failed",
            Some("{\"reason\":\"bad_password\"}"),
            None,
        )
        .await
        {
            tracing::error!("Failed to record login_failed security event: {e}");
        }
        return Err(AppError::InvalidCredentials);
    }
    crate::services::auth::clear_login_failures(state.pool(), &lockout_key).await?;
    if let Some(ip_key) = &ip_lockout_key {
        crate::services::auth::clear_login_failures(state.pool(), ip_key).await?;
    }

    // P0-A (ZT-01-1/5): an MFA-enabled account gets a short-lived,
    // single-purpose challenge — NOT a session. No cookies are set and no
    // access/refresh token exists; the full session is minted only by
    // `POST /auth/login/mfa` after the second factor verifies.
    if user.mfa_enabled {
        let tenant_id = user.tenant_id.clone().unwrap_or_default();
        let (challenge, _) = crate::services::auth::create_mfa_challenge_token(
            &user.id,
            &user.username,
            &state.settings().secret_key,
            &tenant_id,
        )?;
        if let Err(e) = crate::services::security_log::record_security_event(
            state.pool(),
            Some(&user.id),
            None,
            "mfa_challenge_issued",
            None,
            None,
        )
        .await
        {
            tracing::error!("Failed to record mfa_challenge_issued security event: {e}");
        }
        return Ok((
            jar,
            Json(serde_json::json!({
                "status": "mfa_required",
                "mfa_token": challenge,
                "username": user.username,
            })),
        ));
    }

    if let Err(e) = sqlx::query("UPDATE users SET last_login_at=$1 WHERE id=$2")
        .bind(chrono::Utc::now().naive_utc())
        .bind(&user.id)
        .execute(state.pool())
        .await
    {
        tracing::error!("Failed to update last_login_at for {}: {e}", user.id);
    }
    if let Err(e) = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.id),
        None,
        "login_success",
        None,
        None,
    )
    .await
    {
        tracing::error!("Failed to record login_success security event: {e}");
    }
    let tenant_id = user.tenant_id.clone().unwrap_or_default();
    session_response(
        &state,
        jar,
        &user.id,
        &user.username,
        &tenant_id,
        user.email.clone(),
    )
    .await
}

// P0-A (ZT-01-1): redeem an MFA challenge for a full session. The challenge
// is HMAC-signed, purpose-bound (`Mfachallenge` — rejected for both Access
// and Refresh), short-lived, and single-use. The second factor is a TOTP
// code or an unused recovery code; there is no password-only path here.

pub async fn logout(
    State(state): State<Arc<crate::AppState>>,
    jar: CookieJar,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<(CookieJar, Json<serde_json::Value>)> {
    // V2: logout revokes the whole session family, not just the presenting
    // token. The family TTL must cover the refresh lifetime (7 days), not
    // just the access lifetime — otherwise a logged-out refresh token would
    // resurrect the session after the record expired. Both stores are
    // written so revocation survives a Redis failover in either direction.
    // Post-V2 sessions share one family across both tokens; pre-V2 sessions
    // have disjoint families, so their refresh token is only killed when it
    // next rotates into a shared family (bounded by its 7-day expiry).
    let access_ttl = state.settings().jwt_access_token_expire_minutes * 60;
    let family_ttl = crate::services::auth::REFRESH_TOKEN_TTL_SECONDS + 3600;
    if let Some(redis) = state.redis() {
        if let Err(e) = crate::services::auth::revoke_token_jti(redis, &user.jti, access_ttl).await
        {
            tracing::error!("Failed to revoke token JTI in Redis during logout: {e}");
        }
        if let Err(e) =
            crate::services::auth::revoke_token_family(redis, &user.token_family, family_ttl).await
        {
            tracing::error!("Failed to revoke token family in Redis during logout: {e}");
        }
    }
    crate::services::auth::revoke_token_in_db(
        state.pool(),
        &user.jti,
        &user.token_family,
        family_ttl,
    )
    .await?;
    sqlx::query(
        "UPDATE user_sessions
            SET is_revoked = true, revocation_reason = 'logout'
          WHERE token_family = $1 AND is_revoked = false",
    )
    .bind(&user.token_family)
    .execute(state.pool())
    .await
    .map_err(AppError::Database)?;

    // Also revoke the refresh cookie's token_family if it differs from the
    // access token's family (e.g., pre-V2 or mismatched cookie pair).
    let cookie_name = state.settings().auth_cookie_name.clone();
    let refresh_cookie_name = format!("{cookie_name}_refresh");
    if let Some(refresh_val) = jar
        .get(&refresh_cookie_name)
        .or_else(|| jar.get("refresh_token"))
        .map(|c| c.value().to_string())
    {
        if let Ok(refresh_data) =
            crate::services::auth::validate_token(&refresh_val, &state.settings().secret_key)
        {
            if refresh_data.claims.token_type == crate::services::auth::TokenType::Refresh
                && refresh_data.claims.sub == user.user_id
                && refresh_data.claims.token_family != user.token_family
            {
                let refresh_family = refresh_data.claims.token_family;
                if let Some(redis) = state.redis() {
                    if let Err(e) = crate::services::auth::revoke_token_family(
                        redis,
                        &refresh_family,
                        family_ttl,
                    )
                    .await
                    {
                        tracing::error!(
                            "Failed to revoke refresh token family in Redis during logout: {e}"
                        );
                    }
                }
                crate::services::auth::revoke_token_in_db(
                    state.pool(),
                    &refresh_data.claims.jti,
                    &refresh_family,
                    family_ttl,
                )
                .await?;
                sqlx::query(
                    "UPDATE user_sessions
                        SET is_revoked = true, revocation_reason = 'logout'
                      WHERE token_family = $1 AND is_revoked = false",
                )
                .bind(&refresh_family)
                .execute(state.pool())
                .await
                .map_err(AppError::Database)?;
            }
        }
    }

    if let Err(e) = crate::services::security_log::record_security_event(
        state.pool(),
        Some(&user.user_id),
        None,
        "logout",
        None,
        None,
    )
    .await
    {
        tracing::error!("Failed to record logout security event: {e}");
    }

    let samesite = get_cookie_samesite(&state);
    let is_secure = is_cookie_secure(&state, samesite);
    let mut access_cookie = Cookie::build((cookie_name.clone(), ""))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    access_cookie.make_removal();

    let mut refresh_cookie = Cookie::build((format!("{}_refresh", cookie_name), ""))
        .path("/")
        .http_only(true)
        .secure(is_secure)
        .same_site(samesite)
        .build();
    refresh_cookie.make_removal();

    let jar = jar.add(access_cookie).add(refresh_cookie);
    Ok((jar, Json(serde_json::json!({"status": "logged_out"}))))
}

pub async fn get_me(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let db_user: Option<crate::models::User> =
        sqlx::query_as::<_, crate::models::User>("SELECT * FROM users WHERE id=$1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?;
    let db_user = db_user.ok_or_else(|| AppError::NotFound("User not found".into()))?;
    Ok(Json(
        serde_json::json!({"user_id": db_user.id, "username": db_user.username, "email": db_user.email, "is_active": db_user.is_active, "credit_balance": db_user.credit_balance}),
    ))
}

pub async fn get_session(
    State(_state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    Ok(Json(
        serde_json::json!({"user_id": user.user_id, "username": user.username, "session_valid": true}),
    ))
}

pub async fn get_activities(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<crate::models::UserActivityEvent>>> {
    crate::services::user_activity::list_user_activities(state.pool(), &user.user_id, 50)
        .await
        .map(Json)
}

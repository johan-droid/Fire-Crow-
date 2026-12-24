use super::enforce_turnstile;
use crate::error::{AppError, Result};
use axum::extract::State;
use axum::Json;
use std::sync::Arc;

pub async fn register(
    State(state): State<Arc<crate::AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>> {
    // P0-A (ZT-01-23): registration is a credential-abuse surface too.
    enforce_turnstile(&state, &payload).await?;
    let username = payload
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    if username.is_empty()
        || username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest(
            "Username must be 1-64 alphanumeric characters, underscores, or hyphens".into(),
        ));
    }

    let password = payload
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;
    let email_input = payload.get("email").and_then(|v| v.as_str()).unwrap_or("");
    let email = if email_input.trim().is_empty() {
        format!("{}@local.firecrow", username.to_lowercase())
    } else {
        email_input.trim().to_lowercase()
    };

    if password.len() < 10 {
        return Err(AppError::BadRequest(
            "Password must be at least 10 characters".into(),
        ));
    }
    let password_hash = crate::services::auth::hash_password(password)?;
    let user_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().naive_utc();
    let insert_res = sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, is_active, credit_balance, created_at) VALUES ($1,$2,$3,$4,true,0.0,$5)",
    )
    .bind(&user_id)
    .bind(username)
    .bind(&email)
    .bind(password_hash)
    .bind(now)
    .execute(state.pool())
    .await;

    match insert_res {
        Ok(_) => {
            crate::services::security_log::record_security_event(
                state.pool(),
                Some(&user_id),
                None,
                "user_registered",
                None,
                None,
            )
            .await
            .ok();

            // Welcome email: sent only after the account-creation transaction
            // succeeds, to the address on file. A synthetic @local.firecrow
            // address is not a real inbox, and without a configured frontend
            // origin we cannot build a working console link — in both cases the
            // account is still created and no email is attempted.
            let app_base_url = state.settings().frontend_url.trim();
            if !email.ends_with("@local.firecrow") && !app_base_url.is_empty() {
                if let Some(mailer) =
                    crate::services::email::EmailService::from_settings(state.settings())
                {
                    let message = crate::services::account_email_templates::welcome_email(
                        app_base_url,
                        username,
                    );
                    // Reuse the tested transport + idempotency key: the key is
                    // derived from the account id, so a repeated register cannot
                    // double-send. Email failure never rolls back the account.
                    let artifact = crate::services::email_artifact::EmailArtifact {
                        schema_version: 1,
                        execution_id: format!("welcome-{}", user_id),
                        attempt_number: 1,
                        subject: message.subject,
                        text_body: message.text_body,
                        html_body: message.html_body,
                    };
                    let _ = mailer.send_artifact(&email, &artifact).await;
                }
            }

            Ok(Json(
                serde_json::json!({"user_id": user_id, "username": username, "email": email}),
            ))
        }
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => Err(
            AppError::Conflict("An account with this username or email already exists".into()),
        ),
        Err(e) => Err(AppError::Database(e)),
    }
}

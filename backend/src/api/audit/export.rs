use super::require_owned_job;
use crate::error::{AppError, Result};
use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;

pub async fn email_execution_report(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Path((job_id, execution_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>> {
    use crate::services::email::EmailService;

    // Ownership first: never reveal that somebody else's execution exists, and
    // never send them a report.
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;

    // The recipient is the authenticated account's own address. It comes from
    // the application database, never from the request, scanner output, or model
    // output, so no untrusted input can redirect a report.
    let recipient: String =
        sqlx::query_as::<_, (Option<String>,)>("SELECT email FROM users WHERE id=$1")
            .bind(&user.user_id)
            .fetch_optional(state.pool())
            .await
            .map_err(AppError::Database)?
            .and_then(|(email,)| email)
            .filter(|email| !email.trim().is_empty())
            .ok_or_else(|| {
                AppError::BadRequest("No email address on file for this account".into())
            })?;

    // Resolve the execution and its finalized report *before* touching the mail
    // configuration. A running execution is a 409 about the audit, and must not
    // be masked by an unrelated 501 about the server's SMTP setup.
    let artifact = crate::orchestrator::delivery::finalized_email_artifact(
        state.pool(),
        &job_id,
        &execution_id,
    )
    .await?;

    // An unconfigured mail server is reported honestly rather than as a queued
    // message that will never be sent.
    let Some(mailer) = EmailService::from_settings(state.settings()) else {
        return Err(AppError::Delivery(
            crate::error::DeliveryError::NotConfigured,
        ));
    };

    let (outcome, delivery_version) =
        crate::orchestrator::delivery::deliver_execution_email_with_version(
            state.pool(),
            &job_id,
            &execution_id,
            &recipient,
            &mailer,
            &artifact,
        )
        .await?;

    let status = crate::orchestrator::delivery::delivery_state(
        state.pool(),
        &crate::orchestrator::delivery::DeliveryKey {
            execution_id: execution_id.clone(),
            channel: crate::orchestrator::delivery::CHANNEL_EMAIL,
            destination_ref: recipient.clone(),
            delivery_version,
        },
    )
    .await?;

    Ok(Json(serde_json::json!({
        "status": match outcome {
            crate::orchestrator::delivery::DeliveryOutcome::Sent => "sent",
            crate::orchestrator::delivery::DeliveryOutcome::AlreadySent => "already_sent",
        },
        "execution_id": execution_id,
        "delivery_status": status,
        // The address is the caller's own; no audit content is echoed back.
        "recipient": recipient,
    })))
}

use crate::error::{AppError, Result};
use axum::{
    routing::{get, post},
    Router,
};
use std::sync::Arc;

pub mod export;
pub mod report;
pub mod sbom;
pub mod status;
pub mod submit;

pub use export::*;
pub use report::*;
pub use sbom::*;
pub use status::*;
pub use submit::*;

/// Centralized IDOR ownership gate for job-scoped endpoints.
/// Returns `404 Not Found` for both nonexistent and foreign jobs so existence
/// is never disclosed cross-user.
pub(crate) async fn require_owned_job(
    pool: &sqlx::PgPool,
    job_id: &str,
    user_id: &str,
) -> Result<crate::models::AuditJob> {
    sqlx::query_as::<_, crate::models::AuditJob>(
        "SELECT * FROM audit_jobs WHERE id = $1 AND user_id = $2",
    )
    .bind(job_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?
    .ok_or_else(|| AppError::NotFound("Job not found".into()))
}

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/submit", post(submit_audit))
        .route("/jobs", get(list_jobs))
        .route("/privacy-logs", get(list_privacy_logs))
        .route("/job/:job_id", get(get_job_detail).delete(cancel_job))
        .route("/job/:job_id/retry", post(retry_job))
        .route("/job/:job_id/phases", get(get_job_phases))
        .route("/job/:job_id/progress", get(get_job_progress))
        // Phase 19.6: the attempt history. Retries are never flattened into
        // one mutable audit — each execution is listed with its own status,
        // snapshot, coverage, and delivery outcome.
        .route("/job/:job_id/executions", get(list_job_executions))
        .route("/job/:job_id/report", get(download_report))
        // Deterministic CycloneDX 1.5 SBOM derived from the canonical audit.
        .route("/job/:job_id/sbom", get(download_sbom))
        // Historical reports are addressed by execution id explicitly, so a
        // retry can never be mistaken for the attempt the caller wants.
        .route(
            "/job/:job_id/execution/:execution_id/report",
            get(download_execution_report),
        )
        .route(
            "/job/:job_id/execution/:execution_id/sbom",
            get(download_execution_sbom),
        )
        // Deterministic cross-scanner correlation & attack-path graph derived
        // strictly from the execution's persisted canonical findings.
        .route(
            "/job/:job_id/execution/:execution_id/graph",
            get(get_execution_graph),
        )
        // The AI narrative is addressed the same way, and only alongside the
        // execution it explains. There is deliberately no job-level "narrative"
        // route: one would have to pick an attempt, and a retried job has one
        // narrative per attempt.
        .route(
            "/job/:job_id/execution/:execution_id/narrative",
            get(download_execution_narrative).post(generate_execution_narrative),
        )
        // Delivery is execution-scoped. A job-level email route is ambiguous by
        // construction: a retried job has one report per attempt, so the route
        // would have to guess which attempt the caller meant.
        .route(
            "/job/:job_id/execution/:execution_id/email",
            post(email_execution_report),
        )
}

use super::require_owned_job;
use crate::error::{AppError, Result};
use crate::schemas::audit_api::*;
use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;

pub async fn list_jobs(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<JobResponse>>> {
    let jobs: Vec<crate::models::AuditJob> = sqlx::query_as::<_, crate::models::AuditJob>(
        "SELECT * FROM audit_jobs WHERE user_id=$1 ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&user.user_id)
    .fetch_all(state.pool())
    .await
    .map_err(AppError::Database)?;
    Ok(Json(jobs.into_iter().map(JobResponse::from).collect()))
}

pub async fn get_job_detail(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<JobDetailResponse>> {
    let job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;
    // Phase 12.1: the API reconstructs the audit from the latest execution,
    // never by mixing attempts. Findings come from the attempt the pipeline
    // finalized; the execution summary below is read from the same persisted
    // rows (`audit_executions`, `audit_scanner_runs`, canonical JSON).
    let findings: Vec<crate::models::FindingModel> =
        sqlx::query_as::<_, crate::models::FindingModel>(
            "SELECT f.* FROM findings f
              WHERE f.job_id=$1
                AND (f.execution_id = (SELECT id FROM audit_executions
                                       WHERE job_id=$1 ORDER BY attempt_number DESC LIMIT 1)
                     OR (f.execution_id IS NULL
                         AND NOT EXISTS (SELECT 1 FROM audit_executions WHERE job_id=$1)))",
        )
        .bind(&job_id)
        .fetch_all(state.pool())
        .await
        .map_err(AppError::Database)?;
    let execution: Option<crate::orchestrator::execution::AuditExecution> =
        sqlx::query_as::<_, crate::orchestrator::execution::AuditExecution>(
            "SELECT * FROM audit_executions WHERE job_id=$1 ORDER BY attempt_number DESC LIMIT 1",
        )
        .bind(&job_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?;
    let mut detail = JobDetailResponse {
        job: JobResponse::from(job),
        findings: findings.into_iter().map(FindingResponse::from).collect(),
        execution_id: None,
        attempt_number: None,
        canonical_json: None,
    };
    if let Some(exec) = execution {
        detail.execution_id = Some(exec.id);
        detail.attempt_number = Some(exec.attempt_number);
        detail.canonical_json = exec.canonical_json;
    }
    Ok(Json(detail))
}

/// Backend-owned, persisted scanner execution progress for the latest attempt.
/// The frontend never calculates scanner status or progress itself.
pub async fn get_job_progress(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<crate::scanners::agent::AuditProgress>> {
    let job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;
    let progress =
        crate::scanners::agent::load_progress(state.pool(), &job_id, job.status.as_str()).await?;
    Ok(Json(progress))
}

pub async fn cancel_job(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    // Phase 12: cancellation is a *request*, not a terminal write.
    //
    // This endpoint used to set `status='cancelled'` directly, which let the API
    // move an audit to a terminal state while its worker was still mid-pipeline.
    // The worker would then keep scanning and persisting, and whichever writer
    // ran last decided the outcome — a timing race. Now the request is recorded
    // and the owning execution decides, inside its finalization transaction:
    // a cancellation that arrives before finalization always wins, and one that
    // arrives after the audit is already terminal finds nothing to cancel.
    //
    // Only queued/running audits can be cancelled; a finished audit is immutable.
    let result = sqlx::query(
        "UPDATE audit_jobs SET cancel_requested=true, cancel_requested_at=$1
         WHERE id=$2 AND user_id=$3 AND status IN ('queued','running')",
    )
    .bind(chrono::Utc::now().naive_utc())
    .bind(&job_id)
    .bind(&user.user_id)
    .execute(state.pool())
    .await
    .map_err(AppError::Database)?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound(
            "Job not found, already finished, or access denied".into(),
        ));
    }
    crate::orchestrator::broadcast_job_progress(state.pool(), &job_id).await;
    Ok(Json(
        serde_json::json!({"status": "cancellation_requested"}),
    ))
}

pub async fn retry_job(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    // Phase 12.1 retry: cancelled/failed/partial/engine_unavailable becomes
    // runnable again; the previous execution stays immutable and the retry is
    // a *new* execution (attempt N+1). Terminal completed/partial successes
    // are historical records and are never reopened by a retry — partial
    // retries through the same path when fresh evidence is wanted.
    //
    // State check, installation usability check, quota enforcement, and UPDATE
    // run atomically inside a per-user advisory-locked transaction (matching
    // `create_audit_job_inner`).
    let max_active = state.settings().max_active_jobs_per_user.max(1) as i64;
    let max_scans_per_hour = state.settings().max_scans_per_hour_per_user.max(1);
    let mut tx = state.pool().begin().await.map_err(AppError::Database)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    let job_row: Option<(crate::models::JobStatus, Option<i64>)> = sqlx::query_as(
        "SELECT status, github_installation_id FROM audit_jobs WHERE id=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(&job_id)
    .bind(&user.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    let Some((status, installation_id)) = job_row else {
        return Err(AppError::NotFound("Job not found".into()));
    };
    if matches!(
        status,
        crate::models::JobStatus::Completed
            | crate::models::JobStatus::Running
            | crate::models::JobStatus::Queued
    ) {
        return Err(AppError::Conflict(format!(
            "job {} is {} and cannot be retried",
            job_id,
            status.as_str()
        )));
    }
    if let Some(inst_id) = installation_id {
        let usable = if inst_id > 0 {
            sqlx::query_scalar::<_, bool>(
                "SELECT (installed_by_user_id = $2 AND NOT suspended)
                   FROM github_installations
                  WHERE installation_id = $1",
            )
            .bind(inst_id)
            .bind(&user.user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::Database)?
            .unwrap_or(false)
        } else {
            false
        };
        if !usable {
            return Err(AppError::Forbidden(
                "The GitHub installation authorizing this job is suspended or no longer connected"
                    .into(),
            ));
        }
    }
    // Refuse while an execution is still running: a retry must be a new
    // attempt, never a second concurrent owner of the same audit.
    let live_execs: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_executions WHERE job_id=$1 AND status='running'",
    )
    .bind(&job_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if live_execs.0 > 0 {
        return Err(AppError::Conflict(format!(
            "job {job_id} already has a running execution"
        )));
    }
    let active_jobs: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_jobs WHERE user_id=$1 AND status IN ('queued','running')",
    )
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if active_jobs.0 >= max_active {
        return Err(AppError::Conflict(format!(
            "too many active audits ({live_0}/{max_active}); wait for one to finish or cancel it",
            live_0 = active_jobs.0,
        )));
    }
    let window_start = (chrono::Utc::now() - chrono::Duration::hours(1)).naive_utc();
    let hourly: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_jobs WHERE user_id=$1 AND status != 'cancelled' AND created_at > $2",
    )
    .bind(&user.user_id)
    .bind(window_start)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if hourly.0 >= max_scans_per_hour {
        return Err(AppError::RateLimited);
    }
    let result = sqlx::query(
        "UPDATE audit_jobs SET status='queued', cancel_requested=false,
                cancel_requested_at=NULL, error_message=NULL
          WHERE id=$1 AND user_id=$2
            AND status IN ('failed','cancelled','partial','engine_unavailable')",
    )
    .bind(&job_id)
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if result.rows_affected() == 0 {
        return Err(AppError::Conflict(format!(
            "job {job_id} cannot be retried from its current state"
        )));
    }
    tx.commit().await.map_err(AppError::Database)?;
    crate::orchestrator::broadcast_job_progress(state.pool(), &job_id).await;
    Ok(Json(serde_json::json!({"status": "queued"})))
}

/// The requested presentation of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReportFormat {
    Markdown,
    Json,
    Html,
    Sarif,
    Sbom,
}

impl ReportFormat {
    pub(super) fn from_query(query: &crate::schemas::audit_api::ReportQuery) -> Result<Self> {
        match query.format.as_deref().map(str::trim) {
            None | Some("") | Some("markdown") | Some("md") => Ok(Self::Markdown),
            Some("json") => Ok(Self::Json),
            Some("html") => Ok(Self::Html),
            Some("sarif") => Ok(Self::Sarif),
            Some("sbom") | Some("cyclonedx") => Ok(Self::Sbom),
            Some(other) => Err(AppError::BadRequest(format!(
                "unsupported report format '{other}'; expected markdown, json, html, sarif, or sbom"
            ))),
        }
    }

    pub(super) fn content_type(self) -> &'static str {
        match self {
            Self::Markdown => "text/markdown; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
            Self::Html => "text/html; charset=utf-8",
            Self::Sarif => "application/sarif+json; charset=utf-8",
            Self::Sbom => "application/vnd.cyclonedx+json; charset=utf-8",
        }
    }
}

pub async fn list_privacy_logs(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<crate::models::PrivacyAuditLog>>> {
    let logs = crate::services::privacy_audit_service::PrivacyAuditService::list_user_logs(
        state.pool(),
        &user.user_id,
    )
    .await?;
    Ok(Json(logs))
}

pub async fn get_job_phases(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<crate::models::PhaseLedgerModel>>> {
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;

    let phases = sqlx::query_as::<_, crate::models::PhaseLedgerModel>(
        "SELECT * FROM phase_ledger WHERE job_id = $1 ORDER BY started_at ASC LIMIT 500",
    )
    .bind(&job_id)
    .fetch_all(state.pool())
    .await
    .map_err(AppError::Database)?;

    Ok(Json(phases))
}

/// One attempt in a job's history, for the user-facing audit timeline.
///
/// Read-only and assembled from persisted rows only: execution state, finding
/// count, stored report/narrative presence, and delivery outcomes. Nothing is
/// recomputed, re-resolved, or re-fetched — history is what was recorded.
pub async fn list_job_executions(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<serde_json::Value>>> {
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;

    #[derive(sqlx::FromRow)]
    struct ExecutionSummaryRow {
        id: String,
        attempt_number: i32,
        status: String,
        commit_sha: Option<String>,
        started_at: chrono::NaiveDateTime,
        finished_at: Option<chrono::NaiveDateTime>,
        finding_count: i64,
        has_report: bool,
        has_narrative: bool,
    }

    // Explicit columns omit the large `canonical_json` blob and aggregate
    // counts in one query instead of issuing 4 queries per execution row.
    let executions: Vec<ExecutionSummaryRow> = sqlx::query_as(
        "SELECT e.id,
                e.attempt_number,
                e.status,
                e.commit_sha,
                e.started_at,
                e.finished_at,
                COALESCE(f.cnt, 0) AS finding_count,
                EXISTS (SELECT 1 FROM audit_reports r WHERE r.job_id = $1 AND r.execution_id = e.id) AS has_report,
                EXISTS (SELECT 1 FROM ai_narratives n WHERE n.execution_id = e.id) AS has_narrative
           FROM audit_executions e
           LEFT JOIN (
               SELECT execution_id, COUNT(*) AS cnt
                 FROM findings
                WHERE job_id = $1 AND execution_id IS NOT NULL
                GROUP BY execution_id
           ) f ON f.execution_id = e.id
          WHERE e.job_id = $1
          ORDER BY e.attempt_number ASC",
    )
    .bind(&job_id)
    .fetch_all(state.pool())
    .await
    .map_err(AppError::Database)?;

    let exec_ids: Vec<String> = executions.iter().map(|e| e.id.clone()).collect();
    let mut deliveries_by_exec: std::collections::HashMap<String, Vec<serde_json::Value>> =
        std::collections::HashMap::new();
    if !exec_ids.is_empty() {
        let delivery_rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT execution_id, channel, status, failure_class
               FROM audit_deliveries
              WHERE execution_id = ANY($1)
              ORDER BY delivery_version ASC",
        )
        .bind(&exec_ids)
        .fetch_all(state.pool())
        .await
        .map_err(AppError::Database)?;
        for (exec_id, channel, status, failure_class) in delivery_rows {
            deliveries_by_exec
                .entry(exec_id)
                .or_default()
                .push(serde_json::json!({
                    "channel": channel,
                    "status": status,
                    "failure_class": failure_class,
                }));
        }
    }

    let mut out = Vec::with_capacity(executions.len());
    for exec in executions {
        let deliveries = deliveries_by_exec.remove(&exec.id).unwrap_or_default();
        out.push(serde_json::json!({
            "execution_id": exec.id,
            "attempt_number": exec.attempt_number,
            "status": exec.status,
            "commit_sha": exec.commit_sha,
            "started_at": exec.started_at.and_utc(),
            "finished_at": exec.finished_at.map(|t| t.and_utc()),
            "finding_count": exec.finding_count,
            "has_report": exec.has_report,
            "has_narrative": exec.has_narrative,
            "deliveries": deliveries,
        }));
    }
    Ok(Json(out))
}

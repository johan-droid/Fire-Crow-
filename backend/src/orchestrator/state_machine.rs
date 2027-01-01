use crate::error::{AppError, Result};
use crate::models::JobStatus;
use crate::schemas::audit_state::Finding;
use chrono::{DateTime, Utc};
use sqlx::PgPool;

fn generate_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub async fn claim_job_for_execution(pool: &PgPool, job_id: &str) -> Result<bool> {
    let claimed =
        sqlx::query("UPDATE audit_jobs SET status=$1, started_at=NOW() WHERE id=$2 AND status=$3")
            .bind(JobStatus::Running)
            .bind(job_id)
            .bind(JobStatus::Queued)
            .execute(pool)
            .await
            .map_err(AppError::Database)?
            .rows_affected();
    Ok(claimed == 1)
}

/// Whether an execution may proceed against this job.
///
/// The pipeline used to issue an unguarded
/// `UPDATE ... WHERE status IN ('queued','running')` and discard the result, so
/// a worker arriving after an audit had already finished still ran the entire
/// pipeline: it re-fetched, re-scanned, and [`persist_findings`] then deleted
/// and rewrote the finished audit's findings. The status guard quietly stopped
/// the *status* from changing but not the *findings* from being replaced.
///
/// A terminal job is refused; a missing job has nothing to execute. `queued`
/// and `running` are both accepted, because the queue claims `queued -> running`
/// before handing the job to the pipeline — a legitimately in-flight job is
/// therefore already `running` by the time it starts executing.
pub async fn may_execute_job(pool: &PgPool, job_id: &str) -> Result<bool> {
    let row: Option<(JobStatus,)> = sqlx::query_as("SELECT status FROM audit_jobs WHERE id=$1")
        .bind(job_id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;
    Ok(matches!(row, Some((status,)) if !status.is_terminal()))
}

// Project the in-memory scanner execution map into persistable per-scanner rows.
//
// Phase 12 closed the gap where scanner statuses and coverage existed only in
// process memory: without this, a finished audit could not say which scanners
// ran or whether any of them failed.

pub(crate) async fn assert_audit_is_writable(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    job_id: &str,
    findings: &[Finding],
) -> Result<()> {
    let row: Option<(JobStatus, Option<String>)> =
        sqlx::query_as("SELECT status, commit_sha FROM audit_jobs WHERE id=$1 FOR UPDATE")
            .bind(job_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::Database)?;
    let Some((status, commit)) = row else {
        return Err(AppError::NotFound(format!("audit job {job_id}")));
    };
    if status.is_terminal() {
        return Err(AppError::Conflict(format!(
            "audit {job_id} is already {} and its findings are immutable",
            status.as_str()
        )));
    }
    if let Some(job_commit) = commit.as_deref() {
        for finding in findings {
            let finding_commit = finding
                .metadata_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
                .and_then(|meta| {
                    meta.get("snapshot_commit")
                        .and_then(|value| value.as_str())
                        .map(str::to_string)
                });
            if let Some(finding_commit) = finding_commit {
                if finding_commit != job_commit {
                    return Err(AppError::Conflict(format!(
                        "finding {} belongs to snapshot {finding_commit}, but audit {job_id} is pinned to {job_commit}",
                        finding.id
                    )));
                }
            }
        }
    }
    Ok(())
}

// Using one stable row per input (fingerprint-matching when the job already has
// rows, otherwise freshly inserted) means rerunning this phase neither leaves
// stale rows behind nor appends duplicates. The returned count must equal
// `findings.len()` or the caller treats the phase as failed.
//
// Phase 12.1 test helper, not part of the production path. Production commits
// findings only inside `finalize_execution`, scoped to the owning execution.
// Kept (and still guarded by the same writability checks) so the Phase 11
// lifecycle tests keep exercising the trigger layer.

pub(crate) async fn is_cancelled(pool: &PgPool, job_id: &str) -> Result<bool> {
    let row = sqlx::query_as::<_, (bool,)>("SELECT cancel_requested FROM audit_jobs WHERE id=$1")
        .bind(job_id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;
    Ok(row.map(|(cancelled,)| cancelled).unwrap_or(false))
}

pub(crate) async fn log_phase_skipped(
    pool: &PgPool,
    job_id: &str,
    execution_id: Option<&str>,
    phase: &str,
    reason: &str,
) -> Result<()> {
    let now = Utc::now().naive_utc();
    if let Err(e) = sqlx::query("INSERT INTO phase_ledger (id, job_id, execution_id, phase_name, status, mode, started_at, ended_at, duration_sec, error_message) VALUES ($1,$2,$3,$4,'skipped','skipped',$5,$5,0,$6)")
        .bind(generate_uuid())
        .bind(job_id)
        .bind(execution_id)
        .bind(phase)
        .bind(now)
        .bind(reason)
        .execute(pool)
        .await
    {
        tracing::warn!("Failed to log skipped phase '{phase}' for job {job_id}: {e}");
    }
    broadcast_job_progress(pool, job_id).await;
    Ok(())
}

pub(crate) async fn log_phase_started(
    pool: &PgPool,
    job_id: &str,
    execution_id: Option<&str>,
    phase: &str,
) -> Result<()> {
    let id = generate_uuid();
    if let Err(e) = sqlx::query("INSERT INTO phase_ledger (id, job_id, execution_id, phase_name, status, mode, started_at) VALUES ($1,$2,$3,$4,'started','real',$5)")
        .bind(id).bind(job_id).bind(execution_id).bind(phase).bind(Utc::now().naive_utc()).execute(pool).await
    {
        tracing::warn!("Failed to log started phase '{phase}' for job {job_id}: {e}");
    }
    broadcast_job_progress(pool, job_id).await;
    Ok(())
}

pub(crate) async fn log_phase_completed(
    pool: &PgPool,
    job_id: &str,
    execution_id: Option<&str>,
    phase: &str,
    status: &str,
    started_at: DateTime<Utc>,
    error_message: Option<String>,
) -> Result<()> {
    let ended_at = Utc::now();
    let duration = (ended_at - started_at).num_milliseconds() as f64 / 1000.0;
    let update_res = match execution_id {
        Some(exec_id) => {
            sqlx::query(
                "UPDATE phase_ledger
                    SET status=$1, ended_at=$2, duration_sec=$3, error_message=$4
                  WHERE id IN (
                      SELECT id FROM phase_ledger
                       WHERE job_id=$5 AND execution_id=$6 AND phase_name=$7 AND status='started'
                       ORDER BY started_at DESC LIMIT 1
                  )",
            )
            .bind(status)
            .bind(ended_at.naive_utc())
            .bind(duration)
            .bind(error_message)
            .bind(job_id)
            .bind(exec_id)
            .bind(phase)
            .execute(pool)
            .await
        }
        None => {
            sqlx::query(
                "UPDATE phase_ledger
                    SET status=$1, ended_at=$2, duration_sec=$3, error_message=$4
                  WHERE id IN (
                      SELECT id FROM phase_ledger
                       WHERE job_id=$5 AND execution_id IS NULL AND phase_name=$6 AND status='started'
                       ORDER BY started_at DESC LIMIT 1
                  )",
            )
            .bind(status)
            .bind(ended_at.naive_utc())
            .bind(duration)
            .bind(error_message)
            .bind(job_id)
            .bind(phase)
            .execute(pool)
            .await
        }
    };
    if let Err(e) = update_res {
        tracing::warn!("Failed to log completed phase '{phase}' for job {job_id}: {e}");
    }
    broadcast_job_progress(pool, job_id).await;
    Ok(())
}

pub async fn broadcast_job_progress(pool: &PgPool, job_id: &str) {
    broadcast_job_progress_named(pool, job_id, None).await;
}

/// Broadcast a named scanner lifecycle event (scanner_queued, scanner_started,
/// scanner_stage_changed, scanner_progress_changed, scanner_completed,
/// scanner_failed, scanner_unavailable, scanner_cancelled, scanner_skipped).
/// The event is published only after the state change was persisted.
pub async fn broadcast_scanner_progress(pool: &PgPool, job_id: &str, event_name: &str) {
    broadcast_job_progress_named(pool, job_id, Some(event_name)).await;
}

async fn broadcast_job_progress_named(pool: &PgPool, job_id: &str, event_name: Option<&str>) {
    let job: Option<crate::models::AuditJob> =
        match sqlx::query_as::<_, crate::models::AuditJob>("SELECT * FROM audit_jobs WHERE id=$1")
            .bind(job_id)
            .fetch_optional(pool)
            .await
        {
            Ok(j) => j,
            Err(e) => {
                tracing::warn!("Failed to fetch audit job {job_id} for broadcast: {e}");
                return;
            }
        };

    let Some(job) = job else {
        return;
    };

    let phases: Vec<crate::models::PhaseLedgerModel> =
        match sqlx::query_as::<_, crate::models::PhaseLedgerModel>(
            "SELECT * FROM phase_ledger WHERE job_id=$1 ORDER BY started_at ASC",
        )
        .bind(job_id)
        .fetch_all(pool)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("Failed to fetch phase_ledger for job {job_id} broadcast: {e}");
                Vec::new()
            }
        };

    let progress =
        match crate::scanners::agent::load_progress(pool, job_id, job.status.as_str()).await {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::warn!("Failed to load scanner progress for job {job_id} broadcast: {e}");
                None
            }
        };
    let is_terminal = job.status.is_terminal();
    let event_name = event_name
        .map(str::to_string)
        .unwrap_or_else(|| "update".to_string());

    let event = crate::state::JobBroadcastEvent {
        job_id: job.id.clone(),
        user_id: job.user_id.clone(),
        tenant_id: job.tenant_id.clone(),
        status: job.status.as_str().to_string(),
        job: Some(crate::schemas::audit_api::JobResponse::from(job)),
        phases: Some(phases),
        is_terminal,
        event: event_name,
        scanners: progress.as_ref().map(|p| p.scanners.clone()),
        progress,
    };

    let _ = crate::state::broadcast_job_event(event);
}

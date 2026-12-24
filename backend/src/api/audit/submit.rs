use crate::error::{AppError, Result};
use crate::schemas::audit_api::*;
use axum::extract::State;
use axum::Json;
use std::sync::Arc;

pub async fn submit_audit(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Json(req): Json<SubmitJobRequest>,
) -> Result<Json<JobResponse>> {
    // One door: URL validation, SHA shape, and the backpressure gate all live
    // in `create_audit_job`, shared with webhook-created jobs.
    let job_id = create_audit_job_with_quota(
        state.pool(),
        state.settings().max_active_jobs_per_user.max(1) as i64,
        state.settings().max_scans_per_hour_per_user.max(1),
        &user.user_id,
        (!user.tenant_id.is_empty()).then_some(user.tenant_id.as_str()),
        &req.repo_url,
        req.repo_branch.as_deref().unwrap_or("main"),
        req.commit_sha.as_deref(),
        None,
    )
    .await?;
    let job: crate::models::AuditJob =
        sqlx::query_as::<_, crate::models::AuditJob>("SELECT * FROM audit_jobs WHERE id=$1")
            .bind(&job_id)
            .fetch_one(state.pool())
            .await
            .map_err(AppError::Database)?;
    Ok(Json(JobResponse::from(job)))
}

/// Attribution for a webhook-created job: which delivery produced it and
/// which installation authorized it. The delivery ID makes creation
/// idempotent (one delivery → at most one job); the installation ID is
/// attribution for reporting back, never a substitute for live authorization.
#[derive(Debug, Clone)]
pub struct WebhookJob {
    pub delivery_id: String,
    pub installation_id: i64,
    /// Pull request number for diff-scoped PR audits.
    pub pr_number: Option<i32>,
    /// Base commit the pull request is diffed against.
    pub pr_base_sha: Option<String>,
    /// Repo-relative changed files for diff-scoped PR audits; `None` scans the
    /// whole repository.
    pub changed_files: Option<Vec<String>>,
}

fn valid_changed_file_path(path: &str) -> bool {
    let trimmed = path.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 1024
        && !trimmed.starts_with('/')
        && !trimmed.contains('\0')
        && !trimmed
            .split('/')
            .any(|segment| segment == ".." || segment == "." || segment.is_empty())
}

/// The single audit-job creation path.
///
/// `submit_audit` (user request) and the GitHub webhook (verified push/PR
/// events, 19B.6) both funnel through here, so there is exactly one door
/// with one set of validation, one backpressure gate, and one insert. There
/// is no second audit pipeline: a webhook-created job is indistinguishable
/// from a user-submitted one from this point on.
pub async fn create_audit_job(
    pool: &sqlx::PgPool,
    max_active_jobs: i64,
    user_id: &str,
    tenant_id: Option<&str>,
    repo_url: &str,
    repo_branch: &str,
    requested_sha: Option<&str>,
) -> Result<String> {
    create_audit_job_attributed(
        pool,
        max_active_jobs,
        user_id,
        tenant_id,
        repo_url,
        repo_branch,
        requested_sha,
        None,
    )
    .await
}

/// [`create_audit_job`], plus webhook attribution for deliveries.
///
/// A redelivered event finds the existing job instead of queueing a second
/// audit: the insert is `ON CONFLICT DO NOTHING` on the delivery ID, and a
/// zero-row insert falls back to selecting the row the first attempt wrote.
/// Crash between "job created" and "delivery marked processed" is therefore
/// a duplicate acknowledgement, never a duplicate job.
///
/// Eight parameters is the settled gate signature (pool + cap + identity +
/// repo triple + webhook attribution); splitting it into a params struct is
/// a refactor, not a defect fix, and is deferred out of the frozen gate.
#[allow(clippy::too_many_arguments)]
pub async fn create_audit_job_attributed(
    pool: &sqlx::PgPool,
    max_active_jobs: i64,
    user_id: &str,
    tenant_id: Option<&str>,
    repo_url: &str,
    repo_branch: &str,
    requested_sha: Option<&str>,
    webhook: Option<WebhookJob>,
) -> Result<String> {
    create_audit_job_with_quota(
        pool,
        max_active_jobs,
        5,
        user_id,
        tenant_id,
        repo_url,
        repo_branch,
        requested_sha,
        webhook,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_audit_job_with_quota(
    pool: &sqlx::PgPool,
    max_active_jobs: i64,
    max_scans_per_hour: i64,
    user_id: &str,
    tenant_id: Option<&str>,
    repo_url: &str,
    repo_branch: &str,
    requested_sha: Option<&str>,
    webhook: Option<WebhookJob>,
) -> Result<String> {
    validate_github_repo_url(repo_url)?;
    if !repo_branch.trim().is_empty() && !crate::agents::fetch::is_valid_branch_name(repo_branch) {
        return Err(AppError::BadRequest(
            "repo_branch contains invalid characters or format".into(),
        ));
    }

    let sha = match requested_sha.map(str::trim) {
        None | Some("") => None,
        Some(sha) if crate::agents::fetch::is_valid_commit_sha(sha) => Some(sha.to_string()),
        Some(_) => {
            return Err(AppError::BadRequest(
                "commit_sha must be a 40-character lowercase hex commit digest".into(),
            ));
        }
    };
    if let Some(attribution) = webhook.as_ref() {
        if attribution.pr_number.is_some_and(|number| number <= 0) {
            return Err(AppError::BadRequest(
                "pr_number must be a positive pull request number".into(),
            ));
        }
        if let Some(base) = attribution.pr_base_sha.as_deref() {
            if !crate::agents::fetch::is_valid_commit_sha(base) {
                return Err(AppError::BadRequest(
                    "pr_base_sha must be a 40-character lowercase hex commit digest".into(),
                ));
            }
        }
        if let Some(files) = attribution.changed_files.as_ref() {
            if files.len() > 5000 {
                return Err(AppError::BadRequest(
                    "changed_files exceeds the diff-scoped scan limit".into(),
                ));
            }
            if let Some(bad) = files.iter().find(|path| !valid_changed_file_path(path)) {
                return Err(AppError::BadRequest(format!(
                    "changed_files contains an invalid repo-relative path: {bad:?}"
                )));
            }
        }
    }

    let max_active = max_active_jobs.max(1);
    if let Some(attribution) = webhook.as_ref() {
        // A redelivery finds its job before any gate: backpressure must never
        // turn a retry into a lost audit.
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM audit_jobs WHERE webhook_delivery_id = $1")
                .bind(&attribution.delivery_id)
                .fetch_optional(pool)
                .await
                .map_err(AppError::Database)?;
        if let Some((existing,)) = existing {
            return Ok(existing);
        }
    }
    // Phase 20: the gate and the insert must be one atomic step.
    //
    // `SELECT COUNT(*)` followed by a bare `INSERT` is a read-then-write race:
    // concurrent submissions all observe the same live count and all insert,
    // so a user could queue far past `max_active_jobs_per_user`. Under a
    // webhook flood that is exactly the unbounded job producer backpressure
    // is meant to prevent.
    //
    // An advisory lock keyed on the user id serializes this path per user
    // (different users never block each other), and a transaction makes the
    // count-then-insert atomic. Lock is transaction-scoped, so it is released
    // on commit, rollback, or connection loss — including a crash mid-insert.
    let mut tx = pool.begin().await.map_err(AppError::Database)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

    let live: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_jobs WHERE user_id=$1 AND status IN ('queued','running')",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if live.0 >= max_active {
        return Err(AppError::Conflict(format!(
            "too many active audits ({live_0}/{max_active}); wait for one to finish or cancel it",
            live_0 = live.0,
        )));
    }

    // Persistent Postgres-backed per-user hourly scan quota (survives Render 15m sleep).
    let window_start = (chrono::Utc::now() - chrono::Duration::hours(1)).naive_utc();
    let hourly: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_jobs WHERE user_id=$1 AND status != 'cancelled' AND created_at > $2",
    )
    .bind(user_id)
    .bind(window_start)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    if hourly.0 >= max_scans_per_hour.max(1) {
        return Err(AppError::RateLimited);
    }

    let job_id = uuid::Uuid::new_v4().to_string();
    let inserted = if let Some(attribution) = webhook.as_ref() {
        sqlx::query("INSERT INTO audit_jobs (id, user_id, tenant_id, repo_url, repo_branch, requested_commit_sha, webhook_delivery_id, github_installation_id, pr_number, pr_base_sha, changed_files, status, cancel_requested, legal_hold, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT (webhook_delivery_id) DO NOTHING")
            .bind(&job_id)
            .bind(user_id)
            .bind(tenant_id)
            .bind(repo_url)
            .bind(repo_branch)
            .bind(sha.as_deref())
            .bind(&attribution.delivery_id)
            .bind(attribution.installation_id)
            .bind(attribution.pr_number)
            .bind(attribution.pr_base_sha.as_deref())
            .bind(attribution.changed_files.as_deref())
            .bind(crate::models::JobStatus::Queued)
            .bind(false)
            .bind(false)
            .bind(chrono::Utc::now().naive_utc())
            .execute(&mut *tx).await.map_err(AppError::Database)?
    } else {
        sqlx::query("INSERT INTO audit_jobs (id, user_id, tenant_id, repo_url, repo_branch, requested_commit_sha, status, cancel_requested, legal_hold, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(&job_id)
            .bind(user_id)
            .bind(tenant_id)
            .bind(repo_url)
            .bind(repo_branch)
            .bind(sha.as_deref())
            .bind(crate::models::JobStatus::Queued)
            .bind(false)
            .bind(false)
            .bind(chrono::Utc::now().naive_utc())
            .execute(&mut *tx).await.map_err(AppError::Database)?
    };
    tx.commit().await.map_err(AppError::Database)?;

    if inserted.rows_affected() == 0 {
        // A redelivery raced the first attempt: return the job it wrote.
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM audit_jobs WHERE webhook_delivery_id = $1")
                .bind(webhook.map(|w| w.delivery_id).unwrap_or_default())
                .fetch_optional(pool)
                .await
                .map_err(AppError::Database)?;
        if let Some((existing,)) = existing {
            return Ok(existing);
        }
    }
    Ok(job_id)
}

pub fn validate_github_repo_url(url: &str) -> Result<String> {
    crate::schemas::scan_contract::normalize_repository_url(url).map_err(|_| {
        AppError::BadRequest("repo_url must be an https://github.com/{owner}/{repo} URL".into())
    })
}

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
    // Validate URL and pre-check active/hourly quotas before making outbound
    // GitHub API calls in `authorize_repository_for_submission`. The
    // authoritative advisory-locked check still runs inside
    // `create_audit_job_inner` (and webhooks preserve dedup-before-quota).
    let normalized_repo_url = validate_github_repo_url(&req.repo_url)?;
    let max_active = state.settings().max_active_jobs_per_user.max(1) as i64;
    let max_scans_per_hour = state.settings().max_scans_per_hour_per_user.max(1);
    check_user_quotas(state.pool(), &user.user_id, max_active, max_scans_per_hour).await?;

    // Repository authorization: when the GitHub App is configured, a private
    // repository is scanned only through an owned, non-suspended installation
    // that GitHub still authorizes for exactly this repository. Verified
    // immediately before queueing; public repositories remain scannable.
    let (installation_ref, repository_ref) =
        authorize_repository_for_submission(&state, &user.user_id, &normalized_repo_url).await?;

    // One door: URL validation, SHA shape, backpressure gate, and GitHub App
    // installation binding all commit atomically inside one transaction so a
    // worker can never claim a queued job before `github_installation_id` is set.
    let job_id = create_audit_job_inner(
        state.pool(),
        max_active,
        max_scans_per_hour,
        &user.user_id,
        (!user.tenant_id.is_empty()).then_some(user.tenant_id.as_str()),
        &normalized_repo_url,
        req.repo_branch.as_deref().unwrap_or("main"),
        req.commit_sha.as_deref(),
        None,
        installation_ref,
        repository_ref,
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

/// Authorize a repository for a user-submitted scan immediately before the job
/// is created. Returns `(installation_id, repository_id)` when the scan must
/// use an installation token. With the GitHub App configured, a repository
/// without a live authorized installation must prove public visibility; any
/// failure is fail-closed.
async fn authorize_repository_for_submission(
    state: &Arc<crate::AppState>,
    user_id: &str,
    repo_url: &str,
) -> Result<(Option<i64>, Option<i64>)> {
    use crate::services::github_app::{
        exchange_installation_token, fetch_installation_repositories, find_authorized_repository,
        sync_installation_repositories, AppIdentity,
    };
    let identity = match AppIdentity::from_settings(state.settings())? {
        Some(identity) => identity,
        None => return Ok((None, None)),
    };
    let Some((owner, repo)) = crate::agents::fetch::parse_github_owner_repo(repo_url) else {
        return Ok((None, None));
    };
    let pool = state.pool();
    let api_base = crate::agents::fetch::github_api_base();

    if let Some((installation_id, repository_id)) =
        find_authorized_repository(pool, user_id, &owner, &repo).await?
    {
        // Re-verify ownership, installation usability, and live repository
        // membership immediately before queueing.
        let installation = crate::services::github_app::get_installation(pool, installation_id)
            .await?
            .filter(|row| row.installed_by_user_id == user_id && !row.suspended)
            .ok_or_else(|| {
                AppError::Forbidden(
                    "The GitHub installation authorizing this repository is suspended or no longer connected".into(),
                )
            })?;
        let _ = installation;
        let _token = exchange_installation_token(&api_base, &identity, installation_id)
            .await
            .map_err(|_| {
                AppError::Forbidden(
                    "GitHub no longer authorizes this installation. Reconnect the Fire Crow GitHub App.".into(),
                )
            })?;
        let repos = fetch_installation_repositories(&api_base, &identity, installation_id).await?;
        let expected = format!("{owner}/{repo}");
        let still_authorized = repos.iter().any(|candidate| {
            candidate.repository_id == repository_id
                && candidate.full_name.eq_ignore_ascii_case(&expected)
        });
        if !still_authorized {
            let _ = sync_installation_repositories(pool, installation_id, &repos).await;
            return Err(AppError::Forbidden(
                "This repository is no longer authorized by the GitHub installation. Update the repository selection in GitHub and reconnect.".into(),
            ));
        }
        return Ok((Some(installation_id), Some(repository_id)));
    }

    // No installation authorization on record: only a public repository may be
    // scanned in this state. The token is used only to ask GitHub visibility.
    let token = match crate::workers::resolve_github_token_for_job_checked(
        pool,
        state.settings(),
        user_id,
        None,
    )
    .await?
    {
        crate::workers::ResolvedGitHubToken::Token(tok) => tok,
        crate::workers::ResolvedGitHubToken::Denied
        | crate::workers::ResolvedGitHubToken::Unauthenticated => String::new(),
    };
    match crate::agents::fetch::check_repository_visibility(&token, &owner, &repo).await {
        Ok(crate::agents::fetch::Visibility::Public) => Ok((None, None)),
        Ok(crate::agents::fetch::Visibility::Private) => Err(AppError::Forbidden(
            "This private repository is not authorized. Connect the Fire Crow GitHub App and select this repository before scanning.".into(),
        )),
        Err(_) => Err(AppError::Forbidden(
            "Could not verify repository access. Connect the Fire Crow GitHub App and authorize this repository, or check that the repository is public.".into(),
        )),
    }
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
        && !trimmed.contains('\\')
        && !trimmed
            .split('/')
            .any(|segment| segment == ".." || segment == "." || segment.is_empty())
}

async fn check_user_quotas<'e, E>(
    executor: E,
    user_id: &str,
    max_active: i64,
    max_scans_per_hour: i64,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let window_start = (chrono::Utc::now() - chrono::Duration::hours(1)).naive_utc();
    let (live, hourly): (i64, i64) = sqlx::query_as(
        "SELECT
            COUNT(*) FILTER (WHERE status IN ('queued','running')),
            COUNT(*) FILTER (WHERE status != 'cancelled' AND created_at > $2)
           FROM audit_jobs
          WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(window_start)
    .fetch_one(executor)
    .await
    .map_err(AppError::Database)?;
    if live >= max_active {
        return Err(AppError::Conflict(format!(
            "too many active audits ({live}/{max_active}); wait for one to finish or cancel it",
        )));
    }
    if hourly >= max_scans_per_hour.max(1) {
        return Err(AppError::RateLimited);
    }
    Ok(())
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
    create_audit_job_inner(
        pool,
        max_active_jobs,
        max_scans_per_hour,
        user_id,
        tenant_id,
        repo_url,
        repo_branch,
        requested_sha,
        webhook,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn create_audit_job_inner(
    pool: &sqlx::PgPool,
    max_active_jobs: i64,
    max_scans_per_hour: i64,
    user_id: &str,
    tenant_id: Option<&str>,
    repo_url: &str,
    repo_branch: &str,
    requested_sha: Option<&str>,
    webhook: Option<WebhookJob>,
    installation_ref: Option<i64>,
    repository_ref: Option<i64>,
) -> Result<String> {
    let normalized_repo_url = validate_github_repo_url(repo_url)?;
    let trimmed_branch = repo_branch.trim();
    let normalized_branch = if trimmed_branch.is_empty() {
        "main"
    } else if !crate::agents::fetch::is_valid_branch_name(trimmed_branch) {
        return Err(AppError::BadRequest(
            "repo_branch contains invalid characters or format".into(),
        ));
    } else {
        trimmed_branch
    };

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

    // MED-17: perform webhook delivery idempotency check inside the
    // advisory-locked transaction BEFORE quota checks so concurrent webhook
    // redeliveries return the existing job_id instead of 409/429.
    if let Some(attribution) = webhook.as_ref() {
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM audit_jobs WHERE webhook_delivery_id = $1")
                .bind(&attribution.delivery_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(AppError::Database)?;
        if let Some((existing,)) = existing {
            return Ok(existing);
        }
    }

    check_user_quotas(&mut *tx, user_id, max_active, max_scans_per_hour).await?;

    let job_id = uuid::Uuid::new_v4().to_string();
    let inserted = if let Some(attribution) = webhook.as_ref() {
        sqlx::query("INSERT INTO audit_jobs (id, user_id, tenant_id, repo_url, repo_branch, requested_commit_sha, webhook_delivery_id, github_installation_id, pr_number, pr_base_sha, changed_files, status, cancel_requested, legal_hold, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT (webhook_delivery_id) DO NOTHING")
            .bind(&job_id)
            .bind(user_id)
            .bind(tenant_id)
            .bind(&normalized_repo_url)
            .bind(normalized_branch)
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
        sqlx::query("INSERT INTO audit_jobs (id, user_id, tenant_id, repo_url, repo_branch, requested_commit_sha, github_installation_id, github_repository_id, status, cancel_requested, legal_hold, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
            .bind(&job_id)
            .bind(user_id)
            .bind(tenant_id)
            .bind(&normalized_repo_url)
            .bind(normalized_branch)
            .bind(sha.as_deref())
            .bind(installation_ref)
            .bind(repository_ref)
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

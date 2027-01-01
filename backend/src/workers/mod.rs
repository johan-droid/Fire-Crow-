use crate::config::Settings;
use crate::error::Result;
use crate::models::AuditJob;
use crate::orchestrator::execute_audit_job;
use crate::services::deletion_lifecycle;
use crate::services::housekeeping::HousekeepingService;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

#[derive(Debug, Clone)]
pub enum WorkerTask {
    AuditJob {
        job_id: String,
        user_id: String,
        repo_url: String,
        repo_branch: String,
        custom_email: Option<String>,
        /// Pinned snapshot from the submission contract, if the caller gave one.
        requested_sha: Option<String>,
        /// Installation that authorized a private repository scan, if any.
        installation_id: Option<i64>,
    },
    Housekeeping,
}

/// Explicit outcome of job-scoped GitHub credential resolution.
/// Distinguishes "no credential allowed" (e.g. revoked/suspended installation)
/// from "no override configured" so installation-scoped jobs never fall back
/// to the platform `GITHUB_TOKEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedGitHubToken {
    /// Use this explicit credential (user OAuth, installation, or platform token).
    Token(String),
    /// No credential is permitted for this job; never substitute `GITHUB_TOKEN`.
    Denied,
    /// No token override was resolved; proceed unauthenticated without fallback.
    Unauthenticated,
}

/// Resolve the GitHub token for a non-installation job, propagating DB errors.
///
/// The stored token is encrypted; a decryption failure falls back to the
/// platform token rather than failing the audit (the fetch phase then reports
/// an honest 404 for a repository the fallback cannot read). The resolved
/// value is passed in-memory to the pipeline and never persisted: installation
/// and OAuth tokens must not become audit data.
pub async fn resolve_github_token_checked(
    pool: &PgPool,
    settings: &Settings,
    user_id: &str,
) -> Result<String> {
    let platform = settings.github_token.clone();
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT github_access_token FROM users WHERE id=$1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .map_err(crate::error::AppError::Database)?;
    let Some((Some(encrypted),)) = row else {
        return Ok(platform);
    };
    if encrypted.trim().is_empty() {
        return Ok(platform);
    }
    match crate::services::crypto::crypto_manager(&settings.secret_key, &settings.encryption_key)
        .and_then(|crypto| {
            crypto
                .decrypt_secret(&encrypted)
                .map_err(|e| anyhow::anyhow!("{e:?}"))
        }) {
        Ok(token) if !token.trim().is_empty() => Ok(token),
        Ok(_) => Ok(platform),
        Err(e) => {
            warn!("Worker: GitHub token decrypt failed, using platform token: {e:?}");
            Ok(platform)
        }
    }
}

/// Resolve the GitHub token for one job: the owner's own connected token when
/// present, the platform token otherwise. Logs DB errors and falls back to the
/// platform token to preserve the legacy infallible signature.
pub async fn resolve_github_token(pool: &PgPool, settings: &Settings, user_id: &str) -> String {
    match resolve_github_token_checked(pool, settings, user_id).await {
        Ok(token) => token,
        Err(e) => {
            warn!("Worker: failed to query user GitHub token for {user_id}: {e}");
            settings.github_token.clone()
        }
    }
}

/// Resolve the credential for one job, distinguishing explicit denial from
/// unauthenticated resolution and propagating DB errors.
///
/// Any installation-scoped job (`installation_id.is_some()`) always uses a
/// freshly minted, short-lived installation token — never the platform token
/// or a stale credential. If the installation is invalid, unusable, or token
/// exchange fails, returns `ResolvedGitHubToken::Denied`.
pub async fn resolve_github_token_for_job_checked(
    pool: &PgPool,
    settings: &Settings,
    user_id: &str,
    installation_id: Option<i64>,
) -> Result<ResolvedGitHubToken> {
    let Some(raw_installation_id) = installation_id else {
        let token = resolve_github_token_checked(pool, settings, user_id).await?;
        let trimmed = token.trim();
        return if trimmed.is_empty() {
            Ok(ResolvedGitHubToken::Unauthenticated)
        } else {
            Ok(ResolvedGitHubToken::Token(trimmed.to_string()))
        };
    };
    if raw_installation_id <= 0 {
        warn!("Worker: installation-scoped job has invalid installation_id {raw_installation_id}");
        return Ok(ResolvedGitHubToken::Denied);
    }
    let identity = match crate::services::github_app::AppIdentity::from_settings(settings) {
        Ok(Some(identity)) => identity,
        _ => {
            warn!("Worker: installation-scoped job without a configured GitHub App");
            return Ok(ResolvedGitHubToken::Denied);
        }
    };
    if !crate::services::github_app::installation_usable(pool, raw_installation_id).await? {
        warn!("Worker: installation {raw_installation_id} is revoked or suspended");
        return Ok(ResolvedGitHubToken::Denied);
    }
    match crate::services::github_app::exchange_installation_token(
        &crate::agents::fetch::github_api_base(),
        &identity,
        raw_installation_id,
    )
    .await
    {
        Ok(token) => Ok(ResolvedGitHubToken::Token(token.token().to_string())),
        Err(error) => {
            warn!("Worker: installation token exchange failed for {raw_installation_id}: {error}");
            Ok(ResolvedGitHubToken::Denied)
        }
    }
}

/// Resolve the credential for one job. A job with a verified installation
/// reference always uses a freshly minted, short-lived installation token —
/// never the platform token or a stale credential. If the installation is
/// unusable or token exchange fails, returns an empty string.
pub async fn resolve_github_token_for_job(
    pool: &PgPool,
    settings: &Settings,
    user_id: &str,
    installation_id: Option<i64>,
) -> String {
    match resolve_github_token_for_job_checked(pool, settings, user_id, installation_id).await {
        Ok(ResolvedGitHubToken::Token(token)) => token,
        Ok(ResolvedGitHubToken::Denied) | Ok(ResolvedGitHubToken::Unauthenticated) => String::new(),
        Err(error) => {
            warn!("Worker: GitHub token resolution error for job user {user_id}: {error}");
            String::new()
        }
    }
}

/// Report a finished job back to GitHub as a Check Run (Phase 19B.7).
///
/// Only for webhook-created jobs (`github_installation_id` set) when the App
/// is configured. Best-effort and silent on failure: reporting must never
/// fail, mutate, or delay the audit itself — the deterministic report is
/// already committed before this runs. The conclusion reflects the *audit
/// outcome* (did the scan complete?), never a verdict on the findings.
pub async fn maybe_post_github_check(pool: &PgPool, settings: &Settings, job_id: &str) {
    use crate::models::Severity;
    use crate::services::github_app::{
        exchange_installation_token, post_check_run_with_annotations, AppIdentity,
        CheckRunAnnotation, MAX_CHECK_RUN_ANNOTATIONS,
    };

    let job: Option<crate::models::AuditJob> =
        match sqlx::query_as::<_, crate::models::AuditJob>("SELECT * FROM audit_jobs WHERE id=$1")
            .bind(job_id)
            .fetch_optional(pool)
            .await
        {
            Ok(job) => job,
            Err(error) => {
                warn!("Worker: failed to load job {job_id} for GitHub check run: {error}");
                return;
            }
        };
    let installation_id = match job.as_ref() {
        Some(job) if job.github_installation_id.unwrap_or(0) > 0 => {
            job.github_installation_id.unwrap_or(0)
        }
        _ => return,
    };
    let job = job.unwrap();
    let identity = match AppIdentity::from_settings(settings) {
        Ok(Some(identity)) => identity,
        _ => return,
    };

    // MED-18: verify the installation is still usable before exchanging a token.
    match crate::services::github_app::installation_usable(pool, installation_id).await {
        Ok(true) => {}
        _ => {
            warn!(
                "Worker: installation {installation_id} is revoked or suspended; skipping check run for job {job_id}"
            );
            return;
        }
    }

    // Terminal job status governs the conclusion; a completed audit turns red
    // on high/critical findings and neutral on lower-severity findings.
    let findings = match crate::orchestrator::load_findings(pool, job_id).await {
        Ok(findings) => findings,
        Err(error) => {
            tracing::warn!(
                job_id,
                "could not load findings for check run; skipping check: {error}"
            );
            return;
        }
    };
    let conclusion = match job.status {
        crate::models::JobStatus::Completed => {
            if findings
                .iter()
                .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
            {
                "failure"
            } else if findings.is_empty() {
                "success"
            } else {
                "neutral"
            }
        }
        crate::models::JobStatus::Partial => "neutral",
        crate::models::JobStatus::Cancelled => "cancelled",
        crate::models::JobStatus::EngineUnavailable => "neutral",
        crate::models::JobStatus::Failed => "failure",
        // Not terminal: nothing to report yet.
        crate::models::JobStatus::Queued | crate::models::JobStatus::Running => return,
    };

    let execution: Option<crate::orchestrator::execution::AuditExecution> = match sqlx::query_as::<
        _,
        crate::orchestrator::execution::AuditExecution,
    >(
        "SELECT * FROM audit_executions WHERE job_id=$1 ORDER BY attempt_number DESC LIMIT 1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await
    {
        Ok(exec) => exec,
        Err(error) => {
            warn!("Worker: failed to load latest execution for job {job_id} check run: {error}");
            None
        }
    };
    let (attempt, commit) = match execution {
        Some(exec) => (exec.attempt_number, exec.commit_sha),
        None => (0, None),
    };
    let head = match commit
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(job.commit_sha.as_deref())
    {
        Some(head) => head.to_string(),
        // No pinned snapshot (fetch never succeeded): nothing to attach a
        // check to. Reporting here would pin a verdict to the wrong commit.
        None => return,
    };
    let (owner, repo) = match crate::agents::fetch::parse_github_owner_repo(&job.repo_url) {
        Some(pair) => pair,
        None => return,
    };

    let severity_rank = |severity: Severity| match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info | Severity::Unknown => 0,
    };
    // Annotations carry only normalized path, line, severity, title, and CWE:
    // never raw evidence or secret material.
    let mut annotated: Vec<&crate::schemas::audit_state::Finding> = findings
        .iter()
        .filter(|finding| {
            finding.file_path.as_deref().is_some_and(|path| {
                let path = path.trim();
                !path.is_empty()
                    && path.len() <= 1024
                    && !path.starts_with('/')
                    && !path.contains('\0')
                    && !path.contains('\\')
                    && !path
                        .split('/')
                        .any(|segment| segment == ".." || segment == "." || segment.is_empty())
            }) && finding.line_number.is_some_and(|line| line >= 1)
        })
        .collect();
    annotated.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.id.cmp(&b.id))
    });
    let annotations: Vec<CheckRunAnnotation> = annotated
        .into_iter()
        .take(MAX_CHECK_RUN_ANNOTATIONS)
        .map(|finding| {
            let annotation_level = match finding.severity {
                Severity::Critical | Severity::High => "failure",
                Severity::Medium | Severity::Low => "warning",
                Severity::Info | Severity::Unknown => "notice",
            };
            let line = finding.line_number.unwrap_or(1);
            let mut message = crate::services::redaction::redact_text(finding.title.trim(), 4000);
            if let Some(cwe) = finding
                .cwe_id
                .as_deref()
                .map(str::trim)
                .filter(|cwe| !cwe.is_empty())
            {
                let redacted_cwe = crate::services::redaction::redact_text(cwe, 4000);
                message.push_str(&format!(" ({redacted_cwe})"));
            }
            message = crate::services::redaction::redact_text(&message, 4000);
            if message.is_empty() {
                message = format!("{} security finding", finding.severity.as_str());
            }
            CheckRunAnnotation {
                path: finding.file_path.clone().unwrap_or_default(),
                start_line: line,
                end_line: line,
                annotation_level: annotation_level.to_string(),
                message,
                title: Some(format!("Fire Crow {}", finding.severity.as_str())),
            }
        })
        .collect();

    let title = format!("Security audit {}", job.status.as_str());
    let high_or_critical = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::High | Severity::Critical))
        .count();
    let pr_note = match (job.pr_number, job.changed_files.as_ref()) {
        (Some(number), Some(_)) => format!(" Diff-scoped to pull request #{number}."),
        (Some(number), None) => format!(" Full-repository scan for pull request #{number}."),
        (None, _) => String::new(),
    };
    let mut summary = format!(
        "Fire Crow audit {status}: {findings} finding(s), score {score}, attempt {attempt}, commit {head}.{pr_note}",
        status = job.status.as_str(),
        findings = findings.len(),
        score = job
            .security_score
            .map(|s| s.to_string())
            .unwrap_or_else(|| "n/a".into()),
    );
    if conclusion == "failure" && high_or_critical > 0 {
        summary.push_str(&format!(
            " {high_or_critical} high/critical finding(s) require attention."
        ));
    }

    let result = async {
        let token = exchange_installation_token(
            &crate::agents::fetch::github_api_base(),
            &identity,
            installation_id,
        )
        .await?;
        post_check_run_with_annotations(
            &crate::agents::fetch::github_api_base(),
            token.token(),
            &owner,
            &repo,
            &head,
            conclusion,
            &title,
            &summary,
            &annotations,
        )
        .await
        .map(|_| ())
    }
    .await;
    if let Err(e) = result {
        // Best-effort by design: the audit stands regardless.
        warn!("Worker: GitHub check run for job {job_id} failed: {e}");
    }
}
/// Run one audit job, with the hard 30-minute ceiling.
///
/// Both `WorkerTask::execute` and the pool's `worker_loop` funnel through here.
/// They previously carried separate copies of the timeout + failure UPDATE and
/// had drifted: only one guarded its UPDATE on a non-terminal status, so the
/// other could clobber a job that the reaper had already finalised. There is now
/// a single implementation.
///
/// Eight parameters is the settled worker signature (pool + job/user identity +
/// repo triple + delivery/token inputs); same frozen-gate rationale as above.
#[allow(clippy::too_many_arguments)]
pub async fn run_audit_job(
    pool: &PgPool,
    job_id: &str,
    user_id: &str,
    repo_url: &str,
    repo_branch: &str,
    custom_email: Option<&str>,
    github_token: Option<&str>,
    requested_sha: Option<&str>,
) {
    // Default to disallowing env-var GITHUB_TOKEN fallback for direct callers
    // passing no explicit token (prevents installation-scoped or unauthenticated
    // jobs from silently picking up a platform credential).
    run_audit_job_with_policy(
        pool,
        job_id,
        user_id,
        repo_url,
        repo_branch,
        custom_email,
        github_token,
        requested_sha,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_audit_job_with_policy(
    pool: &PgPool,
    job_id: &str,
    user_id: &str,
    repo_url: &str,
    repo_branch: &str,
    custom_email: Option<&str>,
    github_token: Option<&str>,
    requested_sha: Option<&str>,
    no_platform_token_fallback: bool,
) {
    info!("Worker: executing audit job {job_id}");
    let started = std::time::Instant::now();
    let input = crate::orchestrator::ExecutionInput {
        github_token: github_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string),
        requested_sha: requested_sha
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        changed_files: None,
        no_platform_token_fallback,
    };
    match tokio::time::timeout(
        tokio::time::Duration::from_secs(1800),
        execute_audit_job(
            pool,
            job_id,
            user_id,
            repo_url,
            repo_branch,
            custom_email,
            Some(input),
        ),
    )
    .await
    {
        Ok(Err(e)) => {
            error!("Worker: job {} failed: {}", job_id, e);
            // P0-D (ZT-10-4): `execute_audit_job` now enforces its own time
            // budget inside the lease scope and resolves every post-lease
            // failure to an `Outcome`. An `Err` here means `begin_execution`
            // itself failed — no lease was opened — so this worker owns no
            // execution and must only fail the job, and only if no successor
            // worker holds a live execution for it.
            if let Err(fail_err) =
                crate::orchestrator::execution::fail_job_if_unowned(pool, job_id, &e.to_string())
                    .await
            {
                error!("Worker: failed to record unowned failure for job {job_id}: {fail_err}");
            }
            crate::orchestrator::broadcast_job_progress(pool, job_id).await;
        }
        Err(_) => {
            // Unreachable in practice (the inner lease-scoped budget fires
            // first); kept as a last-resort guarded fallback that can never
            // touch an execution this worker does not own.
            error!("Worker: job {} timed out after 30 minutes", job_id);
            if let Err(fail_err) = crate::orchestrator::execution::fail_job_if_unowned(
                pool,
                job_id,
                "Job timed out after 30 minutes",
            )
            .await
            {
                error!("Worker: failed to record unowned timeout for job {job_id}: {fail_err}");
            }
            crate::orchestrator::broadcast_job_progress(pool, job_id).await;
        }
        Ok(Ok(state)) => {
            // 19.11: one structured completion event per audit. Identifiers,
            // outcome, coverage, and counts only — never repository contents,
            // evidence, tokens, or provider bodies.
            info!(
                job_id = %job_id,
                status = state.status.as_str(),
                findings = state.findings.len(),
                score = ?state.security_score,
                coverage_complete = state.coverage_complete,
                analysis_performed = state.analysis_performed,
                duration_ms = started.elapsed().as_millis() as u64,
                "Worker: audit job completed"
            );
        }
    }
}

impl WorkerTask {
    pub async fn execute(self, pool: &PgPool, settings: &Settings) -> Result<()> {
        match self {
            Self::AuditJob {
                job_id,
                user_id,
                repo_url,
                repo_branch,
                custom_email,
                requested_sha,
                installation_id,
            } => {
                // Same resolution as the pool loop below: installation token
                // for installation-authorized jobs, otherwise the owner's
                // token or the platform token. Neither funnel may drift.
                // Installation-scoped jobs and denied/unauthenticated outcomes
                // never fall back to the `GITHUB_TOKEN` env var.
                let (token, no_fallback) = match resolve_github_token_for_job_checked(
                    pool,
                    settings,
                    &user_id,
                    installation_id,
                )
                .await
                {
                    Ok(ResolvedGitHubToken::Token(tok)) => (Some(tok), installation_id.is_some()),
                    Ok(ResolvedGitHubToken::Denied) | Ok(ResolvedGitHubToken::Unauthenticated) => {
                        (None, true)
                    }
                    Err(e) => {
                        error!("Worker: failed to resolve GitHub token for job {job_id}: {e}");
                        if let Err(fail_err) = crate::orchestrator::execution::fail_job_if_unowned(
                            pool,
                            &job_id,
                            &format!("failed to resolve GitHub credential: {e}"),
                        )
                        .await
                        {
                            error!(
                                "Worker: failed to record unowned failure for job {job_id}: {fail_err}"
                            );
                        }
                        crate::orchestrator::broadcast_job_progress(pool, &job_id).await;
                        return Ok(());
                    }
                };
                run_audit_job_with_policy(
                    pool,
                    &job_id,
                    &user_id,
                    &repo_url,
                    &repo_branch,
                    custom_email.as_deref(),
                    token.as_deref(),
                    requested_sha.as_deref(),
                    no_fallback,
                )
                .await;
                // Reporting back never reopens the audit: the job is terminal
                // and the check reflects its recorded outcome.
                maybe_post_github_check(pool, settings, &job_id).await;
            }
            Self::Housekeeping => {
                info!("Worker: running housekeeping");
                let stats = HousekeepingService::run(pool).await?;
                info!("Worker: housekeeping completed — {}", stats);
            }
        }
        Ok(())
    }
}

pub struct WorkerPool {
    pool: PgPool,
    settings: Settings,
    running: Arc<RwLock<bool>>,
    shutdown: Arc<tokio::sync::Notify>,
    active_jobs: Arc<RwLock<Vec<String>>>,
    handles: Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl WorkerPool {
    pub fn new(pool: PgPool, settings: Settings) -> Self {
        Self {
            pool,
            settings,
            running: Arc::new(RwLock::new(false)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
            active_jobs: Arc::new(RwLock::new(Vec::new())),
            handles: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        }
    }
    pub async fn start(&self, num_workers: usize) {
        {
            let mut r = self.running.write().await;
            *r = true;
        }
        let mut spawned = Vec::with_capacity(num_workers + 2);
        for i in 0..num_workers {
            let pool = self.pool.clone();
            let settings = self.settings.clone();
            let running = self.running.clone();
            let shutdown = self.shutdown.clone();
            let active_jobs = self.active_jobs.clone();
            spawned.push(tokio::spawn(async move {
                Self::worker_loop(i, pool, settings, running, shutdown, active_jobs).await;
            }));
        }
        let pool = self.pool.clone();
        let settings = self.settings.clone();
        let running = self.running.clone();
        let shutdown = self.shutdown.clone();
        spawned.push(tokio::spawn(async move {
            Self::housekeeping_loop(pool, settings, running, shutdown).await;
        }));

        // Orphan reaper: closes executions whose owner stopped heartbeating.
        let pool = self.pool.clone();
        let running = self.running.clone();
        let shutdown = self.shutdown.clone();
        spawned.push(tokio::spawn(async move {
            // Wait 15 seconds on startup before first check to let workers claim jobs
            tokio::select! {
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(15)) => {}
                _ = shutdown.notified() => return,
            }
            loop {
                if !*running.read().await {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(tokio::time::Duration::from_secs(60)) => {}
                    _ = shutdown.notified() => break,
                }
                if !*running.read().await {
                    break;
                }

                // Phase 12.1: the reaper closes executions through the lease-aware
                // `reap_abandoned_execution`, which proves abandonment with the
                // heartbeat cutoff and releases the job back to `queued` (or
                // `cancelled`/`failed` per HIGH-11) only when no live execution
                // remains.
                let stale_execution_cutoff = chrono::Utc::now() - chrono::Duration::minutes(5);
                let abandoned: Vec<(String, String)> = match sqlx::query_as(
                    "SELECT id, job_id FROM audit_executions
                      WHERE status='running'
                        AND COALESCE(heartbeat_at, started_at) < $1",
                )
                .bind(stale_execution_cutoff.naive_utc())
                .fetch_all(&pool)
                .await
                {
                    Ok(rows) => rows,
                    Err(e) => {
                        warn!("Orphan reaper failed to query abandoned executions: {e}");
                        continue;
                    }
                };

                for (execution_id, job_id) in abandoned {
                    if !*running.read().await {
                        break;
                    }
                    warn!(
                        "Reaping abandoned execution {execution_id} of job {job_id} (owner stopped heartbeating)"
                    );
                    match crate::orchestrator::execution::reap_abandoned_execution(
                        &pool,
                        &execution_id,
                        &stale_execution_cutoff.naive_utc(),
                        "execution owner stopped heartbeating (recovered by reaper)",
                    )
                    .await
                    {
                        Ok(true) => {
                            crate::orchestrator::broadcast_job_progress(&pool, &job_id).await;
                        }
                        Ok(false) => {}
                        Err(e) => {
                            warn!(
                                "Failed to reap abandoned execution {execution_id} of job {job_id}: {e}"
                            );
                        }
                    }
                }
            }
        }));

        let mut handles = self.handles.lock().await;
        handles.extend(spawned);
    }
    pub async fn stop(&self) {
        {
            let mut r = self.running.write().await;
            *r = false;
        }
        self.shutdown.notify_waiters();
        info!("Worker pool shutting down");

        let handles = {
            let mut guard = self.handles.lock().await;
            std::mem::take(&mut *guard)
        };
        if handles.is_empty() {
            return;
        }
        let drain_timeout = tokio::time::Duration::from_secs(15);
        let mut remaining = handles;
        let drained = tokio::time::timeout(drain_timeout, async {
            while let Some(handle) = remaining.last_mut() {
                let _ = handle.await;
                remaining.pop();
            }
        })
        .await;
        if drained.is_err() {
            warn!("Worker pool drain timed out after 15s; aborting remaining tasks");
            for handle in remaining {
                handle.abort();
            }
        }
    }

    /// Worker loop: uses atomic `FOR UPDATE SKIP LOCKED` to claim exactly one job.
    /// Multiple workers can run concurrently without racing on the same job.
    async fn worker_loop(
        id: usize,
        pool: sqlx::PgPool,
        settings: Settings,
        running: Arc<RwLock<bool>>,
        shutdown: Arc<tokio::sync::Notify>,
        active_jobs: Arc<RwLock<Vec<String>>>,
    ) {
        loop {
            {
                let r = running.read().await;
                if !*r {
                    break;
                }
            }

            // Sweep any queued jobs that already have cancel_requested = true so
            // they terminate cleanly as 'cancelled' without claiming a worker or
            // contacting GitHub.
            match sqlx::query_scalar::<_, String>(
                "UPDATE audit_jobs
                    SET status='cancelled', finished_at=NOW(), security_score=NULL,
                        error_message='Job cancelled by user',
                        cancel_requested=false, cancel_requested_at=NULL
                  WHERE id IN (
                      SELECT id FROM audit_jobs
                       WHERE status='queued' AND cancel_requested=true
                       ORDER BY created_at ASC LIMIT 50
                       FOR UPDATE SKIP LOCKED
                  )
                  RETURNING id",
            )
            .fetch_all(&pool)
            .await
            {
                Ok(cancelled_ids) => {
                    for cancelled_id in cancelled_ids {
                        info!(
                            "Worker {}: cancelled queued job {} before execution",
                            id, cancelled_id
                        );
                        crate::orchestrator::broadcast_job_progress(&pool, &cancelled_id).await;
                    }
                }
                Err(e) => {
                    warn!(
                        "Worker {}: failed to sweep cancel-requested queued jobs: {}",
                        id, e
                    );
                }
            }

            // Atomic claim: SELECT + UPDATE in one statement with row-level locking.
            // FOR UPDATE SKIP LOCKED ensures each worker grabs a different job.
            let claimed: Option<AuditJob> = match sqlx::query_as::<_, AuditJob>(
                "UPDATE audit_jobs SET status='running', started_at=NOW() WHERE id = (SELECT id FROM audit_jobs WHERE status='queued' AND cancel_requested=false ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING *"
            )
                .fetch_optional(&pool)
                .await
            {
                Ok(job) => job,
                Err(e) => {
                    error!("Worker {}: failed to claim job from queue: {}", id, e);
                    tokio::select! {
                        _ = tokio::time::sleep(tokio::time::Duration::from_secs(5)) => {}
                        _ = shutdown.notified() => break,
                    }
                    continue;
                }
            };

            if let Some(job) = claimed {
                info!("Worker {}: claimed job {}", id, job.id);
                crate::orchestrator::broadcast_job_progress(&pool, &job.id).await;

                {
                    let mut active = active_jobs.write().await;
                    active.push(job.id.clone());
                }

                // One shared job-run path (timeout, execution, and the guarded
                // failure write all live in `run_audit_job_with_policy`), with
                // the same token resolution as `WorkerTask::execute`.
                let token_outcome = resolve_github_token_for_job_checked(
                    &pool,
                    &settings,
                    &job.user_id,
                    job.github_installation_id,
                )
                .await;
                match token_outcome {
                    Ok(resolved) => {
                        let (token, no_fallback) = match resolved {
                            ResolvedGitHubToken::Token(tok) => {
                                (Some(tok), job.github_installation_id.is_some())
                            }
                            ResolvedGitHubToken::Denied | ResolvedGitHubToken::Unauthenticated => {
                                (None, true)
                            }
                        };
                        run_audit_job_with_policy(
                            &pool,
                            &job.id,
                            &job.user_id,
                            &job.repo_url,
                            &job.repo_branch,
                            None,
                            token.as_deref(),
                            job.requested_commit_sha.as_deref(),
                            no_fallback,
                        )
                        .await;
                        maybe_post_github_check(&pool, &settings, &job.id).await;
                    }
                    Err(e) => {
                        error!(
                            "Worker {}: failed to resolve GitHub token for job {}: {}",
                            id, job.id, e
                        );
                        if let Err(fail_err) = crate::orchestrator::execution::fail_job_if_unowned(
                            &pool,
                            &job.id,
                            &format!("failed to resolve GitHub credential: {e}"),
                        )
                        .await
                        {
                            error!(
                                "Worker {}: failed to record unowned failure for job {}: {}",
                                id, job.id, fail_err
                            );
                        }
                        crate::orchestrator::broadcast_job_progress(&pool, &job.id).await;
                    }
                }

                {
                    let mut active = active_jobs.write().await;
                    active.retain(|jid| jid != &job.id);
                }
            } else {
                // No jobs available — back off to reduce DB polling pressure
                tokio::select! {
                    _ = tokio::time::sleep(tokio::time::Duration::from_secs(5)) => {}
                    _ = shutdown.notified() => break,
                }
            }
        }
    }
    async fn housekeeping_loop(
        pool: sqlx::PgPool,
        settings: Settings,
        running: Arc<RwLock<bool>>,
        shutdown: Arc<tokio::sync::Notify>,
    ) {
        // housekeeping_interval_seconds is authoritative. It previously arrived
        // here as `_settings` and was ignored in favour of a hardcoded 3600,
        // while `default_housekeeping_interval()` independently returned the same
        // value, so the setting looked configurable but silently was not.
        //
        // `Settings::validate` rejects non-positive values, because
        // `tokio::time::interval` panics on a zero duration and this task is
        // spawned without supervision, so that panic would go unseen.
        let period = settings.housekeeping_interval_seconds.max(1) as u64;
        tracing::info!(
            "Housekeeping loop interval: {}s (from housekeeping_interval_seconds)",
            period
        );
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(period));
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown.notified() => break,
            }
            {
                let r = running.read().await;
                if !*r {
                    break;
                }
            }
            if let Err(e) = HousekeepingService::run(&pool).await {
                warn!("Housekeeping failed: {}", e);
            }
            if let Err(e) = deletion_lifecycle::process(&pool, &settings).await {
                warn!("Deletion lifecycle processing failed: {}", e);
            }
        }
    }
}

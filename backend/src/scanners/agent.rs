//! Scanner agents — independent, durable per-scanner execution lifecycle.
//!
//! Four deterministic software agents (not LLM agents) share one contract:
//! identity, version, applicability, environment availability, execution,
//! timeout/cancellation, output parsing, finding normalization, coverage, and
//! execution metadata. Each agent owns one row in `scanner_executions` for the
//! audit execution attempt, and that row is the source of truth for live
//! progress.
//!
//! Progress is derived only from persisted lifecycle states. A scanner's
//! external process is opaque, so while it is running the frontend is told the
//! scanner is `indeterminate`; no elapsed-time percentage is invented. A
//! scanner is `completed` only when the tool actually ran and its report
//! parsed. An unavailable scanner is `unavailable`, never a successful zero.
//!
//! Lifecycle: queued -> running (preparing, checking availability,
//! discovering files, executing) -> parsing -> validating -> completed, or a
//! terminal failed/timed_out/cancelled/unavailable/skipped state. The database
//! trigger in migration `20261225000001` rejects illegal transitions and
//! backwards progress stages.

use super::{
    failed_result, skipped_result, ScanInput, Scanner, ScannerAdapter, ScannerOutcome,
    ScannerResult,
};
use crate::error::{AppError, Result};
use crate::services::redaction::redact_text;
use crate::services::sandbox::{ExecutionMode, SandboxManager};
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Scanner names managed by the agent layer, in deterministic sequential order
/// (lightest in-process engines first, heavier external tools last).
pub const SCANNER_AGENT_NAMES: [&str; 6] =
    ["native", "cicd", "gitleaks", "osv", "semgrep", "trivy"];

/// Explicit scanner execution states. The database check constraint mirrors
/// this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScannerExecutionStatus {
    Pending,
    Queued,
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Unavailable,
    Skipped,
}

impl ScannerExecutionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "unavailable",
            Self::Skipped => "skipped",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "pending" => Self::Pending,
            "queued" => Self::Queued,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "timed_out" => Self::TimedOut,
            "cancelled" => Self::Cancelled,
            "unavailable" => Self::Unavailable,
            "skipped" => Self::Skipped,
            _ => Self::Failed,
        }
    }

    /// Terminal states are immutable in the database and never move backwards.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::TimedOut
                | Self::Cancelled
                | Self::Unavailable
                | Self::Skipped
        )
    }
}

/// Verified execution stages reported by the backend. Each transition is
/// emitted only after the agent actually reaches that stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStage {
    Queued,
    PreparingRepository,
    CheckingAvailability,
    DiscoveringFiles,
    ExecutingScanner,
    ParsingResults,
    ValidatingFindings,
    PersistingResults,
    Completed,
}

impl ProgressStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::PreparingRepository => "preparing_repository",
            Self::CheckingAvailability => "checking_availability",
            Self::DiscoveringFiles => "discovering_files",
            Self::ExecutingScanner => "executing_scanner",
            Self::ParsingResults => "parsing_results",
            Self::ValidatingFindings => "validating_findings",
            Self::PersistingResults => "persisting_results",
            Self::Completed => "completed",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "queued" => Self::Queued,
            "preparing_repository" => Self::PreparingRepository,
            "checking_availability" => Self::CheckingAvailability,
            "discovering_files" => Self::DiscoveringFiles,
            "executing_scanner" => Self::ExecutingScanner,
            "parsing_results" => Self::ParsingResults,
            "validating_findings" => Self::ValidatingFindings,
            "persisting_results" => Self::PersistingResults,
            "completed" => Self::Completed,
            _ => Self::Queued,
        }
    }

    /// Deterministic progress weight for this verified stage. These weights
    /// count completed lifecycle work only; they never estimate elapsed time
    /// inside an external process. `ExecutingScanner` is the last verified
    /// point before the tool returns, so it carries a small weight and the
    /// scanner is shown as indeterminate while there.
    pub fn weight(self) -> f64 {
        match self {
            Self::Queued => 0.0,
            Self::PreparingRepository => 0.05,
            Self::CheckingAvailability => 0.10,
            Self::DiscoveringFiles => 0.15,
            Self::ExecutingScanner => 0.20,
            Self::ParsingResults => 0.85,
            Self::ValidatingFindings => 0.92,
            Self::PersistingResults => 0.97,
            Self::Completed => 1.0,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Queued => 0,
            Self::PreparingRepository => 1,
            Self::CheckingAvailability => 2,
            Self::DiscoveringFiles => 3,
            Self::ExecutingScanner => 4,
            Self::ParsingResults => 5,
            Self::ValidatingFindings => 6,
            Self::PersistingResults => 7,
            Self::Completed => 8,
        }
    }
}

/// Identity and capability snapshot for one agent, derived from its
/// [`ScannerAdapter`] so the orchestrator never hardcodes tool details.
#[derive(Debug, Clone)]
pub struct ScannerDescriptor {
    pub name: String,
    pub version: String,
    pub mode: String,
    pub parser: String,
    pub image: String,
    pub requires_network: bool,
}

impl ScannerDescriptor {
    pub fn from_adapter(adapter: &dyn ScannerAdapter) -> Self {
        let spec: Scanner = adapter.scanner_spec();
        let caps = adapter.capabilities();
        Self {
            name: adapter.id().to_string(),
            version: spec.version.to_string(),
            mode: spec.mode.to_string(),
            parser: spec.parser.to_string(),
            image: spec.image.to_string(),
            requires_network: caps.requires_network,
        }
    }
}

/// Persisted scanner execution row.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ScannerExecutionRow {
    pub id: String,
    pub audit_execution_id: String,
    pub job_id: String,
    pub scanner_name: String,
    pub scanner_version: String,
    pub attempt_number: i32,
    pub execution_mode: String,
    pub status: String,
    pub progress_stage: String,
    pub started_at: Option<NaiveDateTime>,
    pub completed_at: Option<NaiveDateTime>,
    pub heartbeat_at: Option<NaiveDateTime>,
    pub duration_ms: Option<i64>,
    pub finding_count: Option<i32>,
    pub coverage_status: String,
    pub error_code: Option<String>,
    pub sanitized_error_message: Option<String>,
    pub execution_metadata: serde_json::Value,
}

/// API view of one scanner's execution progress.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerProgress {
    pub scanner_execution_id: String,
    pub scanner_name: String,
    pub scanner_version: String,
    pub execution_mode: String,
    pub status: ScannerExecutionStatus,
    pub progress_stage: ProgressStage,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub finding_count: Option<i32>,
    pub coverage_status: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    /// True when the tool is running and cannot honestly report internal
    /// progress. The UI shows an indeterminate indicator, not a fake percent.
    pub indeterminate: bool,
    pub progress_percent: Option<f64>,
    pub execution_metadata: serde_json::Value,
}

/// Coverage counts derived from persisted scanner states.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerCoverage {
    pub applicable: usize,
    pub completed: usize,
    pub failed: usize,
    pub unavailable: usize,
    pub skipped: usize,
    pub running: usize,
    pub queued: usize,
    pub partial: bool,
}

/// Backend-owned progress snapshot for one audit attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditProgress {
    pub job_id: String,
    pub audit_execution_id: Option<String>,
    pub attempt_number: Option<i32>,
    pub audit_status: String,
    pub terminal: bool,
    pub progress_percent: f64,
    pub indeterminate: bool,
    pub scanners: Vec<ScannerProgress>,
    pub coverage: ScannerCoverage,
    pub computed_at: String,
}

/// Maximum concurrent scanner processes. Bounded for a small free-tier host;
/// override with `SCANNER_MAX_CONCURRENCY` (1..=4).
pub fn max_concurrency() -> usize {
    // Docker-free / Render Free defaults strictly to sequential execution (1).
    let default = if std::env::var("RENDER").is_ok()
        || crate::services::sandbox::ExecutionMode::resolve()
            == crate::services::sandbox::ExecutionMode::Native
    {
        1
    } else {
        crate::services::admission::max_concurrent_external_scanners()
    };
    std::env::var("SCANNER_MAX_CONCURRENCY")
        .or_else(|_| std::env::var("MAX_CONCURRENT_EXTERNAL_SCANNERS"))
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .map(|value| value.clamp(1, 4))
        .unwrap_or(default)
}

fn sanitize_message(message: &str) -> String {
    let redacted = redact_text(message, 500);
    redacted.chars().take(500).collect()
}

fn to_utc_string(value: NaiveDateTime) -> String {
    value.and_utc().to_rfc3339()
}

/// Pure progress calculation over persisted rows. Unit-tested without a
/// database or Docker.
pub fn compute_audit_progress(job_status: &str, rows: &[ScannerExecutionRow]) -> AuditProgress {
    let terminal = matches!(
        job_status,
        "completed" | "partial" | "failed" | "cancelled" | "engine_unavailable"
    );

    let mut scanners: Vec<ScannerProgress> = rows
        .iter()
        .map(|row| {
            let status = ScannerExecutionStatus::parse(&row.status);
            let stage = ProgressStage::parse(&row.progress_stage);
            let indeterminate = status == ScannerExecutionStatus::Running
                && stage == ProgressStage::ExecutingScanner;
            let progress_percent = if status.is_terminal() {
                Some(100.0)
            } else if indeterminate {
                None
            } else if status == ScannerExecutionStatus::Queued
                || status == ScannerExecutionStatus::Pending
            {
                Some(0.0)
            } else {
                Some(stage.weight() * 100.0)
            };
            ScannerProgress {
                scanner_execution_id: row.id.clone(),
                scanner_name: row.scanner_name.clone(),
                scanner_version: row.scanner_version.clone(),
                execution_mode: row.execution_mode.clone(),
                status,
                progress_stage: stage,
                started_at: row.started_at.map(to_utc_string),
                completed_at: row.completed_at.map(to_utc_string),
                duration_ms: row.duration_ms,
                finding_count: row.finding_count,
                coverage_status: row.coverage_status.clone(),
                error_code: row.error_code.clone(),
                error_message: row.sanitized_error_message.clone(),
                indeterminate,
                progress_percent,
                execution_metadata: row.execution_metadata.clone(),
            }
        })
        .collect();
    scanners.sort_by(|a, b| a.scanner_name.cmp(&b.scanner_name));

    let mut coverage = ScannerCoverage {
        applicable: 0,
        completed: 0,
        failed: 0,
        unavailable: 0,
        skipped: 0,
        running: 0,
        queued: 0,
        partial: false,
    };
    let mut weight_sum = 0.0;
    let mut indeterminate = false;
    for scanner in &scanners {
        match scanner.status {
            ScannerExecutionStatus::Skipped => {
                coverage.skipped += 1;
                if scanner.coverage_status == "unknown" {
                    coverage.partial = true;
                }
                continue;
            }
            ScannerExecutionStatus::Unavailable => {
                coverage.unavailable += 1;
                coverage.applicable += 1;
                weight_sum += 1.0;
                coverage.partial = true;
                continue;
            }
            _ => {}
        }
        coverage.applicable += 1;
        match scanner.status {
            ScannerExecutionStatus::Completed => {
                coverage.completed += 1;
                weight_sum += 1.0;
            }
            ScannerExecutionStatus::Failed => {
                coverage.failed += 1;
                weight_sum += 1.0;
                coverage.partial = true;
            }
            ScannerExecutionStatus::TimedOut => {
                coverage.failed += 1;
                weight_sum += 1.0;
                coverage.partial = true;
            }
            ScannerExecutionStatus::Cancelled => {
                coverage.failed += 1;
                weight_sum += 1.0;
                coverage.partial = true;
            }
            ScannerExecutionStatus::Running => {
                coverage.running += 1;
                if scanner.indeterminate {
                    indeterminate = true;
                }
                weight_sum += scanner.progress_stage.weight();
            }
            ScannerExecutionStatus::Queued | ScannerExecutionStatus::Pending => {
                coverage.queued += 1;
            }
            ScannerExecutionStatus::Skipped | ScannerExecutionStatus::Unavailable => {}
        }
    }

    let progress_percent = if terminal {
        100.0
    } else if coverage.applicable == 0 {
        0.0
    } else {
        // Never report 100% before the audit reaches its validated terminal
        // state, even if every scanner has finished and only report assembly
        // remains.
        ((weight_sum / coverage.applicable as f64) * 100.0).min(99.0)
    };

    AuditProgress {
        job_id: rows
            .first()
            .map(|row| row.job_id.clone())
            .unwrap_or_default(),
        audit_execution_id: rows.first().map(|row| row.audit_execution_id.clone()),
        attempt_number: rows.first().map(|row| row.attempt_number),
        audit_status: job_status.to_string(),
        terminal,
        progress_percent: (progress_percent * 100.0).round() / 100.0,
        indeterminate,
        scanners,
        coverage,
        computed_at: chrono::Utc::now().to_rfc3339(),
    }
}

/// Latest attempt's scanner progress for a job, owned by the caller.
pub async fn load_progress(pool: &PgPool, job_id: &str, job_status: &str) -> Result<AuditProgress> {
    let execution: Option<(String, i32)> = sqlx::query_as(
        "SELECT id, attempt_number FROM audit_executions
          WHERE job_id = $1 ORDER BY attempt_number DESC LIMIT 1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?;

    let rows: Vec<ScannerExecutionRow> = match execution.as_ref() {
        Some((execution_id, _)) => sqlx::query_as::<_, ScannerExecutionRow>(
            "SELECT * FROM scanner_executions WHERE audit_execution_id = $1 ORDER BY scanner_name",
        )
        .bind(execution_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?,
        None => Vec::new(),
    };
    let mut progress = compute_audit_progress(job_status, &rows);
    progress.job_id = job_id.to_string();
    if progress.audit_execution_id.is_none() {
        if let Some((execution_id, attempt)) = execution {
            progress.audit_execution_id = Some(execution_id);
            progress.attempt_number = Some(attempt);
        }
    }
    Ok(progress)
}

/// The latest attempt's scanner rows for SSE payloads.
pub async fn load_latest_progress(pool: &PgPool, job_id: &str) -> Option<AuditProgress> {
    let status: Option<(String,)> = sqlx::query_as("SELECT status FROM audit_jobs WHERE id = $1")
        .bind(job_id)
        .fetch_optional(pool)
        .await
        .ok()?;
    let (status,) = status?;
    load_progress(pool, job_id, &status).await.ok()
}

fn mode_str(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::Container => "container",
        ExecutionMode::Native => "native",
    }
}

async fn agent_available(name: &str, mode: ExecutionMode) -> bool {
    if name == "cicd" || name == "native" {
        // Deterministic in-process Rust scanners; no external binary or daemon.
        return true;
    }
    match mode {
        ExecutionMode::Native => {
            if name == "osv" && crate::services::egress_policy::resolve_osv_egress_proxy().is_err()
            {
                return false;
            }
            crate::services::native_exec::scanner_available(name)
        }
        ExecutionMode::Container => {
            if name == "trivy" {
                // Trivy runs strictly Docker-free in filesystem mode; never via Docker daemon.
                return crate::services::native_exec::scanner_available("trivy");
            }
            crate::api::routes_health::container_scanner_ready(name).await
        }
    }
}

/// Insert one queued row per agent for this attempt. Returns scanner name -> row id.
pub async fn ensure_scanner_executions(
    pool: &PgPool,
    lease: &crate::orchestrator::execution::ExecutionLease,
    descriptors: &[ScannerDescriptor],
    mode: ExecutionMode,
) -> Result<HashMap<String, String>> {
    let mut ids = HashMap::new();
    for descriptor in descriptors {
        let id = crate::utils::generate_uuid();
        sqlx::query(
            "INSERT INTO scanner_executions
                (id, audit_execution_id, job_id, scanner_name, scanner_version,
                 attempt_number, execution_mode, status, progress_stage, coverage_status,
                 execution_metadata)
             VALUES ($1,$2,$3,$4,$5,$6,$7,'queued','queued','unknown',CAST($8 AS JSONB))
             ON CONFLICT (audit_execution_id, scanner_name, attempt_number) DO NOTHING",
        )
        .bind(&id)
        .bind(&lease.execution_id)
        .bind(&lease.job_id)
        .bind(&descriptor.name)
        .bind(&descriptor.version)
        .bind(lease.attempt_number)
        .bind(mode_str(mode))
        .bind(
            serde_json::json!({
                "mode": descriptor.mode,
                "parser": descriptor.parser,
                "image": descriptor.image,
                "requires_network": descriptor.requires_network,
            })
            .to_string(),
        )
        .execute(pool)
        .await
        .map_err(AppError::Database)?;

        let row_id: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM scanner_executions
              WHERE audit_execution_id=$1 AND scanner_name=$2 AND attempt_number=$3",
        )
        .bind(&lease.execution_id)
        .bind(&descriptor.name)
        .bind(lease.attempt_number)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;
        let row_id = row_id.map(|(id,)| id).ok_or_else(|| {
            AppError::Internal(format!(
                "scanner execution row missing after insert for {}",
                descriptor.name
            ))
        })?;
        ids.insert(descriptor.name.clone(), row_id);
    }
    crate::orchestrator::state_machine::broadcast_scanner_progress(
        pool,
        &lease.job_id,
        "scanner_queued",
    )
    .await;
    Ok(ids)
}

/// Underlying transition write, without broadcasting.
/// Fails closed if zero rows are updated (missing row or rejected by immutability guard).
#[allow(clippy::too_many_arguments)]
pub async fn write_scanner_state(
    pool: &PgPool,
    id: &str,
    audit_execution_id: &str,
    status: ScannerExecutionStatus,
    stage: Option<ProgressStage>,
    finding_count: Option<i32>,
    coverage: Option<&str>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    metadata: Option<serde_json::Value>,
) -> Result<()> {
    let stage_text = stage.map(|value| value.as_str());
    let error_message = error_message.map(sanitize_message);
    let metadata_text = metadata.map(|value| value.to_string());
    let res = sqlx::query(
        "UPDATE scanner_executions SET
            status = $3,
            progress_stage = COALESCE($4, progress_stage),
            started_at = CASE WHEN $3 = 'running' AND started_at IS NULL THEN NOW() ELSE started_at END,
            completed_at = CASE WHEN $3 IN ('completed','failed','timed_out','cancelled','unavailable','skipped')
                                THEN COALESCE(completed_at, NOW()) ELSE completed_at END,
            duration_ms = CASE WHEN $3 IN ('completed','failed','timed_out','cancelled','unavailable','skipped')
                               THEN COALESCE(duration_ms, GREATEST(0, (EXTRACT(EPOCH FROM (NOW() - COALESCE(started_at, created_at))) * 1000)::bigint))
                               ELSE duration_ms END,
            heartbeat_at = NOW(),
            finding_count = COALESCE($5, finding_count),
            coverage_status = COALESCE($6, coverage_status),
            error_code = $7,
            sanitized_error_message = COALESCE($8, sanitized_error_message),
            execution_metadata = CASE WHEN $9 IS NULL THEN execution_metadata
                                      ELSE execution_metadata || CAST($9 AS JSONB) END,
            updated_at = NOW()
          WHERE id = $1
            AND audit_execution_id = $2
            AND EXISTS (
                SELECT 1 FROM audit_executions ae
                 WHERE ae.id = $2 AND ae.status = 'running'
            )",
    )
    .bind(id)
    .bind(audit_execution_id)
    .bind(status.as_str())
    .bind(stage_text)
    .bind(finding_count)
    .bind(coverage)
    .bind(error_code)
    .bind(error_message.as_deref())
    .bind(metadata_text.as_deref())
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    if res.rows_affected() != 1 {
        return Err(AppError::Internal(format!(
            "scanner execution {id} state update affected {} rows (expected 1)",
            res.rows_affected()
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn transition(
    pool: &PgPool,
    id: &str,
    audit_execution_id: &str,
    job_id: &str,
    event: &str,
    status: ScannerExecutionStatus,
    stage: Option<ProgressStage>,
    finding_count: Option<i32>,
    coverage: Option<&str>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    metadata: Option<serde_json::Value>,
) -> Result<()> {
    write_scanner_state(
        pool,
        id,
        audit_execution_id,
        status,
        stage,
        finding_count,
        coverage,
        error_code,
        error_message,
        metadata,
    )
    .await?;
    crate::orchestrator::state_machine::broadcast_scanner_progress(pool, job_id, event).await;
    Ok(())
}

/// Map an adapter result onto the persisted terminal state and run the
/// per-scanner stage transitions. Called inside the spawned agent task.
struct AgentTask {
    adapter: Arc<dyn ScannerAdapter>,
    descriptor: ScannerDescriptor,
    row_id: String,
}

fn audit_deadline_from_env() -> Option<tokio::time::Instant> {
    if let Ok(raw) = std::env::var("AUDIT_TIMEOUT_SECS") {
        if let Ok(secs) = raw.trim().parse::<u64>() {
            if secs > 0 {
                return Some(tokio::time::Instant::now() + std::time::Duration::from_secs(secs));
            }
        }
    }
    if std::env::var("RENDER").is_ok() {
        return Some(tokio::time::Instant::now() + std::time::Duration::from_secs(600));
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn run_agent_task(
    pool: PgPool,
    job_id: String,
    audit_execution_id: String,
    sandbox_mode: ExecutionMode,
    snapshot: Option<crate::agents::fetch::RepoSnapshot>,
    input: ScanInput,
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
    deadline: Option<tokio::time::Instant>,
    task: AgentTask,
) -> ScannerResult {
    let spec = task.adapter.scanner_spec();
    let row_id = task.row_id.clone();
    match try_run_agent_task(
        pool.clone(),
        job_id.clone(),
        audit_execution_id.clone(),
        sandbox_mode,
        snapshot,
        input.clone(),
        cancel,
        deadline,
        task,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            tracing::error!(
                scanner_execution_id = %row_id,
                job_id = %job_id,
                "scanner lifecycle persistence failed; aborting scanner: {error}"
            );
            let reason = format!("scanner lifecycle persistence failed: {error}");
            let _ = transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_failed",
                ScannerExecutionStatus::Failed,
                None,
                None,
                Some("unknown"),
                Some("lifecycle_persistence_error"),
                Some(&reason),
                None,
            )
            .await;
            failed_result(
                &spec,
                &input,
                reason,
                serde_json::json!({ "detail": "lifecycle_persistence_error" }),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_run_agent_task(
    pool: PgPool,
    job_id: String,
    audit_execution_id: String,
    sandbox_mode: ExecutionMode,
    snapshot: Option<crate::agents::fetch::RepoSnapshot>,
    input: ScanInput,
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
    deadline: Option<tokio::time::Instant>,
    task: AgentTask,
) -> Result<ScannerResult> {
    let spec = task.adapter.scanner_spec();
    let name = task.descriptor.name.clone();
    let row_id = task.row_id.clone();

    if cancel() {
        let result = super::cancelled_result(&spec, &input);
        transition(
            &pool,
            &row_id,
            &audit_execution_id,
            &job_id,
            "scanner_cancelled",
            ScannerExecutionStatus::Cancelled,
            Some(ProgressStage::Completed),
            None,
            Some("unknown"),
            Some("scanner_cancelled"),
            Some("scan was cancelled"),
            None,
        )
        .await?;
        return Ok(result);
    }

    // queued -> running, stage: preparing repository.
    transition(
        &pool,
        &row_id,
        &audit_execution_id,
        &job_id,
        "scanner_started",
        ScannerExecutionStatus::Running,
        Some(ProgressStage::PreparingRepository),
        None,
        None,
        None,
        None,
        Some(serde_json::json!({
            "applicable": true,
            "execution_mode": mode_str(sandbox_mode),
        })),
    )
    .await?;

    // Applicability: a genuinely inapplicable scanner is skipped, not failed
    // and not a clean zero-finding result.
    if let Some(ref snap) = snapshot {
        if !task.adapter.detect_applicability(snap) {
            let reason = if name == "osv" {
                "no supported dependency manifests found in the repository"
            } else {
                "scanner does not apply to this repository"
            };
            let result = skipped_result(&spec, &input, reason);
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_skipped",
                ScannerExecutionStatus::Skipped,
                Some(ProgressStage::Completed),
                None,
                Some("not_applicable"),
                Some("not_applicable"),
                Some(reason),
                Some(serde_json::json!({ "applicable": false })),
            )
            .await?;
            return Ok(result);
        }
    }

    // Availability: an unavailable dependency is explicit and never reported
    // as a successful scan.
    transition(
        &pool,
        &row_id,
        &audit_execution_id,
        &job_id,
        "scanner_stage_changed",
        ScannerExecutionStatus::Running,
        Some(ProgressStage::CheckingAvailability),
        None,
        None,
        None,
        None,
        None,
    )
    .await?;
    if !agent_available(&name, sandbox_mode).await {
        let mem = crate::services::admission::MemorySnapshot::sample();
        let reason = match sandbox_mode {
            ExecutionMode::Native => format!(
                "SKIP_DEPENDENCY_UNAVAILABLE: scanner '{name}' is not installed, not executable, or missing required proxy config"
            ),
            ExecutionMode::Container => {
                "SKIP_DEPENDENCY_UNAVAILABLE: container runtime (Docker/authz/image/proxy) is unavailable for scanner execution"
                    .to_string()
            }
        };
        let result = failed_result(
            &spec,
            &input,
            reason.clone(),
            serde_json::json!({
                "detail": "scanner_unavailable",
                "decision_code": "SKIP_DEPENDENCY_UNAVAILABLE",
                "execution_mode": mode_str(sandbox_mode),
                "memory_available_mb": mem.estimated_available_mb,
                "memory_source": mem.source,
            }),
        );
        transition(
            &pool,
            &row_id,
            &audit_execution_id,
            &job_id,
            "scanner_unavailable",
            ScannerExecutionStatus::Unavailable,
            Some(ProgressStage::Completed),
            None,
            Some("unknown"),
            Some("SKIP_DEPENDENCY_UNAVAILABLE"),
            Some(&reason),
            Some(serde_json::json!({
                "available": false,
                "decision_code": "SKIP_DEPENDENCY_UNAVAILABLE",
            })),
        )
        .await?;
        return Ok(result);
    }

    // Resource-aware admission control (memory headroom, profile, repo size).
    let profile = crate::services::admission::ScanProfile::from_env();
    let mem_snapshot = crate::services::admission::MemorySnapshot::sample();
    let db_status_opt = if name == "trivy" {
        Some(crate::scanners::trivy::inspect_trivy_db_status().status)
    } else {
        None
    };
    let remaining_deadline_secs = deadline.map(|d| {
        d.saturating_duration_since(tokio::time::Instant::now())
            .as_secs()
    });
    let admission = crate::services::admission::evaluate_admission(
        &crate::services::admission::AdmissionRequest {
            scanner_name: &name,
            profile,
            applicable: true,
            binary_available: true,
            repo_total_bytes: input.total_size,
            repo_file_count: input.file_count,
            remaining_deadline_secs,
            memory: &mem_snapshot,
            configured_scanner_budget_mb:
                crate::services::admission::configured_scanner_memory_budget_mb(),
            db_status: db_status_opt.as_deref(),
        },
    );
    if !admission.decision.is_run() {
        let reason = admission
            .decision
            .reason()
            .unwrap_or("skipped by resource admission control")
            .to_string();
        let coverage_status = match admission.decision {
            crate::services::admission::AdmissionDecision::SkipUnsupportedEcosystem { .. }
            | crate::services::admission::AdmissionDecision::SkipProfileExcluded { .. } => {
                "not_applicable"
            }
            crate::services::admission::AdmissionDecision::SkipResourceLimit { .. }
            | crate::services::admission::AdmissionDecision::SkipTimeoutBudget { .. }
            | crate::services::admission::AdmissionDecision::Defer { .. }
            | crate::services::admission::AdmissionDecision::SkipDependencyUnavailable { .. }
            | crate::services::admission::AdmissionDecision::Run => "unknown",
        };
        let mut result = skipped_result(&spec, &input, &reason);
        result.execution_record["coverage"] = serde_json::json!(coverage_status);
        result.execution_record["admission"] =
            serde_json::to_value(&admission).unwrap_or(serde_json::Value::Null);
        result.execution_record["decision_code"] =
            serde_json::json!(admission.decision_code.clone());
        transition(
            &pool,
            &row_id,
            &audit_execution_id,
            &job_id,
            "scanner_skipped",
            ScannerExecutionStatus::Skipped,
            Some(ProgressStage::Completed),
            None,
            Some(coverage_status),
            Some(&admission.decision_code),
            Some(&reason),
            Some(serde_json::to_value(&admission).unwrap_or(serde_json::Value::Null)),
        )
        .await?;
        return Ok(result);
    }

    // Discovery stage.
    transition(
        &pool,
        &row_id,
        &audit_execution_id,
        &job_id,
        "scanner_stage_changed",
        ScannerExecutionStatus::Running,
        Some(ProgressStage::DiscoveringFiles),
        None,
        None,
        None,
        None,
        Some(serde_json::json!({
            "source_file_count": input.file_count,
            "source_total_size": input.total_size,
        })),
    )
    .await?;

    // Executing stage: external tool is opaque. The row stays Running here and
    // the progress API marks it indeterminate.
    transition(
        &pool,
        &row_id,
        &audit_execution_id,
        &job_id,
        "scanner_progress_changed",
        ScannerExecutionStatus::Running,
        Some(ProgressStage::ExecutingScanner),
        None,
        None,
        None,
        None,
        Some(serde_json::json!({ "indeterminate": true })),
    )
    .await?;

    let result = task
        .adapter
        .run(
            &input,
            &SandboxManager::with_mode(sandbox_mode),
            cancel.as_ref(),
        )
        .await;

    let outcome = result.outcome.clone();
    match outcome {
        ScannerOutcome::Cancelled => {
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_cancelled",
                ScannerExecutionStatus::Cancelled,
                Some(ProgressStage::ExecutingScanner),
                None,
                Some("unknown"),
                Some("scanner_cancelled"),
                Some("scan was cancelled"),
                None,
            )
            .await?;
        }
        ScannerOutcome::Success { finding_count } => {
            // Parsing was performed by the adapter's strict parser; then the
            // result passed adapter validation. The findings are actually
            // persisted by the audit's single finalization commit.
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_stage_changed",
                ScannerExecutionStatus::Running,
                Some(ProgressStage::ParsingResults),
                None,
                None,
                None,
                None,
                None,
            )
            .await?;
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_stage_changed",
                ScannerExecutionStatus::Running,
                Some(ProgressStage::ValidatingFindings),
                Some(finding_count as i32),
                Some("known"),
                None,
                None,
                None,
            )
            .await?;
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_stage_changed",
                ScannerExecutionStatus::Running,
                Some(ProgressStage::PersistingResults),
                Some(finding_count as i32),
                Some("known"),
                None,
                None,
                None,
            )
            .await?;
            let reported_coverage = result
                .execution_record
                .get("coverage")
                .and_then(|v| v.as_str());
            let is_partial_coverage = reported_coverage == Some("partial");
            let persisted_coverage = if is_partial_coverage {
                "partial"
            } else {
                "known"
            };
            let completion_state = if is_partial_coverage {
                if finding_count > 0 {
                    "completed_partial_with_findings"
                } else {
                    "completed_partial"
                }
            } else if finding_count > 0 {
                "completed_with_findings"
            } else {
                "completed_clean"
            };
            let detected_version = if sandbox_mode == ExecutionMode::Native
                && !matches!(name.as_str(), "native" | "cicd")
            {
                let ver_name = name.clone();
                tokio::task::spawn_blocking(move || {
                    crate::services::native_exec::scanner_version(&ver_name)
                })
                .await
                .ok()
                .flatten()
            } else {
                None
            };
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_completed",
                ScannerExecutionStatus::Completed,
                Some(ProgressStage::Completed),
                Some(finding_count as i32),
                Some(persisted_coverage),
                None,
                None,
                Some(serde_json::json!({
                    "finding_count": finding_count,
                    "completion_state": completion_state,
                    "detected_version": detected_version,
                    "profile": profile.as_str(),
                    "decision_code": "RUN",
                    "indeterminate": is_partial_coverage,
                })),
            )
            .await?;
        }
        ScannerOutcome::Failed { reason } => {
            let detail = result
                .execution_record
                .get("detail")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let code = if detail == "parse_error" {
                "invalid_output"
            } else if detail == "missing_report" {
                "missing_report"
            } else {
                "scanner_failed"
            };
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_failed",
                ScannerExecutionStatus::Failed,
                Some(ProgressStage::ExecutingScanner),
                None,
                Some("unknown"),
                Some(code),
                Some(&reason),
                Some(serde_json::json!({ "detail": detail })),
            )
            .await?;
        }
        ScannerOutcome::Timeout { limit_secs } => {
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_failed",
                ScannerExecutionStatus::TimedOut,
                Some(ProgressStage::ExecutingScanner),
                None,
                Some("unknown"),
                Some("scanner_timeout"),
                Some(&format!("scanner exceeded its {limit_secs}s timeout")),
                Some(serde_json::json!({ "timeout_secs": limit_secs })),
            )
            .await?;
        }
        ScannerOutcome::Skipped => {
            let reason = result
                .execution_record
                .get("reason")
                .and_then(|value| value.as_str())
                .unwrap_or("scanner is not applicable");
            transition(
                &pool,
                &row_id,
                &audit_execution_id,
                &job_id,
                "scanner_skipped",
                ScannerExecutionStatus::Skipped,
                Some(ProgressStage::Completed),
                None,
                Some("not_applicable"),
                Some("not_applicable"),
                Some(reason),
                None,
            )
            .await?;
        }
    }
    Ok(result)
}

/// Execute all four scanner agents for one attempt with bounded concurrency,
/// persisting every lifecycle transition and broadcasting real-time events.
///
/// Fails closed if initial lifecycle rows cannot be persisted.
/// Always returns one terminal result per configured adapter, even on task panic.
pub async fn run_scan_agents(
    pool: &PgPool,
    job_id: &str,
    lease: &crate::orchestrator::execution::ExecutionLease,
    snapshot: Option<&crate::agents::fetch::RepoSnapshot>,
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<Vec<ScannerResult>> {
    let adapters: Vec<Arc<dyn ScannerAdapter>> = super::runner::default_adapters();
    run_scan_agent_list(
        pool, job_id, lease, snapshot, input, sandbox, cancel, adapters,
    )
    .await
}

/// Inner dispatcher parameterized on the adapter slice so tests can inject a
/// panicking adapter and verify terminal persistence + partial coverage.
#[allow(clippy::too_many_arguments)]
pub async fn run_scan_agent_list(
    pool: &PgPool,
    job_id: &str,
    lease: &crate::orchestrator::execution::ExecutionLease,
    snapshot: Option<&crate::agents::fetch::RepoSnapshot>,
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
    adapters: Vec<Arc<dyn ScannerAdapter>>,
) -> Result<Vec<ScannerResult>> {
    let descriptors: Vec<ScannerDescriptor> = adapters
        .iter()
        .map(|adapter| ScannerDescriptor::from_adapter(adapter.as_ref()))
        .collect();
    let mode = sandbox.mode();
    let row_ids = ensure_scanner_executions(pool, lease, &descriptors, mode).await?;

    let permits = Arc::new(Semaphore::new(max_concurrency()));
    let audit_deadline = audit_deadline_from_env();
    struct SpawnedTask {
        spec: Scanner,
        name: String,
        row_id: String,
        handle: Option<tokio::task::JoinHandle<ScannerResult>>,
    }
    impl Drop for SpawnedTask {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                handle.abort();
            }
        }
    }
    let mut spawned = Vec::with_capacity(adapters.len());
    for (adapter, descriptor) in adapters.into_iter().zip(descriptors) {
        let row_id = row_ids.get(&descriptor.name).cloned().ok_or_else(|| {
            AppError::Internal(format!(
                "missing persisted scanner execution row for {}",
                descriptor.name
            ))
        })?;
        let spec = adapter.scanner_spec();
        let name = descriptor.name.clone();
        let permits = Arc::clone(&permits);
        let pool = pool.clone();
        let job_id = job_id.to_string();
        let execution_id = lease.execution_id.clone();
        let snapshot = snapshot.cloned();
        let input = input.clone();
        let cancel = Arc::clone(&cancel);
        let task = AgentTask {
            adapter,
            descriptor,
            row_id: row_id.clone(),
        };
        let handle = tokio::spawn(async move {
            let _permit = permits.acquire_owned().await;
            run_agent_task(
                pool,
                job_id,
                execution_id,
                mode,
                snapshot,
                input,
                cancel,
                audit_deadline,
                task,
            )
            .await
        });
        spawned.push(SpawnedTask {
            spec,
            name,
            row_id,
            handle: Some(handle),
        });
    }

    let mut results = Vec::with_capacity(spawned.len());
    for mut item in spawned {
        let Some(handle) = item.handle.take() else {
            continue;
        };
        match handle.await {
            Ok(result) => results.push(result),
            Err(error) => {
                tracing::error!(
                    scanner = %item.name,
                    scanner_execution_id = %item.row_id,
                    "scanner agent task panicked or aborted: {error}"
                );
                let _ = transition(
                    pool,
                    &item.row_id,
                    &lease.execution_id,
                    job_id,
                    "scanner_failed",
                    ScannerExecutionStatus::Failed,
                    None,
                    None,
                    Some("unknown"),
                    Some("scanner_task_panicked"),
                    Some("scanner task terminated unexpectedly"),
                    Some(serde_json::json!({ "detail": "task_panic" })),
                )
                .await;
                results.push(failed_result(
                    &item.spec,
                    input,
                    "scanner task terminated unexpectedly".to_string(),
                    serde_json::json!({ "detail": "task_panic" }),
                ));
            }
        }
    }
    Ok(results)
}

/// Close any non-terminal scanner rows for an attempt when the audit ends
/// without their natural completion (failure, cancellation, or worker loss).
/// A completed scanner row is never overwritten.
pub async fn close_open_scanner_executions(
    pool: &PgPool,
    audit_execution_id: &str,
    final_status: &str,
    reason: &str,
) {
    let terminal = if final_status == "cancelled" || final_status == "failed" {
        final_status
    } else {
        "failed"
    };
    let code = if final_status == "cancelled" {
        "audit_cancelled"
    } else {
        "audit_ended_before_scanner_completed"
    };
    let _ = sqlx::query(
        "UPDATE scanner_executions
            SET status = CASE WHEN $2 = 'cancelled' THEN 'cancelled' ELSE 'failed' END,
                completed_at = COALESCE(completed_at, NOW()),
                duration_ms = COALESCE(duration_ms, GREATEST(0, (EXTRACT(EPOCH FROM (NOW() - COALESCE(started_at, created_at))) * 1000)::bigint)),
                error_code = COALESCE(error_code, $3),
                sanitized_error_message = COALESCE(sanitized_error_message, $4),
                coverage_status = CASE WHEN coverage_status = 'known' THEN coverage_status ELSE 'unknown' END,
                updated_at = NOW()
          WHERE audit_execution_id = $1
            AND status IN ('pending','queued','running')",
    )
    .bind(audit_execution_id)
    .bind(terminal)
    .bind(code)
    .bind(sanitize_message(reason))
    .execute(pool)
    .await;
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    fn row(name: &str, status: &str, stage: &str) -> ScannerExecutionRow {
        ScannerExecutionRow {
            id: format!("id-{name}"),
            audit_execution_id: "exec-1".into(),
            job_id: "job-1".into(),
            scanner_name: name.into(),
            scanner_version: "1.0".into(),
            attempt_number: 1,
            execution_mode: "native".into(),
            status: status.into(),
            progress_stage: stage.into(),
            started_at: None,
            completed_at: None,
            heartbeat_at: None,
            duration_ms: None,
            finding_count: None,
            coverage_status: "unknown".into(),
            error_code: None,
            sanitized_error_message: None,
            execution_metadata: serde_json::json!({}),
        }
    }

    #[test]
    fn completed_scanner_is_100_percent_and_overall_caps_before_terminal() {
        let rows = vec![
            row("gitleaks", "completed", "completed"),
            row("osv", "completed", "completed"),
        ];
        let progress = compute_audit_progress("running", &rows);
        assert_eq!(progress.scanners.len(), 2);
        assert!(progress
            .scanners
            .iter()
            .all(|s| s.progress_percent == Some(100.0)));
        assert_eq!(
            progress.progress_percent, 99.0,
            "never 100% before terminal"
        );
        assert!(!progress.terminal);
    }

    #[test]
    fn running_external_scanner_is_indeterminate_not_a_fake_percent() {
        let rows = vec![
            row("gitleaks", "running", "executing_scanner"),
            row("semgrep", "queued", "queued"),
        ];
        let progress = compute_audit_progress("running", &rows);
        let gitleaks = progress
            .scanners
            .iter()
            .find(|s| s.scanner_name == "gitleaks")
            .unwrap();
        assert!(gitleaks.indeterminate);
        assert_eq!(gitleaks.progress_percent, None);
        assert!(progress.indeterminate);
        // Overall counts only verified stages: (0.20 + 0.0) / 2 = 10%.
        assert_eq!(progress.progress_percent, 10.0);
    }

    #[test]
    fn skipped_and_unavailable_are_not_successes_and_affect_coverage() {
        let rows = vec![
            row("gitleaks", "completed", "completed"),
            row("osv", "skipped", "completed"),
            row("semgrep", "unavailable", "completed"),
            row("cicd", "completed", "completed"),
        ];
        let progress = compute_audit_progress("partial", &rows);
        assert_eq!(progress.coverage.skipped, 1);
        assert_eq!(progress.coverage.unavailable, 1);
        assert_eq!(progress.coverage.applicable, 3);
        assert_eq!(progress.coverage.completed, 2);
        assert!(progress.coverage.partial);
        assert_eq!(
            progress.progress_percent, 100.0,
            "terminal audit shows done"
        );
    }

    #[test]
    fn failed_scanner_is_terminal_and_partial_coverage() {
        let rows = vec![row("semgrep", "failed", "executing_scanner")];
        let progress = compute_audit_progress("partial", &rows);
        assert_eq!(progress.scanners[0].status, ScannerExecutionStatus::Failed);
        assert_eq!(progress.coverage.failed, 1);
        assert!(progress.coverage.partial);
        assert!(!progress.scanners[0].indeterminate);
    }

    #[test]
    fn skipped_unknown_coverage_marks_audit_partial_while_not_applicable_does_not() {
        let mut na = row("osv", "skipped", "completed");
        na.coverage_status = "not_applicable".into();
        let mut unk = row("semgrep", "skipped", "completed");
        unk.coverage_status = "unknown".into();

        let p_na =
            compute_audit_progress("completed", &[row("cicd", "completed", "completed"), na]);
        assert!(!p_na.coverage.partial);

        let p_unk =
            compute_audit_progress("completed", &[row("cicd", "completed", "completed"), unk]);
        assert!(p_unk.coverage.partial);
    }
}

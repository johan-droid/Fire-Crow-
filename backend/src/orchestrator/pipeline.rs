use super::canonical_audit;
use super::execution;
use super::scoring::*;
use super::state_machine::*;
use crate::error::{AppError, Result};
use crate::models::JobStatus;
use crate::schemas::audit_state::{AuditState, Finding};
use chrono::Utc;
use sqlx::PgPool;

/// Deterministic Tree-sitter dependency reachability enrichment for OSV
/// findings, preserving raw CVSS/severity while attaching reachability class,
/// import/call-site evidence, and reachability-weighted effective risk.
fn annotate_reachability(findings: &mut [Finding], source_dir: &std::path::Path) {
    if !findings
        .iter()
        .any(|finding| finding.scanner_name.as_deref() == Some("osv"))
    {
        return;
    }
    let policy = firecrow_core::policy::Policy::default();
    let index = firecrow_core::analysis::index_repository(source_dir, &policy);
    let scopes = firecrow_core::analysis::parse_manifest_scopes(source_dir);
    for finding in findings.iter_mut() {
        if finding.scanner_name.as_deref() != Some("osv") {
            continue;
        }
        let Some(raw) = finding.metadata_json.as_deref() else {
            continue;
        };
        let Ok(serde_json::Value::Object(mut metadata)) =
            serde_json::from_str::<serde_json::Value>(raw)
        else {
            continue;
        };
        let Some(package) = metadata
            .get("package")
            .and_then(|value| value.as_str())
            .map(str::to_string)
        else {
            continue;
        };
        let result =
            firecrow_core::analysis::classify_dependency_reachability(&package, &index, &scopes);
        let raw_cvss = finding
            .cvss_score
            .or_else(|| {
                metadata
                    .get("cvss")
                    .or_else(|| metadata.get("cvss_score"))
                    .and_then(|value| value.as_f64())
            })
            .unwrap_or(match finding.severity {
                crate::models::Severity::Critical => 9.5,
                crate::models::Severity::High => 7.5,
                crate::models::Severity::Medium => 5.0,
                crate::models::Severity::Low => 2.5,
                _ => 0.0,
            });
        let effective = firecrow_core::analysis::adjust_risk_score(raw_cvss, result.classification);
        metadata.insert(
            "reachability".into(),
            serde_json::json!(result.classification.as_str()),
        );
        metadata.insert(
            "reachability_evidence".into(),
            serde_json::json!(result.evidence_locations),
        );
        metadata.insert("raw_cvss".into(), serde_json::json!(raw_cvss));
        metadata.insert("effective_risk_score".into(), serde_json::json!(effective));
        metadata.insert("effective_risk".into(), serde_json::json!(effective));
        finding.metadata_json = Some(serde_json::Value::Object(metadata).to_string());
    }
}

/// Abort-on-drop guard for background lease heartbeat pollers (`HIGH-12`).
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Deterministic cross-scanner deduplication preserving full provenance.
///
/// Groups overlapping detections across complementary engines without merging
/// distinct issues solely by title:
/// - Secrets: `(file_path, line_number, "secret")` (e.g., `native` + `gitleaks` + `trivy`)
/// - Dependency CVEs: `(package, installed_version, vuln_id)` (e.g., `osv` + `trivy`)
/// - SAST: `(file_path, line_number, cwe_id)` (e.g., `native` + `semgrep`)
///
/// Keeps the highest-authority finding as representative (`gitleaks` > `trivy` >
/// `native` for secrets; `osv` > `trivy` for deps; `semgrep` > `native` for SAST)
/// and records all detecting tools in `metadata_json.corroborated_by` so scoring
/// never double-counts duplicates.
pub fn deduplicate_cross_scanner_findings(findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    use std::collections::{BTreeMap, BTreeSet};

    fn authority(scanner: &str) -> u8 {
        match scanner {
            "gitleaks" | "osv" | "semgrep" => 3,
            "trivy" => 2,
            "cicd" => 2,
            "native" => 1,
            _ => 0,
        }
    }

    fn dedup_key(f: &Finding) -> Option<String> {
        let fp = f.file_path.as_deref().unwrap_or("").trim();
        let line = f.line_number.unwrap_or(0);
        let meta: serde_json::Value = f
            .metadata_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(serde_json::Value::Null);
        let cat = meta.get("category").and_then(|v| v.as_str()).unwrap_or("");
        let scanner = f.scanner_name.as_deref().unwrap_or("");

        if scanner == "osv" || (scanner == "trivy" && cat == "dependency") {
            let pkg = meta.get("package").and_then(|v| v.as_str())?;
            let ver = meta.get("installed_version").and_then(|v| v.as_str())?;
            let vid = meta
                .get("vulnerability_id")
                .or_else(|| meta.get("rule_id"))
                .and_then(|v| v.as_str())?;
            return Some(format!(
                "dep:{}:{}@{}",
                pkg.to_ascii_lowercase(),
                ver,
                vid.to_ascii_uppercase()
            ));
        }

        if (scanner == "gitleaks" || cat == "secret") && !fp.is_empty() && line > 0 {
            return Some(format!("sec:{fp}:{line}"));
        }

        if (scanner == "semgrep" || cat == "sast") && !fp.is_empty() && line > 0 {
            if let Some(cwe) = f.cwe_id.as_deref().filter(|c| !c.trim().is_empty()) {
                return Some(format!("sast:{fp}:{line}:{}", cwe.to_ascii_uppercase()));
            }
        }

        None
    }

    let mut groups: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    let mut unkeyed: Vec<Finding> = Vec::new();

    for f in findings {
        if let Some(k) = dedup_key(&f) {
            groups.entry(k).or_default().push(f);
        } else {
            unkeyed.push(f);
        }
    }

    let mut out = unkeyed;
    let mut merged_count = 0usize;

    for (_k, mut group) in groups {
        if group.len() == 1 {
            out.push(group.pop().expect("len == 1"));
            continue;
        }
        merged_count += group.len() - 1;
        let mut sources: BTreeSet<String> = BTreeSet::new();
        for f in &group {
            if let Some(s) = f.scanner_name.as_deref() {
                sources.insert(s.to_string());
            }
        }
        group.sort_by(|a, b| {
            authority(b.scanner_name.as_deref().unwrap_or(""))
                .cmp(&authority(a.scanner_name.as_deref().unwrap_or("")))
        });
        let mut primary = group.remove(0);
        if sources.len() > 1 {
            if let Some(raw) = primary.metadata_json.as_deref() {
                if let Ok(serde_json::Value::Object(mut obj)) =
                    serde_json::from_str::<serde_json::Value>(raw)
                {
                    obj.insert(
                        "corroborated_by".into(),
                        serde_json::json!(sources.into_iter().collect::<Vec<_>>()),
                    );
                    primary.metadata_json = Some(serde_json::Value::Object(obj).to_string());
                }
            }
        }
        out.push(primary);
    }

    (out, merged_count)
}

/// Terminal outcome of the pipeline.
enum Outcome {
    Ok,
    Partial(String),
    Failed(String, String),
    Cancelled,
}

fn scanner_run_records(
    execution_map: &std::collections::HashMap<String, serde_json::Value>,
) -> Vec<execution::ScannerRunRecord> {
    execution_map
        .iter()
        .filter(|(name, _)| {
            matches!(
                name.as_str(),
                "native" | "cicd" | "gitleaks" | "osv" | "semgrep" | "trivy"
            )
        })
        .map(|(name, record)| {
            let text = |key: &str| {
                record
                    .get(key)
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let status = if record.get("skipped").and_then(|value| value.as_bool()) == Some(true) {
                "skipped".to_string()
            } else if record.get("error").is_some() {
                "failed".to_string()
            } else {
                match record.get("coverage").and_then(|v| v.as_str()) {
                    Some("unknown") => "failed".to_string(),
                    _ => match record.get("finding_count").and_then(|v| v.as_u64()) {
                        Some(0) => "success_clean".to_string(),
                        Some(_) => "success_findings".to_string(),
                        None => "success_clean".to_string(),
                    },
                }
            };
            let coverage_known = status.starts_with("success");
            let is_skipped = status == "skipped";
            let detail = record
                .get("error")
                .and_then(|v| v.as_str())
                .or_else(|| record.get("reason").and_then(|v| v.as_str()))
                .map(str::to_string);
            execution::ScannerRunRecord {
                scanner: name.clone(),
                version: text("version"),
                parser: text("parser"),
                mode: text("mode"),
                image: text("image"),
                status,
                finding_count: record
                    .get("finding_count")
                    .and_then(|v| v.as_i64())
                    .map(|v| v as i32),
                coverage_known,
                detail,
                limitations: if is_skipped {
                    vec!["scanner not applicable to this repository".to_string()]
                } else {
                    Vec::new()
                },
            }
        })
        .collect()
}

/// Per-execution inputs resolved by the worker before the pipeline runs.
///
/// Both are optional and both fall back safely: no token means the platform
/// token (or an unauthenticated public-only fetch), and no SHA means the
/// branch head resolved at fetch time. Neither is ever persisted — a resolved
/// credential must not become audit data, and the pinned snapshot is recorded
/// separately by the fetch phase itself.
#[derive(Debug, Clone, Default)]
pub struct ExecutionInput {
    /// Caller-resolved GitHub token (e.g. the user's own OAuth token,
    /// decrypted by the worker). Never stored.
    pub github_token: Option<String>,
    /// Caller-pinned commit SHA from the submission contract. Used verbatim;
    /// a branch is only an input used to resolve a SHA.
    pub requested_sha: Option<String>,
    /// When set, only findings whose file path is in this diff scope are
    /// reported. `None` scans the whole repository; `Some(empty)` reports none.
    pub changed_files: Option<std::collections::BTreeSet<String>>,
    /// When `true`, the pipeline must never fall back to the `GITHUB_TOKEN`
    /// environment variable if `github_token` is absent or empty. Always set
    /// for installation-scoped jobs and worker-resolved credential paths.
    pub no_platform_token_fallback: bool,
}

fn normalize_scope_path(path: &str) -> String {
    let path = path.trim().replace('\\', "/");
    path.strip_prefix("./").unwrap_or(&path).to_string()
}

fn finding_in_changed_scope(
    finding: &Finding,
    changed_files: &std::collections::BTreeSet<String>,
) -> bool {
    let Some(path) = finding.file_path.as_deref() else {
        return false;
    };
    changed_files.contains(&normalize_scope_path(path))
}

pub async fn execute_audit_job(
    pool: &PgPool,
    job_id: &str,
    user_id: &str,
    repo_url: &str,
    repo_branch: &str,
    custom_email: Option<&str>,
    input: Option<ExecutionInput>,
) -> Result<AuditState> {
    let _ = custom_email;
    let mut input = input.unwrap_or_default();
    // PR diff scope and installation scoping are persisted on the job at
    // submission time; load them here so worker/gate signatures stay frozen
    // while every execution enforces the same changed-file filter and never
    // falls back to the platform GITHUB_TOKEN for installation-scoped jobs.
    let job_scope_row: Option<(Option<Vec<String>>, Option<i64>)> =
        sqlx::query_as("SELECT changed_files, github_installation_id FROM audit_jobs WHERE id=$1")
            .bind(job_id)
            .fetch_optional(pool)
            .await
            .map_err(AppError::Database)?;
    if let Some((files_opt, installation_id)) = job_scope_row {
        if installation_id.is_some() {
            input.no_platform_token_fallback = true;
        }
        if input.changed_files.is_none() {
            if let Some(files) = files_opt {
                input.changed_files = Some(
                    files
                        .into_iter()
                        .map(|path| normalize_scope_path(&path))
                        .collect(),
                );
            }
        }
    }
    let mut state = AuditState {
        job_id: job_id.into(),
        user_id: user_id.into(),
        repo_url: repo_url.into(),
        repo_branch: repo_branch.into(),
        created_at: Utc::now(),
        status: JobStatus::Running,
        current_phase: "intake".into(),
        ..Default::default()
    };

    // Decide whether this execution may proceed at all. A finished audit is a
    // historical record: re-running it would re-fetch, re-scan, and then
    // overwrite the very findings the finished audit reported.
    //
    // A `queued` job is atomically claimed here (the direct-invocation path);
    // a `running` job was already claimed by the queue worker and proceeds.
    let current_status: Option<(JobStatus,)> =
        sqlx::query_as("SELECT status FROM audit_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_optional(pool)
            .await
            .map_err(AppError::Database)?;
    match current_status.map(|(s,)| s) {
        Some(JobStatus::Queued) => {
            if !claim_job_for_execution(pool, job_id).await? {
                tracing::info!(
                    "[orchestrator] Job {} already claimed by another worker; skipping",
                    job_id
                );
                let existing: Option<crate::models::AuditJob> =
                    sqlx::query_as("SELECT * FROM audit_jobs WHERE id = $1")
                        .bind(job_id)
                        .fetch_optional(pool)
                        .await
                        .map_err(AppError::Database)?;
                return Ok(AuditState {
                    job_id: job_id.to_string(),
                    status: existing.map(|j| j.status).unwrap_or(JobStatus::Running),
                    ..AuditState::default()
                });
            }
        }
        Some(JobStatus::Running) => {}
        _ => {
            tracing::info!(
                "[orchestrator] Job {} is already finalized or missing; execution skipped",
                job_id
            );
            let existing: Option<crate::models::AuditJob> =
                sqlx::query_as("SELECT * FROM audit_jobs WHERE id=$1")
                    .bind(job_id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            if let Some(existing) = existing {
                state.status = existing.status;
                state.commit_sha = existing.commit_sha;
                state.repo_url = existing.repo_url;
                state.repo_branch = existing.repo_branch;
                state.created_at = existing.created_at.and_utc();
            }
            return Ok(state);
        }
    }

    tracing::info!(
        "[orchestrator] Starting job {} for repo {} at {}",
        job_id,
        repo_url,
        Utc::now().to_rfc3339()
    );

    // Open a durable execution for this attempt. Everything this run produces
    // belongs to it, and only its holder may finalize it. The execution opens
    // BEFORE any phase row or snapshot write, so every persistence below is
    // scoped to this attempt (Phase 12.1: exactly one production path).
    let lease = match execution::begin_execution(pool, job_id).await {
        Ok(lease) => lease,
        Err(error) => {
            tracing::warn!("[orchestrator] Job {job_id} could not open an execution: {error}");
            return Err(error);
        }
    };
    let exec_id = Some(lease.execution_id.as_str());

    let engine_available = crate::agents::ENGINE_AVAILABLE;

    // P0-D (ZT-10-4): enforce the worker time budget *inside* the lease scope
    // so a timeout resolves to an `Outcome` while this worker still holds the
    // lease, and finalization goes through the ownership-checked
    // `finalize_execution` (a stale worker's write is refused by the DB, not
    // by trusting a token read from the victim row).
    //
    // The old design had `run_audit_job` wrap this whole future in
    // `tokio::time::timeout`; on expiry the future was dropped mid-flight and
    // the worker's error path then called the (now-removed)
    // `fail_running_execution`, which read the running row's `owner_token`
    // and could fail a *newer* attempt opened by a different worker after this
    // one was reaped. With the budget enforced here, that zombie path is gone:
    // a timeout finalizes through this worker's own lease, and a lease it no
    // longer holds matches zero rows.
    //
    // The budget is 1740s (29 min), leaving a 60s margin for atomic
    // finalization before the worker's outer 1800s guard.
    const PIPELINE_BUDGET_SECS: u64 = 1740;
    let pipeline = async {
        // Phase: intake — resolve owner/name from the (already validated) URL.
        let intake = phase(pool, job_id, exec_id, "intake", async {
            state.repo_owner = extract_repo_owner(repo_url);
            state.repo_name = extract_repo_name(repo_url);
            Ok(())
        })
        .await;

        match intake {
            Ok(()) => {
                if engine_available {
                    run_pipeline(pool, job_id, &lease, &mut state, &input).await
                } else {
                    state.current_phase = "engine_unavailable".into();
                    state.analysis_performed = false;
                    state.security_score = None;
                    state.risk_summary = serde_json::json!({
                        "score": null,
                        "risk_level": "unknown",
                        "total_findings": 0,
                        "analysis_performed": false,
                    });
                    // Non-propagating on purpose: after the lease is open this
                    // function must resolve to an `Outcome`, never an `Err`
                    // (an `Err` here would leave a running execution the
                    // worker can no longer close through its own lease).
                    if let Err(e) = log_phase_skipped(
                        pool,
                        job_id,
                        exec_id,
                        "engine_unavailable",
                        crate::agents::ENGINE_UNAVAILABLE_REASON,
                    )
                    .await
                    {
                        tracing::warn!(
                            "[orchestrator] Job {job_id} could not log skipped phase: {e}"
                        );
                    }
                    Outcome::Ok
                }
            }
            Err(e) => Outcome::Failed("intake".into(), e.to_string()),
        }
    };

    let outcome = match tokio::time::timeout(
        tokio::time::Duration::from_secs(PIPELINE_BUDGET_SECS),
        pipeline,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => Outcome::Failed(
            "timeout".into(),
            format!("Job timed out after {} seconds", PIPELINE_BUDGET_SECS),
        ),
    };

    // Failure wins over cancellation; cancellation wins over completion. An
    // unavailable engine must never resolve to `Completed`.
    let final_status = match &outcome {
        Outcome::Failed(..) => JobStatus::Failed,
        Outcome::Cancelled => JobStatus::Cancelled,
        Outcome::Partial(_) => JobStatus::Partial,
        Outcome::Ok => {
            if engine_available {
                JobStatus::Completed
            } else {
                JobStatus::EngineUnavailable
            }
        }
    };

    // Close out any phase rows left `started` by this execution (e.g. by a
    // cancellation) so the ledger never shows a phase as perpetually in
    // flight. Scoped to this execution: another attempt's rows are untouched.
    let _ = sqlx::query(
        "UPDATE phase_ledger SET status='skipped', ended_at=$1 WHERE execution_id=$2 AND status='started'",
    )
    .bind(Utc::now().naive_utc())
    .bind(&lease.execution_id)
    .execute(pool)
    .await;

    // Phase 12: one atomic commit point.
    //
    // The five status-writing arms this replaces each committed separately from
    // the findings and the report, so a crash between them could leave persisted
    // findings under an audit that never finalized. `finalize_execution` commits
    // findings, scanner runs, the canonical document, the report row, the
    // execution's terminal status, and the job's status together — or not at all.
    let finalization = match &outcome {
        Outcome::Failed(phase_name, msg) => {
            let reason = format!("{phase_name} phase failed: {msg}");
            execution::Finalization {
                job_status: "failed".into(),
                failure_reason: Some(reason.clone()),
                security_score: None,
                ..Default::default()
            }
        }
        Outcome::Cancelled => execution::Finalization {
            job_status: "cancelled".into(),
            failure_reason: Some("Job cancelled by user".into()),
            security_score: None,
            ..Default::default()
        },
        Outcome::Partial(reason) => execution::Finalization {
            job_status: "partial".into(),
            failure_reason: Some(format!("partial coverage: {reason}")),
            security_score: None,
            // Successful scanners' findings are kept; the coverage state is what
            // makes the audit explicitly not-complete rather than clean.
            findings: state.findings.clone(),
            scanner_runs: scanner_run_records(&state.scanner_execution),
            coverage_status: "partial".into(),
            coverage_complete: false,
            coverage_limitations: state.coverage_limitations.clone(),
            summary: Some(state.risk_summary.clone()),
            report_markdown: state.report_markdown.clone(),
            report_json: state.report_json.clone(),
            report_html: state.report_html.clone(),
            canonical_json: state.canonical_json.clone(),
        },
        Outcome::Ok => execution::Finalization {
            findings: state.findings.clone(),
            scanner_runs: scanner_run_records(&state.scanner_execution),
            coverage_status: if state.coverage_complete {
                "complete".into()
            } else {
                "partial".into()
            },
            coverage_complete: state.coverage_complete,
            coverage_limitations: state.coverage_limitations.clone(),
            summary: Some(state.risk_summary.clone()),
            report_markdown: state.report_markdown.clone(),
            report_json: state.report_json.clone(),
            report_html: state.report_html.clone(),
            security_score: state.security_score,
            job_status: if engine_available {
                "completed".into()
            } else {
                "engine_unavailable".into()
            },
            failure_reason: if engine_available {
                None
            } else {
                Some(crate::agents::ENGINE_UNAVAILABLE_REASON.to_string())
            },
            canonical_json: state.canonical_json.clone(),
        },
    };

    match execution::finalize_execution_returning_status(pool, &lease, &finalization).await {
        Ok(committed_status) => {
            state.status = match committed_status.as_str() {
                "completed" => JobStatus::Completed,
                "partial" => JobStatus::Partial,
                "cancelled" => JobStatus::Cancelled,
                "engine_unavailable" => JobStatus::EngineUnavailable,
                "failed" => JobStatus::Failed,
                _ => final_status,
            };
            // Any scanner row still open when the audit ends is closed honestly;
            // a scanner that already completed is never overwritten. Use the
            // actually committed status (e.g. "cancelled" if cancel won inside
            // finalize_execution).
            let close_reason = if committed_status == "cancelled" {
                "Job cancelled by user".to_string()
            } else {
                match &outcome {
                    Outcome::Failed(phase_name, msg) => format!("{phase_name} phase failed: {msg}"),
                    Outcome::Cancelled => "Job cancelled by user".to_string(),
                    Outcome::Partial(reason) => format!("partial coverage: {reason}"),
                    Outcome::Ok => "audit ended".to_string(),
                }
            };
            // Defensive fallback: finalize_execution_returning_status already
            // closes open scanner_executions rows atomically inside the
            // finalization transaction, so this is normally a zero-row no-op.
            crate::scanners::agent::close_open_scanner_executions(
                pool,
                &lease.execution_id,
                &committed_status,
                &close_reason,
            )
            .await;
        }
        Err(error) => {
            // A refused finalization means this worker no longer owns the
            // execution (a stale worker, or one whose attempt was already
            // finalized). It must not overwrite the newer state or close open
            // scanner rows belonging to another owner, so the error is logged
            // and the persisted status is re-read instead.
            tracing::warn!("[orchestrator] Job {job_id} finalization refused: {error}");
            if let Ok(Some(job)) =
                sqlx::query_as::<_, crate::models::AuditJob>("SELECT * FROM audit_jobs WHERE id=$1")
                    .bind(job_id)
                    .fetch_optional(pool)
                    .await
            {
                state.status = job.status;
                state.security_score = job.security_score;
            }
        }
    }

    broadcast_job_progress(pool, job_id).await;

    tracing::info!(
        "[orchestrator] Job {} finalized with status {:?} and score {:?}",
        job_id,
        state.status,
        state.security_score
    );
    Ok(state)
}

/// Poll cooperative cancellation (every 1s) and refresh the execution lease
/// heartbeat (every 30s) during long phases so legitimate multi-minute scans
/// are never reaped at the 5-minute threshold. If ownership is lost
/// (`heartbeat` returns `false`), triggers `cancel_flag` and stops.
fn spawn_lease_guard(
    pool: &PgPool,
    job_id: &str,
    lease: &execution::ExecutionLease,
    cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    let poll_pool = pool.clone();
    let poll_job = job_id.to_string();
    let exec_id = lease.execution_id.clone();
    let owner_token = lease.owner_token.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut seconds_since_heartbeat = 0u64;
        loop {
            tick.tick().await;
            if is_cancelled(&poll_pool, &poll_job).await.unwrap_or(false) {
                cancel_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                break;
            }
            seconds_since_heartbeat += 1;
            if seconds_since_heartbeat >= 30 {
                seconds_since_heartbeat = 0;
                if let Ok(false) = execution::heartbeat(&poll_pool, &exec_id, &owner_token).await {
                    cancel_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
            }
        }
    })
}

/// Run every analysis phase in order, short-circuiting on cancellation or error.
///
/// Each phase goes through [`phase`], which brackets it with a `phase_ledger`
/// start/completion row. Cancellation is re-checked immediately before each
/// phase.
async fn run_pipeline(
    pool: &PgPool,
    job_id: &str,
    lease: &execution::ExecutionLease,
    state: &mut AuditState,
    input: &ExecutionInput,
) -> Outcome {
    let exec_id = Some(lease.execution_id.as_str());
    let changed_scope = input.changed_files.clone();
    macro_rules! step {
        ($name:literal, $expr:expr) => {{
            if is_cancelled(pool, job_id).await.unwrap_or(false) {
                return Outcome::Cancelled;
            }
            // Heartbeat so the reaper can tell "alive" from "dead" instead of
            // guessing from elapsed time. Best-effort: a missed beat only
            // risks a later reap, never a wrong result.
            let _ = execution::heartbeat(pool, &lease.execution_id, &lease.owner_token).await;
            match phase(pool, job_id, exec_id, $name, $expr).await {
                Ok(v) => v,
                // A phase that fails while cancellation was requested ends as
                // cancelled, not failed: the user asked for it to stop.
                Err(e) => {
                    if is_cancelled(pool, job_id).await.unwrap_or(false) {
                        return Outcome::Cancelled;
                    }
                    return Outcome::Failed($name.to_string(), e.to_string());
                }
            }
        }};
    }

    // fetch — validate access, capture repository metadata, pin the branch head,
    // and acquire the repository into a temp dir. `fetched` owns that dir and
    // removes it on drop, which happens when this function returns.
    //
    // The download/extraction is where the minutes go, so cancellation is
    // polled *during* the fetch (not just before it): the poller flips the
    // flag, the fetch aborts at its next checkpoint, and the temp dir is
    // still cleaned up by the guard.
    let fetched = step!("fetch", async {
        // The worker-resolved token first (the user's own or installation
        // token). Never fall back to the `GITHUB_TOKEN` env var when
        // `no_platform_token_fallback` is set (e.g. revoked/suspended
        // installation or worker-resolved credential path).
        let token = match input
            .github_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            Some(tok) => tok.to_string(),
            None if input.no_platform_token_fallback => String::new(),
            None => github_token(),
        };
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _poller = AbortOnDrop(spawn_lease_guard(pool, job_id, lease, cancel_flag.clone()));
        let out = crate::agents::fetch::fetch_repo_with_cancel(
            &state.repo_url,
            &state.repo_branch,
            &token,
            input.requested_sha.as_deref(),
            &|| cancel_flag.load(std::sync::atomic::Ordering::Relaxed),
        )
        .await;
        drop(_poller);
        out
    });
    state.clone_path = fetched.path().to_string_lossy().to_string();
    state.commit_sha = fetched.metadata().commit_sha.clone();
    // Pin the snapshot on the execution first (verifying ownership and
    // `status='running'`), then mirror it onto `audit_jobs`.
    if let Some(commit) = state.commit_sha.clone() {
        if let Err(e) =
            execution::bind_snapshot(pool, &lease.execution_id, &lease.owner_token, &commit).await
        {
            return Outcome::Failed("fetch".to_string(), e.to_string());
        }
        if let Err(e) =
            sqlx::query("UPDATE audit_jobs SET commit_sha=$1 WHERE id=$2 AND status='running'")
                .bind(&commit)
                .bind(job_id)
                .execute(pool)
                .await
        {
            return Outcome::Failed(
                "fetch".to_string(),
                format!("failed to persist commit_sha: {e}"),
            );
        }
    }
    state.repo_visibility = Some(fetched.metadata().visibility.as_str().to_string());
    state.scanner_execution.insert(
        "fetch_snapshot".to_string(),
        serde_json::to_value(fetched.snapshot()).unwrap_or(serde_json::Value::Null),
    );

    // Phase 13: the report is derived from a canonical audit, which needs both
    // the scanner results and the normalized findings of this attempt. They are
    // kept in locals (never in `scanner_execution`, which is the persisted
    // summary form) and consumed by the report phase below.
    let mut scanner_results: Vec<crate::agents::scanner::ScannerResult> = Vec::new();

    // scan — the real scanner runtime, one scanner at a time over the same
    // snapshot. The orchestrator knows only `run secret scan` /
    // `run dependency scan`; how each tool understands the tree lives in its
    // adapter. Every scanner's outcome is explicit, and only successful runs
    // may feed the rest of the pipeline: a failed, timed-out, or cancelled
    // scan is unknown coverage, never zero findings. Usable findings are kept
    // even when another scanner fails; incomplete coverage becomes Partial,
    // never a complete result.
    step!("scan", async {
        // Docker execution is disabled in the active audit execution path.
        // All scanners execute via the Docker-free native engine supervisor.
        if std::env::var("SCANNER_EXECUTION_MODE")
            .map(|v| v.trim().eq_ignore_ascii_case("container"))
            .unwrap_or(false)
        {
            tracing::warn!(
                job_id,
                "SCANNER_EXECUTION_MODE=container requested, but Docker execution is disabled in the active pipeline; enforcing native mode"
            );
        }
        let sandbox = crate::services::sandbox::SandboxManager::with_mode(
            crate::services::sandbox::ExecutionMode::Native,
        );
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _poller = AbortOnDrop(spawn_lease_guard(pool, job_id, lease, cancel_flag.clone()));
        let snapshot = fetched.snapshot();
        let input = crate::agents::scanner::ScanInput {
            source_dir: fetched.path().to_path_buf(),
            commit_sha: snapshot.commit_sha.clone().into(),
            file_count: snapshot.file_count,
            total_size: snapshot.total_size,
        };
        // One unified dispatcher for all four scanner agents. Each agent has
        // its own durable lifecycle row, bounded concurrency, and honest
        // unavailable/skipped/failed reporting.
        let cancel_arc: std::sync::Arc<dyn Fn() -> bool + Send + Sync> = {
            let flag = cancel_flag.clone();
            std::sync::Arc::new(move || flag.load(std::sync::atomic::Ordering::Relaxed))
        };
        let scan_run = crate::scanners::agent::run_scan_agents(
            pool,
            job_id,
            lease,
            Some(snapshot),
            &input,
            &sandbox,
            cancel_arc,
        )
        .await;
        drop(_poller);
        let mut results = scan_run?;

        // Ensure every expected scanner identity produced a terminal result
        // (even after panic/join errors) before calculating coverage/score.
        canonical_audit::ensure_expected_scanner_results(
            &mut results,
            &crate::scanners::agent::SCANNER_AGENT_NAMES,
            &input,
        );

        // Scanning can legitimately take many minutes. Report liveness so the
        // reaper can tell a slow-but-healthy execution from a dead one, instead
        // of inferring death from elapsed time.
        let _ = execution::heartbeat(pool, &lease.execution_id, &lease.owner_token).await;

        for result in &results {
            state
                .scanner_execution
                .insert(result.scanner.clone(), result.execution_record.clone());
        }
        let scanners: Vec<&crate::agents::scanner::ScannerResult> = results.iter().collect();
        let (mut findings, coverage, detail) = canonical_audit::aggregate_scan_results(&scanners);
        let (deduped_findings, cross_scanner_dups) = deduplicate_cross_scanner_findings(findings);
        findings = deduped_findings;
        if cross_scanner_dups > 0 {
            state.scanner_execution.insert(
                "deduplication".to_string(),
                serde_json::json!({ "merged_cross_scanner_duplicates": cross_scanner_dups }),
            );
        }
        if let Some(ref changed_files) = changed_scope {
            findings.retain(|finding| finding_in_changed_scope(finding, changed_files));
        }
        annotate_reachability(&mut findings, fetched.path());
        // Analysis ran if any scanner reported. Coverage completeness is
        // tracked separately so a partial result can never receive a score.
        state.analysis_performed = results.iter().any(|r| r.analyzed());
        state.coverage_complete = coverage.complete;
        state.coverage_detail = detail.clone();
        state.coverage_limitations = coverage.limitations.clone();
        state.scanner_execution.insert(
            "coverage".to_string(),
            serde_json::json!({
                "status": coverage.status.as_str(),
                "complete": coverage.complete,
                "successful_scanners": coverage.successful_scanners,
                "unsuccessful_scanners": coverage.unsuccessful_scanners,
                "limitations": coverage.limitations,
            }),
        );
        state.findings = findings;

        // Phase 13: keep this attempt's scanner results for the canonical-audit
        // build in the report phase. Normalized findings are captured after
        // `normalize_findings_for_persist` so the report matches persisted rows.
        scanner_results = results;

        // A cancelled scan ends the job as cancelled, not as a failure.
        if scanner_results
            .iter()
            .any(|r| r.outcome == crate::agents::scanner::ScannerOutcome::Cancelled)
        {
            return Err(AppError::Cancelled("scan cancelled".into()));
        }
        let applicable_success = scanner_results
            .iter()
            .any(|r| r.outcome != crate::agents::scanner::ScannerOutcome::Skipped && r.analyzed());
        if !applicable_success {
            let first = scanner_results
                .iter()
                .find(|r| !r.usable())
                .map(|r| {
                    format!(
                        "scanner {} did not produce a trustworthy result ({}); no result can be reported",
                        r.scanner,
                        r.outcome.as_str()
                    )
                })
                .unwrap_or_else(|| "no scanner produced a trustworthy result".to_string());
            return Err(AppError::Internal(first));
        }
        Ok(())
    });

    // normalize — canonical identity first, then type-specific evidence
    // validation. Exact duplicates are correlated rather than silently
    // dropped; invalid findings are quarantined and counted. The pipeline may
    // not carry invalid findings forward, so the count kept in
    // `state.findings` is the count that can actually be persisted.
    let prepared = step!("normalize", async {
        let normalized =
            canonical_audit::normalize_findings_for_persist(std::mem::take(&mut state.findings));
        if !normalized.invalid.is_empty() {
            state.coverage_complete = false;
            state.coverage_detail = Some(format!(
                "{} finding(s) failed canonical evidence validation",
                normalized.invalid.len()
            ));
            state.coverage_limitations.push(format!(
                "{} finding(s) failed canonical evidence validation",
                normalized.invalid.len()
            ));
            state.coverage_limitations.sort();
            state.coverage_limitations.dedup();
        }
        state.findings = normalized.valid.clone();
        Ok(normalized)
    });
    state
        .scanner_execution
        .insert("normalize".to_string(), serde_json::json!(prepared));
    // Capture findings *after* normalization so canonical_json and the rendered
    // report match the exact rows persisted in `findings`.
    let aggregated_findings: Vec<Finding> = state.findings.clone();

    // score — a real score only when coverage is complete, and counted over
    // the persisted findings so the score can never rest on dropped rows.
    // Partial coverage keeps successful findings but leaves the score null.
    step!("score", async {
        let count = state.findings.len();
        state.security_score = crate::services::evidence_normalizer::score_findings_weighted(
            state.coverage_complete,
            &state.findings,
        );
        state.risk_summary = coverage_risk_summary(state, count);
        Ok(())
    });

    // report — build the canonical audit for this attempt and derive the
    // deterministic report from it, but write nothing yet.
    //
    // Phase 12: this step used to commit the findings and the report row here,
    // in their own transactions, before the terminal status was written
    // somewhere else entirely. A crash in between left persisted findings under
    // an audit that never finalized — the exact D1 failure. The report text is
    // now produced here and committed by `finalize_execution`, so there is one
    // commit boundary for the whole audit result.
    //
    // Phase 13: the report is a *presentation* of a Canonical Audit v1. This step
    // builds the canonical audit from this attempt's scanner results and raw
    // findings, then derives Markdown, JSON, and HTML from that single model. No
    // scanner is re-run, no repository is re-read, and no AI service is called.
    step!("report", async {
        let snapshot = fetched.snapshot();
        let request = canonical_audit::CanonicalAuditRequest {
            scan_id: job_id,
            repository_url: &state.repo_url,
            repo_branch: &state.repo_branch,
            repo_owner: &state.repo_owner,
            repo_name: &state.repo_name,
            snapshot_commit: state.commit_sha.as_deref(),
            snapshot_file_count: snapshot.file_count,
            snapshot_total_size: snapshot.total_size,
            results: &scanner_results,
            findings: &aggregated_findings,
            security_score: state.security_score,
        };
        let audit = canonical_audit::canonical_audit(&request)
            .map_err(|error| AppError::Internal(format!("canonical audit failed: {error}")))?;
        let execution = crate::schemas::report::ExecutionIdentity {
            execution_id: lease.execution_id.clone(),
            attempt_number: lease.attempt_number,
        };
        let report = crate::schemas::report::build_report(&audit, &execution)
            .map_err(|error| AppError::Internal(format!("report build failed: {error}")))?;
        let markdown = crate::services::reporter::ReportGenerator::render_markdown(&report)?;
        let html = crate::services::reporter::ReportGenerator::render_html(&report)?;
        state.canonical_json = Some(serde_json::to_value(&audit).map_err(|error| {
            AppError::Internal(format!("canonical audit serialization failed: {error}"))
        })?);
        state.report_json = Some(serde_json::to_value(&report).map_err(|error| {
            AppError::Internal(format!("report serialization failed: {error}"))
        })?);
        state.report_html = Some(html);
        state.report_markdown = Some(markdown);
        Ok(())
    });

    // deliver — the report is produced synchronously above; delivery itself is
    // on demand through `POST /audit/job/:id/email`. This phase asserts the
    // report it must hand off actually exists.
    //
    // It checks the *generated* document, not a persisted row: the report row,
    // the findings, and the terminal status are committed together by
    // `finalize_execution`, which runs after this pipeline returns. Requiring a
    // row here would ask for a commit boundary the atomicity invariant forbids.
    step!("deliver", async {
        if state.report_markdown.is_none() {
            return Err(AppError::Internal(
                "report was not generated before delivery".into(),
            ));
        }
        Ok(())
    });

    // Partial coverage is a terminal outcome of its own: successful scanners'
    // findings were persisted and reported, but the audit is explicitly not
    // complete and carries no score.
    if !state.coverage_complete {
        let reason = state
            .coverage_detail
            .clone()
            .unwrap_or_else(|| "one or more scanners did not analyze the repository".to_string());
        return Outcome::Partial(reason);
    }

    Outcome::Ok
}

/// Bracket one phase with a `phase_ledger` start row and a terminal row.
///
/// `execution_id` scopes the row to the attempt that produced it, so attempt
/// history is reconstructable per attempt (Phase 12.1), not only per job.
async fn phase<F, T>(
    pool: &PgPool,
    job_id: &str,
    execution_id: Option<&str>,
    name: &str,
    fut: F,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    log_phase_started(pool, job_id, execution_id, name).await?;
    let started = Utc::now();
    match fut.await {
        Ok(value) => {
            log_phase_completed(pool, job_id, execution_id, name, "completed", started, None)
                .await?;
            Ok(value)
        }
        Err(e) => {
            log_phase_completed(
                pool,
                job_id,
                execution_id,
                name,
                "failed",
                started,
                Some(e.to_string()),
            )
            .await?;
            Err(e)
        }
    }
}

/// Score for a completed scan, in `[0, 9]`.
///
/// `None` when no analysis ran (which includes a failed scanner). A scan never
/// asserts perfection: zero findings yields `9.0`, not `10.0`, because "no
/// findings" is not the same as "proven secure". A perfect `10/10` derived from
/// an empty result would be the most misleading output this product could give.
/// Read back persisted findings for a job, newest writes last.
///
/// Phase 12.1: execution-scoped. Returns the findings of the job's latest
/// execution (the attempt the API reconstructs), so a retry never mixes two
/// attempts' evidence in one response. Legacy rows with no execution are
/// returned only when the job has no execution at all.
pub async fn load_findings(pool: &PgPool, job_id: &str) -> Result<Vec<Finding>> {
    let latest_exec: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM audit_executions WHERE job_id=$1 ORDER BY attempt_number DESC LIMIT 1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?;
    let rows: Vec<crate::models::FindingModel> = match latest_exec {
        Some((exec_id,)) => sqlx::query_as::<_, crate::models::FindingModel>(
            "SELECT * FROM findings WHERE job_id=$1 AND execution_id=$2 ORDER BY created_at ASC, id ASC",
        )
        .bind(job_id)
        .bind(&exec_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?,
        None => sqlx::query_as::<_, crate::models::FindingModel>(
            "SELECT * FROM findings WHERE job_id=$1 ORDER BY created_at ASC, id ASC",
        )
        .bind(job_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?,
    };
    Ok(rows
        .into_iter()
        .map(
            |f: crate::models::FindingModel| crate::schemas::audit_state::Finding {
                id: f.id,
                agent_source: f.agent_source,
                title: f.title,
                description: f.description,
                severity: f.severity,
                cvss_vector: f.cvss_vector,
                cvss_score: f.cvss_score,
                evidence: f.evidence,
                remediation: f.remediation,
                cwe_id: f.cwe_id,
                owasp_category: f.owasp_category,
                confidence: f.confidence,
                scanner_name: f.scanner_name,
                scanner_mode: f.scanner_mode,
                file_path: f.file_path,
                line_number: f.line_number,
                route: f.route,
                metadata_json: f.metadata_json.map(|v| v.to_string()),
            },
        )
        .collect())
}

pub async fn persist_findings(pool: &PgPool, job_id: &str, findings: &[Finding]) -> Result<usize> {
    let mut tx = pool.begin().await.map_err(AppError::Database)?;
    assert_audit_is_writable(&mut tx, job_id, findings).await?;
    let mut stored = 0usize;
    for finding in findings {
        let now = Utc::now().naive_utc();
        let updated = sqlx::query(
            "UPDATE findings SET agent_source=$1, title=$2, description=$3, severity=$4, \
             cvss_vector=$5, cvss_score=$6, evidence=$7, remediation=$8, cwe_id=$9, \
             owasp_category=$10, confidence=$11, scanner_name=$12, scanner_mode=$13, \
             file_path=$14, line_number=$15, route=$16, metadata_json=CAST($17 AS JSONB), \
             created_at=$18 \
             WHERE job_id=$19 AND id=$20",
        )
        .bind(&finding.agent_source)
        .bind(&finding.title)
        .bind(&finding.description)
        .bind(finding.severity.as_str())
        .bind(finding.cvss_vector.as_deref())
        .bind(finding.cvss_score)
        .bind(finding.evidence.as_deref())
        .bind(finding.remediation.as_deref())
        .bind(finding.cwe_id.as_deref())
        .bind(finding.owasp_category.as_deref())
        .bind(finding.confidence.as_deref())
        .bind(finding.scanner_name.as_deref())
        .bind(finding.scanner_mode.as_deref())
        .bind(finding.file_path.as_deref())
        .bind(finding.line_number)
        .bind(finding.route.as_deref())
        .bind(finding.metadata_json.as_deref())
        .bind(now)
        .bind(job_id)
        .bind(&finding.id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?
        .rows_affected();
        if updated == 0 {
            sqlx::query(
                "INSERT INTO findings (id, job_id, agent_source, title, description, \
                 severity, cvss_vector, cvss_score, evidence, remediation, cwe_id, \
                 owasp_category, confidence, scanner_name, scanner_mode, file_path, \
                 line_number, route, metadata_json, created_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,CAST($19 AS JSONB),$20)",
            )
            .bind(&finding.id)
            .bind(job_id)
            .bind(&finding.agent_source)
            .bind(&finding.title)
            .bind(&finding.description)
            .bind(finding.severity.as_str())
            .bind(finding.cvss_vector.as_deref())
            .bind(finding.cvss_score)
            .bind(finding.evidence.as_deref())
            .bind(finding.remediation.as_deref())
            .bind(finding.cwe_id.as_deref())
            .bind(finding.owasp_category.as_deref())
            .bind(finding.confidence.as_deref())
            .bind(finding.scanner_name.as_deref())
            .bind(finding.scanner_mode.as_deref())
            .bind(finding.file_path.as_deref())
            .bind(finding.line_number)
            .bind(finding.route.as_deref())
            .bind(finding.metadata_json.as_deref())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;
        }
        stored += 1;
    }
    sqlx::query(
        "DELETE FROM findings WHERE job_id=$1 AND id NOT IN \
         (SELECT UNNEST(CAST($2 AS TEXT[])))",
    )
    .bind(job_id)
    .bind(
        findings
            .iter()
            .map(|finding| finding.id.clone())
            .collect::<Vec<String>>(),
    )
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;
    tx.commit().await.map_err(AppError::Database)?;
    Ok(stored)
}

// The `risk_summary` persisted on the scan.
//
// `analysis_performed` is `true` only when the scanner actually ran and
// succeeded, so a client can tell a clean result apart from no result.

fn github_token() -> String {
    std::env::var("GITHUB_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn extract_repo_owner(url: &str) -> String {
    let cleaned = url.trim_end_matches('/').trim_end_matches(".git");
    cleaned.split('/').nth_back(1).unwrap_or("").into()
}

fn extract_repo_name(url: &str) -> String {
    let cleaned = url.trim_end_matches('/').trim_end_matches(".git");
    cleaned.split('/').next_back().unwrap_or("repo").into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding_at(file_path: Option<&str>) -> Finding {
        Finding {
            id: "f".into(),
            agent_source: "builtin_sast".into(),
            title: "t".into(),
            description: "d".into(),
            severity: crate::models::Severity::High,
            cvss_vector: None,
            cvss_score: None,
            evidence: Some("e".into()),
            remediation: None,
            cwe_id: None,
            owasp_category: None,
            confidence: None,
            scanner_name: None,
            scanner_mode: None,
            file_path: file_path.map(str::to_string),
            line_number: Some(1),
            route: None,
            metadata_json: None,
        }
    }

    #[test]
    fn changed_file_scope_matches_only_in_diff_paths() {
        let scope: std::collections::BTreeSet<String> = [
            normalize_scope_path("./src/app.py"),
            normalize_scope_path("src\\lib.rs"),
        ]
        .into_iter()
        .collect();
        assert!(finding_in_changed_scope(
            &finding_at(Some("src/app.py")),
            &scope
        ));
        assert!(finding_in_changed_scope(
            &finding_at(Some("./src/lib.rs")),
            &scope
        ));
        assert!(!finding_in_changed_scope(
            &finding_at(Some("src/other.py")),
            &scope
        ));
        assert!(!finding_in_changed_scope(
            &finding_at(Some("nested/src/app.py")),
            &scope
        ));
        assert!(!finding_in_changed_scope(&finding_at(None), &scope));
    }
}

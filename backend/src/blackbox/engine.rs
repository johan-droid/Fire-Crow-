//! Black Box 1.0 — Unified Scan Orchestrator.
//!
//! Single execution interface consumed by the audit pipeline:
//! - Resolves the canonical [`super::registry`] adapter list.
//! - Applies free-tier resource & mode boundaries (Docker-free native mode).
//! - Delegates durable per-scanner lifecycle persistence and live progress
//!   broadcasting to [`crate::scanners::agent::run_scan_agent_list`].
//! - Classifies every outcome via [`super::classifier::classify_result`].
//! - Aggregates, deduplicates, enriches, and normalizes via
//!   [`super::aggregator::aggregate_and_normalize`].

use super::{
    aggregator::{aggregate_and_normalize, AggregationOutput},
    classifier::{classify_result, ClassifiedScannerOutcome},
    registry,
};
use crate::agents::fetch::RepoSnapshot;
use crate::error::Result;
use crate::orchestrator::execution::ExecutionLease;
use crate::scanners::{agent::run_scan_agent_list, ScanInput, ScannerResult};
use crate::services::sandbox::{ExecutionMode, SandboxManager};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

/// Input contract for a single Black Box 1.0 scan execution.
pub struct BlackBoxRequest<'a> {
    pub pool: &'a PgPool,
    pub job_id: &'a str,
    pub lease: &'a ExecutionLease,
    pub snapshot: Option<&'a RepoSnapshot>,
    pub input: &'a ScanInput,
    pub changed_scope: Option<&'a BTreeSet<String>>,
    pub cancel: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// Traceable execution metrics emitted by every Black Box 1.0 run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionMetrics {
    pub engine_version: String,
    pub execution_mode: String,
    pub total_duration_ms: u64,
    pub scanners_registered: usize,
    pub scanners_succeeded: usize,
    pub scanners_failed_or_unavailable: usize,
    pub scanners_skipped: usize,
    pub cross_scanner_duplicates_merged: usize,
}

/// Consolidated result returned by [`BlackBoxEngine::execute`].
pub struct BlackBoxResult {
    pub scanner_results: Vec<ScannerResult>,
    pub classified_outcomes: Vec<ClassifiedScannerOutcome>,
    pub aggregation: AggregationOutput,
    pub metrics: ExecutionMetrics,
}

/// Unified Black Box 1.0 scanner execution engine.
pub struct BlackBoxEngine;

impl BlackBoxEngine {
    /// Current engine identifier recorded in structured logs and metrics.
    pub const VERSION: &'static str = "blackbox-1.0";

    /// Execute the full registered scanner suite against one repository snapshot
    /// under Docker-free native isolation and return classified, normalized,
    /// deduplicated results.
    pub async fn execute(req: BlackBoxRequest<'_>) -> Result<BlackBoxResult> {
        let started = Instant::now();

        if std::env::var("SCANNER_EXECUTION_MODE")
            .map(|v| v.trim().eq_ignore_ascii_case("container"))
            .unwrap_or(false)
        {
            tracing::warn!(
                job_id = req.job_id,
                engine = Self::VERSION,
                "SCANNER_EXECUTION_MODE=container requested, but Docker execution is disabled in the active pipeline; enforcing native mode"
            );
        }

        let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
        let adapters = registry::default_adapters();
        let registered_count = adapters.len();

        let mut scanner_results = run_scan_agent_list(
            req.pool,
            req.job_id,
            req.lease,
            req.snapshot,
            req.input,
            &sandbox,
            req.cancel,
            adapters,
        )
        .await?;

        let aggregation = aggregate_and_normalize(
            &mut scanner_results,
            registry::registered_scanner_names(),
            req.input,
            &req.input.source_dir,
            req.changed_scope,
        );

        let classified_outcomes: Vec<ClassifiedScannerOutcome> =
            scanner_results.iter().map(classify_result).collect();

        let scanners_succeeded = classified_outcomes
            .iter()
            .filter(|c| c.class.is_authoritative_success())
            .count();
        let scanners_skipped = classified_outcomes
            .iter()
            .filter(|c| {
                matches!(
                    c.class,
                    super::classifier::FailureClass::SkippedNotApplicable
                        | super::classifier::FailureClass::SkippedProfileExcluded
                        | super::classifier::FailureClass::SkippedResourceLimit
                )
            })
            .count();
        let scanners_failed_or_unavailable = classified_outcomes
            .len()
            .saturating_sub(scanners_succeeded + scanners_skipped);

        let metrics = ExecutionMetrics {
            engine_version: Self::VERSION.to_string(),
            execution_mode: "native".to_string(),
            total_duration_ms: started.elapsed().as_millis() as u64,
            scanners_registered: registered_count,
            scanners_succeeded,
            scanners_failed_or_unavailable,
            scanners_skipped,
            cross_scanner_duplicates_merged: aggregation.cross_scanner_duplicates_merged,
        };

        tracing::info!(
            job_id = req.job_id,
            engine = %metrics.engine_version,
            duration_ms = metrics.total_duration_ms,
            succeeded = metrics.scanners_succeeded,
            skipped = metrics.scanners_skipped,
            failed_or_unavailable = metrics.scanners_failed_or_unavailable,
            merged_duplicates = metrics.cross_scanner_duplicates_merged,
            coverage_complete = aggregation.coverage_complete,
            "Black Box 1.0 execution finished"
        );

        Ok(BlackBoxResult {
            scanner_results,
            classified_outcomes,
            aggregation,
            metrics,
        })
    }
}

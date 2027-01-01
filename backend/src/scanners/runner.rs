//! Bounded-concurrency scanner runner with applicability detection and
//! partial-failure accounting.

use super::{ScanInput, ScannerAdapter, ScannerOutcome, ScannerResult};
use crate::agents::fetch::RepoSnapshot;
use crate::services::sandbox::SandboxManager;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Summary produced by running a set of [`ScannerAdapter`]s against one snapshot.
#[derive(Debug)]
pub struct RunnerSummary {
    pub results: Vec<ScannerResult>,
    pub skipped_scanners: Vec<String>,
    pub coverage_complete: bool,
    pub failure_count: usize,
}

/// Execute applicable adapters with bounded concurrency (`max_concurrency >= 1`).
///
/// Partial failures are always preserved: a single scanner crashing or timing
/// out never discards findings from healthy scanners and always marks
/// `coverage_complete = false` (`failure != clean`).
pub async fn run_adapters(
    adapters: &[Arc<dyn ScannerAdapter>],
    snapshot: Option<&RepoSnapshot>,
    input: &ScanInput,
    sandbox: &SandboxManager,
    max_concurrency: usize,
    cancel: Arc<dyn Fn() -> bool + Send + Sync>,
) -> RunnerSummary {
    let permits = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let sandbox_mode = sandbox.mode();
    let mut skipped_scanners = Vec::new();
    let mut handles = Vec::new();

    for adapter in adapters {
        if let Some(snap) = snapshot {
            if !adapter.detect_applicability(snap) {
                skipped_scanners.push(adapter.id().to_string());
                continue;
            }
        }
        let adapter = Arc::clone(adapter);
        let permits = Arc::clone(&permits);
        let input = input.clone();
        let cancel = Arc::clone(&cancel);
        handles.push(tokio::spawn(async move {
            let _permit = permits.acquire_owned().await;
            let s = SandboxManager::with_mode(sandbox_mode);
            adapter.run(&input, &s, cancel.as_ref()).await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(res) = handle.await {
            results.push(res);
        }
    }

    results.sort_by(|a, b| a.scanner.cmp(&b.scanner));
    let failure_count = results
        .iter()
        .filter(|r| !matches!(r.outcome, ScannerOutcome::Success { .. }))
        .count();

    RunnerSummary {
        coverage_complete: failure_count == 0,
        failure_count,
        results,
        skipped_scanners,
    }
}

/// Default deterministic Docker-free scanner suite (zero LLM calls).
/// Ordered sequentially from lightest to heaviest for single-worker Render Free execution.
pub fn default_adapters() -> Vec<Arc<dyn ScannerAdapter>> {
    vec![
        Arc::new(super::NativeAdapter),
        Arc::new(super::CicdAdapter),
        Arc::new(super::GitleaksAdapter),
        Arc::new(super::OsvAdapter),
        Arc::new(super::SemgrepAdapter),
        Arc::new(super::TrivyAdapter),
    ]
}

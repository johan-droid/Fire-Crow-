//! Real scanner-agent validation: execute the actual native tools on a
//! controlled fixture repository and verify that durable scanner execution
//! rows, progress, coverage, panic handling, fail-closed persistence, and OSV
//! manifest applicability reflect what really happened.

mod support;

use firecrow_backend::agents::fetch::RepoSnapshot;
use firecrow_backend::agents::scanner::{ScanInput, Scanner, ScannerAdapter, ScannerCapabilities};
use firecrow_backend::orchestrator::canonical_audit::{
    aggregate_scan_results, ensure_expected_scanner_results,
};
use firecrow_backend::orchestrator::execution::begin_execution;
use firecrow_backend::scanners::{
    load_progress, run_scan_agent_list, run_scan_agents, write_scanner_state, ProgressStage,
    ScannerExecutionStatus, ScannerOutcome, SCANNER_AGENT_NAMES,
};
use firecrow_backend::schemas::canonical_audit::CoverageStatus;
use firecrow_backend::services::evidence_normalizer::score_findings_weighted;
use firecrow_backend::services::native_exec::scanner_available;
use firecrow_backend::services::sandbox::{ExecutionMode, SandboxManager};
use sqlx::PgPool;
use std::sync::Arc;

fn snapshot_without_manifests() -> RepoSnapshot {
    RepoSnapshot {
        commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        file_count: 3,
        total_size: 1024,
        languages: Default::default(),
        manifests: Vec::new(),
        directories: vec![
            ".github/workflows".to_string(),
            "config".to_string(),
            "src".to_string(),
        ],
        binary_file_count: 0,
        security_sensitive: vec!["config/secrets.env".to_string()],
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn native_agents_execute_real_tools_and_persist_truthful_states(pool: PgPool) {
    let user = support::seed_user(&pool, "agents-real").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("lease must open for queued job");

    // Controlled fixture repository: secrets + insecure workflow + vulnerable Python code.
    let fixture =
        std::env::temp_dir().join(format!("firecrow-native-fixture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(fixture.join("config")).expect("fixture config dir");
    std::fs::create_dir_all(fixture.join(".github/workflows")).expect("fixture workflow dir");
    std::fs::create_dir_all(fixture.join("src")).expect("fixture src dir");

    // Synthetic fake credential patterns assembled at runtime so static push
    // protection never flags the test file itself while Gitleaks sees the
    // exact credential shapes inside the temporary fixture.
    let fake_stripe = ["sk", "live", "51H1234567890abcdefghijklmnopqrstuvwx"].join("_");
    let fake_aws_id = ["AKIA", "QYLPMN5HHCM7J4OA"].concat();
    let fake_aws_secret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYzzzzzzzzzz"].join("/");
    let fake_slack = [
        "xoxb",
        "123456789012",
        "1234567890123",
        "AbCdEfGhIjKlMnOpQrStUvWx",
    ]
    .join("-");
    std::fs::write(
        fixture.join("config/secrets.env"),
        format!(
            "const AWS_KEY = \"{fake_aws_id}\";\nconst SECRET = \"{fake_aws_secret}\";\nSLACK_TOKEN={fake_slack}\nstripe_key = \"{fake_stripe}\"\n"
        ),
    )
    .expect("write secret fixture");
    std::fs::write(
        fixture.join(".github/workflows/ci.yml"),
        "name: ci\non: [pull_request_target]\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
    )
    .expect("write workflow fixture");
    std::fs::write(
        fixture.join("src/vuln.py"),
        "def run_user_code(user_input):\n    return eval(user_input)\n",
    )
    .expect("write vulnerable python fixture");

    let input = ScanInput::from_dir(&fixture);
    let snapshot = snapshot_without_manifests();
    let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
    let cancel: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(|| false);

    let results = run_scan_agents(
        &pool,
        &job_id,
        &lease,
        Some(&snapshot),
        &input,
        &sandbox,
        cancel,
    )
    .await
    .expect("run_scan_agents must persist rows and return all 4 results");
    assert_eq!(
        results.len(),
        SCANNER_AGENT_NAMES.len(),
        "all configured scanner agents must run"
    );

    let result_for = |name: &str| {
        results
            .iter()
            .find(|r| r.scanner == name)
            .unwrap_or_else(|| panic!("missing scanner result for {name}"))
    };

    // Gitleaks: real binary, real finding from the fixture secret, evidence redacted.
    let gitleaks = result_for("gitleaks");
    if scanner_available("gitleaks") {
        match &gitleaks.outcome {
            ScannerOutcome::Success { finding_count } => {
                assert!(
                    *finding_count >= 1,
                    "gitleaks must find the synthetic fixture token, got {finding_count}"
                );
                assert_eq!(gitleaks.findings.len(), *finding_count);
                for finding in &gitleaks.findings {
                    let evidence = finding.evidence.clone().unwrap_or_default();
                    for secret in [&fake_stripe, &fake_aws_id, &fake_aws_secret, &fake_slack] {
                        assert!(
                            !evidence.contains(secret),
                            "raw secret leaked into finding evidence"
                        );
                    }
                }
            }
            other => panic!(
                "gitleaks unexpectedly did not complete: {other:?}; record={}",
                gitleaks.execution_record
            ),
        }
    } else {
        assert!(
            matches!(gitleaks.outcome, ScannerOutcome::Failed { .. }),
            "missing binary must be a failure, never a clean success"
        );
    }

    // CI/CD: always available, finds the workflow issues deterministically.
    let cicd = result_for("cicd");
    match &cicd.outcome {
        ScannerOutcome::Success { finding_count } => {
            assert!(
                *finding_count >= 1,
                "cicd must find write-all/pull_request_target fixture issues"
            );
        }
        other => panic!("cicd native scanner should complete: {other:?}"),
    }

    // OSV: no dependency manifest -> genuinely inapplicable -> skipped.
    let osv = result_for("osv");
    assert_eq!(osv.outcome, ScannerOutcome::Skipped);

    // Semgrep: when installed, must ACTUALLY run and detect the vuln.py bug;
    // when absent, must report unavailable/failed cleanly.
    let semgrep = result_for("semgrep");
    if scanner_available("semgrep") {
        match &semgrep.outcome {
            ScannerOutcome::Success { finding_count } => {
                assert!(
                    *finding_count >= 1,
                    "installed semgrep must detect eval(user_input) in src/vuln.py"
                );
                assert_eq!(semgrep.findings.len(), *finding_count);
            }
            other => panic!(
                "installed semgrep must succeed on vuln fixture: {other:?}; record={}",
                semgrep.execution_record
            ),
        }
    } else {
        assert!(
            matches!(semgrep.outcome, ScannerOutcome::Failed { .. }),
            "semgrep must not be reported successful without a binary: {:?}",
            semgrep.outcome
        );
    }

    // Durable rows exist for all configured scanners with explicit states.
    let progress = load_progress(&pool, &job_id, "running")
        .await
        .expect("progress must load");
    assert_eq!(progress.scanners.len(), SCANNER_AGENT_NAMES.len());
    assert!(!progress.terminal, "audit is still running");
    assert!(
        progress.progress_percent <= 99.0,
        "progress must never reach 100% before terminal audit"
    );

    let row_for = |name: &str| {
        progress
            .scanners
            .iter()
            .find(|s| s.scanner_name == name)
            .unwrap_or_else(|| panic!("missing scanner row for {name}"))
    };

    let osv_row = row_for("osv");
    assert_eq!(osv_row.status.as_str(), "skipped");
    assert_eq!(osv_row.coverage_status, "not_applicable");
    assert_eq!(
        osv_row.finding_count, None,
        "skipped scanner must not report a fake finding count"
    );
    assert_eq!(progress.coverage.skipped, 1);

    if scanner_available("gitleaks") {
        let row = row_for("gitleaks");
        assert_eq!(row.status.as_str(), "completed");
        assert_eq!(row.coverage_status, "known");
        assert!(row.finding_count.unwrap_or(0) >= 1);
        assert!(row.completed_at.is_some());
        assert!(row.duration_ms.is_some());
    }

    if scanner_available("semgrep") {
        let row = row_for("semgrep");
        assert_eq!(row.status.as_str(), "completed");
        assert_eq!(row.coverage_status, "known");
        assert!(row.finding_count.unwrap_or(0) >= 1);
    } else {
        let row = row_for("semgrep");
        assert_eq!(row.status.as_str(), "unavailable");
        assert_eq!(row.coverage_status, "unknown");
        assert!(matches!(
            row.error_code.as_deref(),
            Some("scanner_unavailable") | Some("SKIP_DEPENDENCY_UNAVAILABLE")
        ));
        assert!(
            progress.coverage.partial,
            "an unavailable scanner must make coverage visibly partial"
        );
    }

    // No 100% before terminal.
    let after = load_progress(&pool, &job_id, "completed")
        .await
        .expect("terminal progress must load");
    assert!(after.terminal);
    assert!((after.progress_percent - 100.0).abs() < f64::EPSILON);

    let _ = std::fs::remove_dir_all(&fixture);
}

struct PanickingScannerAdapter;

impl ScannerAdapter for PanickingScannerAdapter {
    fn id(&self) -> &'static str {
        "native"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: "native",
            requires_network: false,
            languages: &["python"],
            manifests: &[],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        firecrow_backend::scanners::native_engine::native_scanner()
    }

    fn run<'a>(
        &'a self,
        _input: &'a ScanInput,
        _sandbox: &'a SandboxManager,
        _cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = firecrow_backend::agents::scanner::ScannerResult>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            panic!("simulated scanner task panic");
        })
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn panicking_scanner_persists_failed_and_forces_partial_coverage(pool: PgPool) {
    let user = support::seed_user(&pool, "agents-panic").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("lease must open");

    let fixture =
        std::env::temp_dir().join(format!("firecrow-panic-fixture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(fixture.join(".github/workflows")).expect("workflow dir");
    std::fs::write(
        fixture.join(".github/workflows/ci.yml"),
        "name: ci\non: [pull_request_target]\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    .expect("workflow");

    let input = ScanInput::from_dir(&fixture);
    let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
    let cancel: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(|| false);

    // Run 2 adapters where one panics (and notice gitleaks + osv are absent from
    // this custom list to also exercise missing-scanner validation).
    let adapters: Vec<Arc<dyn ScannerAdapter>> = vec![
        Arc::new(PanickingScannerAdapter),
        Arc::new(firecrow_backend::scanners::CicdAdapter),
    ];
    let mut results = run_scan_agent_list(
        &pool, &job_id, &lease, None, &input, &sandbox, cancel, adapters,
    )
    .await
    .expect("dispatcher must survive a task panic");

    // Verify the panicked task yielded a Failed result and persisted `failed`.
    assert_eq!(results.len(), 2);
    let panic_res = results.iter().find(|r| r.scanner == "native").unwrap();
    assert!(matches!(panic_res.outcome, ScannerOutcome::Failed { .. }));

    let progress = load_progress(&pool, &job_id, "running")
        .await
        .expect("load progress");
    let panic_row = progress
        .scanners
        .iter()
        .find(|s| s.scanner_name == "native")
        .expect("native row persisted");
    assert_eq!(panic_row.status, ScannerExecutionStatus::Failed);
    assert_eq!(
        panic_row.error_code.as_deref(),
        Some("scanner_task_panicked")
    );

    // Coverage calculation across expected scanners forces Partial + null score.
    ensure_expected_scanner_results(&mut results, &SCANNER_AGENT_NAMES, &input);
    assert_eq!(results.len(), SCANNER_AGENT_NAMES.len());
    let refs: Vec<&_> = results.iter().collect();
    let (_findings, coverage, _detail) = aggregate_scan_results(&refs);
    assert!(!coverage.complete);
    assert_eq!(coverage.status, CoverageStatus::Partial);
    assert_eq!(score_findings_weighted(coverage.complete, &[]), None);

    // P1-1 fail-closed write_scanner_state on nonexistent ID must error.
    let err = write_scanner_state(
        &pool,
        "nonexistent-row-id",
        &lease.execution_id,
        ScannerExecutionStatus::Running,
        Some(ProgressStage::ExecutingScanner),
        None,
        None,
        None,
        None,
        None,
    )
    .await;
    assert!(err.is_err(), "updating nonexistent row must fail closed");

    let _ = std::fs::remove_dir_all(&fixture);
}

#[sqlx::test(migrations = "./migrations")]
async fn osv_agent_with_manifest_does_not_skip_and_reports_honestly(pool: PgPool) {
    let user = support::seed_user(&pool, "agents-osv").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("lease must open");

    let fixture =
        std::env::temp_dir().join(format!("firecrow-osv-fixture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&fixture).expect("osv dir");
    let src_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test-fixtures/osv/cargo-vuln/Cargo.lock");
    std::fs::copy(&src_lock, fixture.join("Cargo.lock")).expect("copy vulnerable Cargo.lock");

    let snapshot = RepoSnapshot {
        commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        file_count: 1,
        total_size: std::fs::metadata(fixture.join("Cargo.lock"))
            .map(|m| m.len())
            .unwrap_or(1024),
        languages: Default::default(),
        manifests: vec!["Cargo.lock".to_string()],
        directories: Vec::new(),
        binary_file_count: 0,
        security_sensitive: Vec::new(),
    };

    let input = ScanInput::from_dir(&fixture);
    let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
    let cancel: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(|| false);
    let adapters: Vec<Arc<dyn ScannerAdapter>> =
        vec![Arc::new(firecrow_backend::scanners::OsvAdapter)];

    let results = run_scan_agent_list(
        &pool,
        &job_id,
        &lease,
        Some(&snapshot),
        &input,
        &sandbox,
        cancel,
        adapters,
    )
    .await
    .expect("osv dispatch");

    assert_eq!(results.len(), 1);
    let osv = &results[0];
    assert_ne!(
        osv.outcome,
        ScannerOutcome::Skipped,
        "OSV must not skip when Cargo.lock is present"
    );

    let progress = load_progress(&pool, &job_id, "running")
        .await
        .expect("load progress");
    let row = &progress.scanners[0];
    assert_ne!(row.status, ScannerExecutionStatus::Skipped);
    // If OSV actually completed (e.g., proxy + network available), it must find
    // real vulnerabilities in test-fixtures/osv/Cargo.lock, never clean 0; if
    // offline/no proxy, it must persist failed/unavailable with unknown coverage.
    if row.status == ScannerExecutionStatus::Completed {
        assert!(
            row.finding_count.unwrap_or(0) >= 1,
            "vulnerable Cargo.lock must never produce clean zero"
        );
        assert_eq!(row.coverage_status, "known");
    } else {
        assert!(matches!(
            row.status,
            ScannerExecutionStatus::Failed | ScannerExecutionStatus::Unavailable
        ));
        assert_eq!(row.coverage_status, "unknown");
    }

    let _ = std::fs::remove_dir_all(&fixture);
}

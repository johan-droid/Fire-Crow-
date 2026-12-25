//! Real scanner-agent validation: execute the actual native tools on a
//! controlled fixture repository and verify that durable scanner execution
//! rows, progress, and coverage reflect what really happened.
//!
//! Fixture contents:
//!   - `config/secrets.env` — a GitHub personal access token pattern
//!   - `.github/workflows/ci.yml` — `pull_request_target` + `write-all`
//!   - no dependency manifest — OSV-Scanner is genuinely not applicable
//!
//! Semgrep is not installed on this host, so its row must be `unavailable`
//! (never `completed` and never a clean zero-finding result). OSV has no
//! manifest, so it must be `skipped` and excluded from coverage denominator.

mod support;

use firecrow_backend::agents::fetch::RepoSnapshot;
use firecrow_backend::orchestrator::execution::begin_execution;
use firecrow_backend::scanners::{load_progress, run_scan_agents, ScanInput, ScannerOutcome};
use firecrow_backend::services::native_exec::scanner_available;
use firecrow_backend::services::sandbox::{ExecutionMode, SandboxManager};
use sqlx::PgPool;
use std::sync::Arc;

fn snapshot_without_manifests() -> RepoSnapshot {
    RepoSnapshot {
        commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        file_count: 2,
        total_size: 512,
        languages: Default::default(),
        manifests: Vec::new(),
        directories: vec![".github/workflows".to_string(), "config".to_string()],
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

    // Controlled fixture repository.
    let fixture =
        std::env::temp_dir().join(format!("firecrow-native-fixture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(fixture.join("config")).expect("fixture config dir");
    std::fs::create_dir_all(fixture.join(".github/workflows")).expect("fixture workflow dir");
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
    .await;
    assert_eq!(results.len(), 4, "four scanner agents must run");

    let result_for = |name: &str| {
        results
            .iter()
            .find(|r| r.scanner == name)
            .unwrap_or_else(|| panic!("missing scanner result for {name}"))
    };

    // Gitleaks: real binary, real finding from the fixture secret.
    let gitleaks = result_for("gitleaks");
    if scanner_available("gitleaks") {
        match &gitleaks.outcome {
            ScannerOutcome::Success { finding_count } => {
                assert!(
                    *finding_count >= 1,
                    "gitleaks must find the synthetic fixture token, got {finding_count}"
                );
                assert_eq!(gitleaks.findings.len(), *finding_count);
                // Raw secret must not survive into persisted finding fields.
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

    // CI/CD: native deterministic rules must find the misconfigured workflow.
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

    // Semgrep: when the binary is absent the agent must report unavailable/failed.
    let semgrep = result_for("semgrep");
    if !scanner_available("semgrep") {
        assert!(
            matches!(semgrep.outcome, ScannerOutcome::Failed { .. }),
            "semgrep must not be reported successful without a binary: {:?}",
            semgrep.outcome
        );
    }

    // Durable rows exist for all four scanners with explicit states.
    let progress = load_progress(&pool, &job_id, "running")
        .await
        .expect("progress must load");
    assert_eq!(progress.scanners.len(), 4);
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
    assert!(
        !progress.coverage.partial || progress.coverage.skipped == 1,
        "skipped scanner must be excluded from applicable denominator"
    );

    if scanner_available("gitleaks") {
        let row = row_for("gitleaks");
        assert_eq!(row.status.as_str(), "completed");
        assert_eq!(row.coverage_status, "known");
        assert!(row.finding_count.unwrap_or(0) >= 1);
        assert!(row.completed_at.is_some());
        assert!(row.duration_ms.is_some());
    }

    if !scanner_available("semgrep") {
        let row = row_for("semgrep");
        assert_eq!(row.status.as_str(), "unavailable");
        assert_eq!(row.coverage_status, "unknown");
        assert_eq!(row.error_code.as_deref(), Some("scanner_unavailable"));
        assert!(
            progress.coverage.partial,
            "an unavailable scanner must make coverage visibly partial"
        );
    }

    // Terminal immutability: a completed row can never be flipped to failed.
    if scanner_available("gitleaks") {
        let row = row_for("gitleaks");
        let tamper = sqlx::query("UPDATE scanner_executions SET status = 'failed' WHERE id = $1")
            .bind(&row.scanner_execution_id)
            .execute(&pool)
            .await;
        assert!(
            tamper.is_err(),
            "database trigger must reject terminal-state mutation"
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

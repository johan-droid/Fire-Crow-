//! Black Box 1.0 unit & contract tests:
//! - Canonical scanner registry ordering & lookup
//! - Exhaustive failure classification (`failure != clean`)
//! - Cross-scanner deduplication & provenance preservation
//! - Changed-file diff scoping

use firecrow_backend::agents::scanner::{ScanInput, Scanner, ScannerOutcome, ScannerResult};
use firecrow_backend::blackbox::{
    adapter_by_id, classify_result, deduplicate_cross_scanner_findings, default_adapters,
    finding_in_changed_scope, normalize_scope_path, registered_descriptors,
    registered_scanner_names, BlackBoxEngine, FailureClass, REGISTRY_SCANNER_NAMES,
};
use firecrow_backend::models::Severity;
use firecrow_backend::schemas::audit_state::Finding;
use std::collections::BTreeSet;
use std::path::Path;

fn sample_result(
    scanner: &str,
    outcome: ScannerOutcome,
    record: serde_json::Value,
) -> ScannerResult {
    ScannerResult {
        scanner: scanner.into(),
        version: "1.0.0".into(),
        mode: "test".into(),
        outcome,
        findings: Vec::new(),
        execution_record: record,
    }
}

fn make_finding(
    scanner: &str,
    file: &str,
    line: i32,
    cwe: Option<&str>,
    meta: serde_json::Value,
) -> Finding {
    Finding {
        id: format!("{scanner}-{file}-{line}"),
        agent_source: scanner.into(),
        title: format!("{scanner} finding"),
        description: "desc".into(),
        severity: Severity::High,
        cvss_vector: None,
        cvss_score: None,
        evidence: Some("redacted".into()),
        remediation: None,
        cwe_id: cwe.map(str::to_string),
        owasp_category: None,
        confidence: None,
        scanner_name: Some(scanner.into()),
        scanner_mode: Some("test".into()),
        file_path: Some(file.into()),
        line_number: Some(line),
        route: None,
        metadata_json: Some(meta.to_string()),
    }
}

#[test]
fn registry_exposes_six_adapters_in_lightest_to_heaviest_order() {
    assert_eq!(BlackBoxEngine::VERSION, "blackbox-1.0");
    assert_eq!(registered_scanner_names(), &REGISTRY_SCANNER_NAMES);
    let adapters = default_adapters();
    let ids: Vec<&str> = adapters.iter().map(|a| a.id()).collect();
    assert_eq!(
        ids,
        vec!["native", "cicd", "gitleaks", "osv", "semgrep", "trivy"]
    );

    let descriptors = registered_descriptors();
    assert_eq!(descriptors.len(), 6);
    assert!(adapter_by_id("gitleaks").is_some());
    assert!(adapter_by_id("nonexistent").is_none());
}

#[test]
fn classifier_never_collapses_failure_into_clean() {
    let cases = vec![
        (
            sample_result(
                "native",
                ScannerOutcome::Success { finding_count: 0 },
                serde_json::json!({}),
            ),
            FailureClass::SuccessClean,
            false,
        ),
        (
            sample_result(
                "gitleaks",
                ScannerOutcome::Success { finding_count: 3 },
                serde_json::json!({}),
            ),
            FailureClass::SuccessFindings,
            false,
        ),
        (
            sample_result(
                "osv",
                ScannerOutcome::Skipped,
                serde_json::json!({ "coverage": "not_applicable" }),
            ),
            FailureClass::SkippedNotApplicable,
            false,
        ),
        (
            sample_result(
                "semgrep",
                ScannerOutcome::Skipped,
                serde_json::json!({ "decision_code": "SKIP_PROFILE_EXCLUDED", "coverage": "not_applicable" }),
            ),
            FailureClass::SkippedProfileExcluded,
            true,
        ),
        (
            sample_result(
                "semgrep",
                ScannerOutcome::Skipped,
                serde_json::json!({ "decision_code": "SKIP_RESOURCE_LIMIT", "coverage": "unknown" }),
            ),
            FailureClass::SkippedResourceLimit,
            true,
        ),
        (
            sample_result(
                "trivy",
                ScannerOutcome::Failed {
                    reason: "missing".into(),
                },
                serde_json::json!({ "detail": "scanner_unavailable" }),
            ),
            FailureClass::Unavailable,
            true,
        ),
        (
            sample_result(
                "gitleaks",
                ScannerOutcome::Timeout { limit_secs: 60 },
                serde_json::json!({ "error": "timed out" }),
            ),
            FailureClass::Timeout,
            true,
        ),
        (
            sample_result(
                "gitleaks",
                ScannerOutcome::Cancelled,
                serde_json::json!({ "error": "cancelled" }),
            ),
            FailureClass::Cancelled,
            true,
        ),
        (
            sample_result(
                "gitleaks",
                ScannerOutcome::Failed {
                    reason: "flood".into(),
                },
                serde_json::json!({ "detail": "output_limit_exceeded" }),
            ),
            FailureClass::OutputLimitExceeded,
            true,
        ),
        (
            sample_result(
                "osv",
                ScannerOutcome::Failed {
                    reason: "bad json".into(),
                },
                serde_json::json!({ "detail": "parse_error" }),
            ),
            FailureClass::ParseError,
            true,
        ),
        (
            sample_result(
                "trivy",
                ScannerOutcome::Failed {
                    reason: "panic".into(),
                },
                serde_json::json!({ "detail": "task_panic" }),
            ),
            FailureClass::TaskPanic,
            true,
        ),
        (
            sample_result(
                "gitleaks",
                ScannerOutcome::Failed {
                    reason: "boom".into(),
                },
                serde_json::json!({}),
            ),
            FailureClass::ExecutionError,
            true,
        ),
    ];

    for (res, expected, expected_degrades) in cases {
        let out = classify_result(&res);
        assert_eq!(
            out.class, expected,
            "scanner={} record={}",
            res.scanner, res.execution_record
        );
        assert_eq!(out.class.degrades_coverage(), expected_degrades);
        assert_eq!(
            out.class.is_authoritative_success(),
            matches!(
                expected,
                FailureClass::SuccessClean | FailureClass::SuccessFindings
            )
        );
    }
}

#[test]
fn deduplication_prefers_authoritative_scanner_and_records_provenance() {
    let f_native = make_finding(
        "native",
        "config/.env",
        4,
        Some("CWE-798"),
        serde_json::json!({ "category": "secret" }),
    );
    let f_gitleaks = make_finding(
        "gitleaks",
        "config/.env",
        4,
        Some("CWE-798"),
        serde_json::json!({ "category": "secret" }),
    );
    let f_trivy_dep = make_finding(
        "trivy",
        "package-lock.json",
        1,
        None,
        serde_json::json!({
            "category": "dependency",
            "package": "lodash",
            "installed_version": "4.17.20",
            "vulnerability_id": "GHSA-4xc9-xhrj-v574"
        }),
    );
    let f_osv_dep = make_finding(
        "osv",
        "package-lock.json",
        1,
        None,
        serde_json::json!({
            "category": "dependency",
            "package": "lodash",
            "installed_version": "4.17.20",
            "rule_id": "GHSA-4xc9-xhrj-v574"
        }),
    );

    let (deduped, merged) =
        deduplicate_cross_scanner_findings(vec![f_native, f_gitleaks, f_trivy_dep, f_osv_dep]);
    assert_eq!(merged, 2);
    assert_eq!(deduped.len(), 2);

    let sec = deduped
        .iter()
        .find(|f| f.file_path.as_deref() == Some("config/.env"))
        .expect("secret finding");
    assert_eq!(sec.scanner_name.as_deref(), Some("gitleaks"));
    let sec_meta: serde_json::Value =
        serde_json::from_str(sec.metadata_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        sec_meta["corroborated_by"],
        serde_json::json!(["gitleaks", "native"])
    );

    let dep = deduped
        .iter()
        .find(|f| f.file_path.as_deref() == Some("package-lock.json"))
        .expect("dep finding");
    assert_eq!(dep.scanner_name.as_deref(), Some("osv"));
    let dep_meta: serde_json::Value =
        serde_json::from_str(dep.metadata_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        dep_meta["corroborated_by"],
        serde_json::json!(["osv", "trivy"])
    );
}

#[test]
fn diff_scope_normalizes_paths_strictly() {
    let scope: BTreeSet<String> = [
        normalize_scope_path("./src/app.py"),
        normalize_scope_path("src\\lib.rs"),
    ]
    .into_iter()
    .collect();

    let in_scope = make_finding("native", "./src/lib.rs", 10, None, serde_json::json!({}));
    let out_of_scope = make_finding(
        "native",
        "nested/src/app.py",
        10,
        None,
        serde_json::json!({}),
    );
    assert!(finding_in_changed_scope(&in_scope, &scope));
    assert!(!finding_in_changed_scope(&out_of_scope, &scope));
    let _ = ScanInput::from_dir(Path::new("/tmp"));
    let _ = Scanner::gitleaks();
}

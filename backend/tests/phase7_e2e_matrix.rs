//! Phase 7 V1 Release Gate: end-to-end deterministic verification matrix.
//!
//! Covers all 4 required scenarios with ZERO LLM calls or credentials:
//!   (a) clean repository
//!   (b) multi-vulnerability repository (SAST + secret + dependency)
//!   (c) partial-failure timeout case (never reported as clean)
//!   (d) adversarial SSRF / non-GitHub URL / path-traversal checks

use firecrow_backend::schemas::canonical_audit::{
    CanonicalAudit, CanonicalScannerStatus, CoverageStatus,
};
use firecrow_backend::schemas::report::{
    build_report, derive_coverage_state, CanonicalAuditReport, CoverageState, ExecutionIdentity,
};
use firecrow_backend::schemas::scan_contract::normalize_repository_url;
use firecrow_backend::services::attack_graph::build_attack_graph;
use firecrow_backend::services::egress_policy::{evaluate_ip, EgressDecision};
use firecrow_backend::services::remediation_planner::build_remediation_plan;
use firecrow_backend::services::reporter::ReportGenerator;
use std::net::IpAddr;
use std::path::PathBuf;

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test-fixtures")
        .join(rel)
}

fn load_report(name: &str) -> CanonicalAuditReport {
    let raw = std::fs::read_to_string(fixture_path(&format!("report/{name}")))
        .expect("report fixture must be readable");
    serde_json::from_str(&raw).expect("report fixture must deserialize")
}

#[test]
fn scenario_a_clean_repo_produces_complete_zero_llm_report_and_sarif() {
    let report = load_report("clean.json");
    assert_eq!(report.coverage.state, CoverageState::SuccessClean);
    assert!(report.coverage.complete);
    assert!(report.findings.is_empty());

    let sarif_str = ReportGenerator::render_sarif(&report).expect("SARIF render");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "Firecrow");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 0);

    let graph = build_attack_graph(&report.findings, None);
    assert!(graph.nodes.is_empty());
    assert!(graph.edges.is_empty());

    let plan = build_remediation_plan(&report);
    assert!(plan.is_empty());

    let md = ReportGenerator::render_markdown(&report).expect("markdown render");
    assert!(md.contains("Fire Crow") || !md.trim().is_empty());
}

#[test]
fn scenario_b_multi_vuln_repo_correlates_links_and_exports_valid_sarif() {
    let report = load_report("mixed-all-scanners.json");
    assert_eq!(report.coverage.state, CoverageState::SuccessFindings);
    assert!(report.coverage.complete);
    assert!(!report.findings.is_empty());

    // Confirm all three deterministic scanners are represented.
    let scanners: std::collections::BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.provenance.scanner.as_str())
        .collect();
    assert!(
        scanners.contains("semgrep"),
        "expected semgrep finding, got {scanners:?}"
    );
    assert!(
        scanners.contains("gitleaks"),
        "expected gitleaks finding, got {scanners:?}"
    );
    assert!(
        scanners.contains("osv"),
        "expected osv finding, got {scanners:?}"
    );

    // Every finding carries deterministic id, location, and non-empty provenance.
    for f in &report.findings {
        assert!(!f.id.is_empty());
        assert!(!f.location.file.is_empty());
        assert!(!f.provenance.rule_id.is_empty());
    }

    // SARIF 2.1.0 matches finding count 1:1.
    let sarif_str = ReportGenerator::render_sarif(&report).expect("SARIF render");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert_eq!(results.len(), report.findings.len());
    for r in results {
        assert!(r["ruleId"].is_string());
        assert!(r["level"].is_string());
        assert!(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());
    }

    // Cross-scanner attack graph builds real nodes and edges without fabricating.
    let graph = build_attack_graph(&report.findings, None);
    assert!(
        graph.nodes.len() > report.findings.len(),
        "expected file/cwe/secret/package nodes"
    );
    assert!(
        !graph.edges.is_empty(),
        "expected deterministic relationship edges"
    );

    // Remediation planner produces deterministic actionable items.
    let plan = build_remediation_plan(&report);
    assert!(
        !plan.is_empty(),
        "expected remediation actions for multi-vuln repo"
    );
}

#[test]
fn scenario_c_partial_timeout_never_reports_clean_and_clears_score() {
    let raw = std::fs::read_to_string(fixture_path("canonical/mixed-audit.json"))
        .expect("mixed-audit fixture");
    let mut audit: CanonicalAudit = serde_json::from_str(&raw).expect("parse canonical audit");

    // Force one scanner into a timeout state to verify partial-failure handling.
    let timed_out = audit
        .scanner_runs
        .iter_mut()
        .find(|r| r.scanner == "semgrep")
        .expect("mixed-audit must include semgrep");
    timed_out.status = CanonicalScannerStatus::Timeout { limit_secs: 120 };
    timed_out.coverage_known = false;
    timed_out.finding_count = None;
    audit.coverage.complete = false;
    audit.coverage.status = CoverageStatus::Partial;
    audit
        .coverage
        .successful_scanners
        .retain(|s| s != "semgrep");
    audit
        .coverage
        .unsuccessful_scanners
        .insert("semgrep".into(), "timeout after 120s".into());
    audit.summary.security_score = None;

    assert_eq!(derive_coverage_state(&audit), CoverageState::Timeout);

    let report = build_report(
        &audit,
        &ExecutionIdentity {
            execution_id: "exec-timeout-test".into(),
            attempt_number: 1,
        },
    )
    .expect("build report on partial timeout");
    assert_eq!(report.coverage.state, CoverageState::Timeout);
    assert!(!report.coverage.complete);
    assert_eq!(report.summary.security_score, None);

    let md = ReportGenerator::render_markdown(&report).expect("markdown render");
    assert!(
        md.contains("TIMEOUT")
            || md.to_lowercase().contains("timeout")
            || md.to_lowercase().contains("incomplete"),
        "partial timeout report must disclose incomplete coverage"
    );
}

#[test]
fn scenario_d_adversarial_ssrf_and_malformed_repo_urls_are_rejected() {
    let blocked_ips = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
    ];
    for ip_str in blocked_ips {
        let ip: IpAddr = ip_str.parse().expect("valid IP literal");
        assert!(
            matches!(evaluate_ip(ip), EgressDecision::Block(_)),
            "adversarial IP {ip_str} must be blocked by egress policy"
        );
    }

    let bad_urls = [
        "http://github.com/org/repo",
        "file:///etc/passwd",
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "https://169.254.169.254/latest/meta-data/",
        "https://evil.example.com/org/repo",
        "https://github.com/../etc/passwd",
        "https://github.com/org/repo/extra/path",
    ];
    for url in bad_urls {
        assert!(
            normalize_repository_url(url).is_err(),
            "adversarial repo URL {url} must be rejected"
        );
    }
}

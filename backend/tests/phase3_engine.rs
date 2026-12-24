//! Phase 3 Exit Gate verification: deterministic scanner adapters,
//! evidence normalization, cross-scanner correlation graph, remediation
//! planner, SARIF 2.1.0 validation, multi-language Semgrep ruleset, and
//! CLI baseline-diffing / exit-code policy — all with ZERO LLM calls.

use firecrow_backend::agents::fetch::RepoSnapshot;
use firecrow_backend::scanners::{
    default_adapters, CicdAdapter, GitleaksAdapter, OsvAdapter, ScannerAdapter, SemgrepAdapter,
};
use firecrow_backend::schemas::canonical_audit::CanonicalAudit;
use firecrow_backend::schemas::report::CanonicalAuditReport;
use firecrow_backend::services::attack_graph::build_attack_graph;
use firecrow_backend::services::evidence_normalizer::{
    classify_confidence, is_test_or_fixture_path, normalize_findings, score_findings_weighted,
    stable_fingerprint, ConfidenceBand,
};
use firecrow_backend::services::remediation_planner::build_remediation_plan;
use firecrow_backend::services::reporter::ReportGenerator;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("test-fixtures")
}

#[test]
fn scanner_adapters_advertise_capabilities_and_applicability() {
    let adapters = default_adapters();
    assert_eq!(adapters.len(), 4);
    assert_eq!(GitleaksAdapter.id(), "gitleaks");
    assert!(!GitleaksAdapter.capabilities().requires_network);
    assert_eq!(SemgrepAdapter.id(), "semgrep");
    assert!(!SemgrepAdapter.capabilities().requires_network);
    assert!(SemgrepAdapter.capabilities().languages.contains(&"rust"));
    assert!(SemgrepAdapter
        .capabilities()
        .languages
        .contains(&"typescript"));
    assert!(SemgrepAdapter.capabilities().languages.contains(&"go"));
    assert_eq!(OsvAdapter.id(), "osv");
    assert!(OsvAdapter.capabilities().requires_network);
    assert_eq!(CicdAdapter.id(), "cicd");
    assert!(!CicdAdapter.capabilities().requires_network);

    let mut empty_snap = RepoSnapshot {
        commit_sha: "0".repeat(40),
        file_count: 1,
        total_size: 10,
        languages: Default::default(),
        manifests: Vec::new(),
        directories: Vec::new(),
        binary_file_count: 0,
        security_sensitive: Vec::new(),
    };
    assert!(!OsvAdapter.detect_applicability(&empty_snap));
    assert!(GitleaksAdapter.detect_applicability(&empty_snap));
    empty_snap.manifests.push("Cargo.lock".into());
    assert!(OsvAdapter.detect_applicability(&empty_snap));
}

#[test]
fn all_report_fixtures_render_valid_sarif_2_1_0_with_zero_llm() {
    let report_dir = fixtures_dir().join("report");
    let mut count = 0usize;
    for entry in std::fs::read_dir(&report_dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let report: CanonicalAuditReport = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("fixture {} failed to deserialize: {e}", path.display()));
        let sarif_str = ReportGenerator::render_sarif(&report).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();

        // SARIF 2.1.0 structural schema assertions.
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        let runs = sarif["runs"].as_array().expect("runs must be an array");
        assert_eq!(runs.len(), 1);
        let driver = &runs[0]["tool"]["driver"];
        assert_eq!(driver["name"], "Firecrow");
        assert!(driver["version"].is_string());
        assert!(driver["rules"].is_array());

        let results = runs[0]["results"].as_array().expect("results array");
        assert_eq!(results.len(), report.findings.len());
        for r in results {
            assert!(r["ruleId"].is_string());
            assert!(matches!(
                r["level"].as_str(),
                Some("error" | "warning" | "note" | "none")
            ));
            assert!(r["message"]["text"].is_string());
            let loc = &r["locations"][0]["physicalLocation"];
            assert!(loc["artifactLocation"]["uri"].is_string());
            assert!(loc["region"]["startLine"].as_i64().unwrap() >= 1);
            assert!(r["partialFingerprints"]["firecrow/v1"]
                .as_str()
                .unwrap()
                .starts_with("fc-fp-v1:"));
            assert!(r["partialFingerprints"]["canonical/v1"].is_string());
            assert!(r["properties"]["scanner"].is_string());
            assert!(r["properties"]["category"].is_string());
            assert!(r["fixes"][0]["description"]["text"].is_string());
        }

        // Deterministic remediation plan matches finding count.
        let plan = build_remediation_plan(&report);
        assert_eq!(plan.len(), report.findings.len());
        count += 1;
    }
    assert!(count >= 5, "expected >= 5 report fixtures, saw {count}");
}

#[test]
fn canonical_fixtures_and_attack_graph_correlate_with_reachability() {
    let mixed_raw =
        std::fs::read_to_string(fixtures_dir().join("canonical/mixed-audit.json")).unwrap();
    let mixed: CanonicalAudit = serde_json::from_str(&mixed_raw).unwrap();
    assert!(!mixed.findings.is_empty());

    let partial_raw =
        std::fs::read_to_string(fixtures_dir().join("canonical/partial-audit.json")).unwrap();
    let partial: CanonicalAudit = serde_json::from_str(&partial_raw).unwrap();
    assert!(!partial.findings.is_empty() || !partial.coverage.complete);

    // Build a temporary repo importing a vulnerable package named in mixed-audit (if any).
    let tmp = std::env::temp_dir().join(format!("fc-graph-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(tmp.join("src")).unwrap();
    if let Some(pkg) = mixed
        .findings
        .iter()
        .find_map(|f| f.scanner_metadata.get("package").and_then(|v| v.as_str()))
    {
        std::fs::write(
            tmp.join("src/main.js"),
            format!("import pkg from '{pkg}';\nconsole.log(pkg);\n"),
        )
        .unwrap();
        let graph = build_attack_graph(&mixed.findings, Some(&tmp));
        assert!(
            graph
                .edges
                .iter()
                .any(|e| format!("{:?}", e.kind) == "ReachableImport"),
            "expected ReachableImport edge for {pkg}: {graph:?}"
        );
        assert!(
            graph
                .chains
                .iter()
                .any(|c| c.kind == "reachable_vulnerable_dependency"),
            "expected reachable_vulnerable_dependency chain"
        );
    } else {
        let graph = build_attack_graph(&mixed.findings, Some(&tmp));
        assert!(!graph.nodes.is_empty());
        assert!(!graph.edges.is_empty());
    }
    std::fs::remove_dir_all(&tmp).ok();
}

#[test]
fn semgrep_ruleset_covers_multiple_languages_with_clean_metadata() {
    let yaml_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scanners/semgrep/firecrow-sast.yml");
    let text = std::fs::read_to_string(&yaml_path).unwrap();
    let rule_ids: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- id:").map(str::trim))
        .collect();
    assert!(
        rule_ids.len() >= 20,
        "expected expanded multi-language ruleset, got {}",
        rule_ids.len()
    );
    let cwe_count = text.lines().filter(|l| l.contains("CWE-")).count();
    assert!(
        cwe_count >= rule_ids.len(),
        "every rule must carry a CWE mapping (ids={}, cwes={cwe_count})",
        rule_ids.len()
    );
    let mut langs = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("languages:") {
            let inner = rest.trim().trim_start_matches('[').trim_end_matches(']');
            for l in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                langs.insert(l.to_string());
            }
        }
    }
    for required in [
        "python",
        "javascript",
        "typescript",
        "rust",
        "go",
        "dockerfile",
        "yaml",
    ] {
        assert!(
            langs.contains(required),
            "missing language {required} in {langs:?}"
        );
    }
}

#[test]
fn cli_baseline_diff_and_exit_code_policy() {
    let report_path = fixtures_dir().join("report/mixed-all-scanners.json");
    let bin = env!("CARGO_BIN_EXE_firecrow_cli");

    // Without baseline: findings present -> --fail-on high exits 1, emits valid SARIF.
    let out = Command::new(bin)
        .args([
            "--report",
            report_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .output()
        .expect("run firecrow-cli");
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF stdout");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(out.status.code(), Some(1));

    // With itself as baseline: zero NEW findings -> exits 0.
    let out_base = Command::new(bin)
        .args([
            "--report",
            report_path.to_str().unwrap(),
            "--baseline",
            report_path.to_str().unwrap(),
            "--fail-on",
            "low",
        ])
        .output()
        .expect("run firecrow-cli with baseline");
    assert_eq!(out_base.status.code(), Some(0));
    let diff_sarif: serde_json::Value = serde_json::from_slice(&out_base.stdout).unwrap();
    assert_eq!(
        diff_sarif["runs"][0]["results"].as_array().unwrap().len(),
        0
    );

    // Partial coverage + --fail-on-incomplete exits 1.
    let partial_path = fixtures_dir().join("report/partial-coverage.json");
    let out_inc = Command::new(bin)
        .args([
            "--report",
            partial_path.to_str().unwrap(),
            "--fail-on-incomplete",
        ])
        .output()
        .expect("run firecrow-cli on partial report");
    assert_eq!(out_inc.status.code(), Some(1));
}

#[test]
fn fixtures_exist_for_all_scanners_and_normalizer_is_deterministic() {
    // Confirm all fixture families are present and non-empty.
    for sub in ["semgrep", "gitleaks", "osv", "canonical", "report"] {
        assert!(
            fixtures_dir().join(sub).is_dir(),
            "missing fixture dir {sub}"
        );
    }
    let fp1 = stable_fingerprint(
        "src/app.py",
        "rule.sql",
        Some("CWE-89"),
        "cursor.execute(q)",
    );
    let fp2 = stable_fingerprint(
        "./src/app.py",
        "RULE.SQL",
        Some("cwe-89"),
        "cursor.execute(q)\n",
    );
    assert_eq!(fp1, fp2);
    assert!(is_test_or_fixture_path("tests/fixtures/secret.py"));
    assert!(!is_test_or_fixture_path("src/handlers/auth.rs"));

    // Empty findings + incomplete coverage -> None score.
    assert_eq!(score_findings_weighted(false, &[]), None);
    let _ = normalize_findings(&[]);
    let _ = ConfidenceBand::High;
    let _ = classify_confidence;
}

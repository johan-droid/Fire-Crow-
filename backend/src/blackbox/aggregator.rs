//! Black Box 1.0 — Result Normalizer & Finding Aggregator.
//!
//! Centralizes cross-scanner deduplication, diff-scope filtering, deterministic
//! reachability enrichment, coverage computation, and canonical validation so
//! every execution produces identical, deduplicated, provenance-preserving
//! findings.

use crate::orchestrator::canonical_audit::{self, NormalizedPersisted};
use crate::scanners::{ScanInput, ScannerResult};
use crate::schemas::audit_state::Finding;
use crate::schemas::canonical_audit::CoverageStatus;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Normalize a repo-relative file path for deterministic diff-scope matching.
pub fn normalize_scope_path(path: &str) -> String {
    let path = path.trim().replace('\\', "/");
    path.strip_prefix("./").unwrap_or(&path).to_string()
}

/// True when `finding.file_path` falls inside the supplied PR changed-file set.
pub fn finding_in_changed_scope(finding: &Finding, changed_files: &BTreeSet<String>) -> bool {
    let Some(path) = finding.file_path.as_deref() else {
        return false;
    };
    changed_files.contains(&normalize_scope_path(path))
}

/// Deterministic cross-scanner deduplication preserving full provenance.
///
/// Groups overlapping detections across complementary engines without merging
/// distinct issues solely by title:
/// - Secrets: `(file_path, line_number, "secret")` (`gitleaks` > `trivy` > `native`)
/// - Dependency CVEs: `(package, installed_version, vuln_id)` (`osv` > `trivy`)
/// - SAST: `(file_path, line_number, cwe_id)` (`semgrep` > `native`)
///
/// Records all detecting tools in `metadata_json.corroborated_by` so scoring
/// never double-counts duplicates.
pub fn deduplicate_cross_scanner_findings(findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    fn authority(scanner: &str) -> u8 {
        match scanner {
            "gitleaks" | "osv" | "semgrep" => 3,
            "trivy" | "cicd" => 2,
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

/// Deterministic Tree-sitter dependency reachability enrichment for OSV
/// findings, preserving raw CVSS/severity while attaching reachability class,
/// import/call-site evidence, and reachability-weighted effective risk.
pub fn annotate_reachability(findings: &mut [Finding], source_dir: &Path) {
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

/// Consolidated output of Black Box 1.0 aggregation + normalization.
pub struct AggregationOutput {
    pub prepared: NormalizedPersisted,
    pub coverage_status: CoverageStatus,
    pub coverage_complete: bool,
    pub coverage_detail: Option<String>,
    pub coverage_limitations: Vec<String>,
    pub successful_scanners: Vec<String>,
    pub unsuccessful_scanners: std::collections::BTreeMap<String, String>,
    pub cross_scanner_duplicates_merged: usize,
}

/// Ensure every registered scanner has a terminal result, aggregate all usable
/// findings, deduplicate across scanners, apply optional diff scope, enrich
/// OSV reachability, and run canonical evidence validation.
pub fn aggregate_and_normalize(
    results: &mut Vec<ScannerResult>,
    expected_scanners: &[&str],
    input: &ScanInput,
    source_dir: &Path,
    changed_scope: Option<&BTreeSet<String>>,
) -> AggregationOutput {
    canonical_audit::ensure_expected_scanner_results(results, expected_scanners, input);

    let refs: Vec<&ScannerResult> = results.iter().collect();
    let (raw_findings, coverage, mut coverage_detail) =
        canonical_audit::aggregate_scan_results(&refs);
    let (mut findings, cross_scanner_duplicates_merged) =
        deduplicate_cross_scanner_findings(raw_findings);

    if let Some(changed_files) = changed_scope {
        findings.retain(|finding| finding_in_changed_scope(finding, changed_files));
    }

    annotate_reachability(&mut findings, source_dir);

    let mut coverage_complete = coverage.complete;
    let mut coverage_limitations = coverage.limitations.clone();
    let prepared = canonical_audit::normalize_findings_for_persist(findings);
    if !prepared.invalid.is_empty() {
        coverage_complete = false;
        let msg = format!(
            "{} finding(s) failed canonical evidence validation",
            prepared.invalid.len()
        );
        coverage_detail = Some(msg.clone());
        coverage_limitations.push(msg);
        coverage_limitations.sort();
        coverage_limitations.dedup();
    }

    AggregationOutput {
        prepared,
        coverage_status: coverage.status,
        coverage_complete,
        coverage_detail,
        coverage_limitations,
        successful_scanners: coverage.successful_scanners,
        unsuccessful_scanners: coverage.unsuccessful_scanners,
        cross_scanner_duplicates_merged,
    }
}

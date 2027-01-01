//! End-to-end zero-server scan engine orchestrating scanners, policy, baselines,
//! deterministic deduplication, attack graph construction, and remediation.

use crate::analysis::{annotate_osv_reachability, index_repository, parse_manifest_scopes};
use crate::attack_graph::build_attack_graph;
use crate::baseline::diff_against_baseline;
use crate::cicd::CicdScanner;
use crate::policy::Policy;
use crate::remediation::build_remediation_plan;
use crate::scanners::{
    BuiltinSastScanner, GitleaksScanner, OsvScanner, ScannerAdapter, SemgrepScanner,
};
use crate::types::{
    CoverageSummary, Finding, ScanReport, ScannerRunSummary, ScannerStatus, Severity,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub baseline: Option<BTreeSet<String>>,
    pub fail_on_override: Option<Severity>,
    pub changed_files: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub struct ScanExecution {
    pub report: ScanReport,
    pub breached: bool,
    pub breach_count: usize,
    pub all_active_findings: Vec<Finding>,
}

pub fn scan_directory(root: &Path, policy: &Policy, opts: &ScanOptions) -> ScanExecution {
    let mut adapters: Vec<Box<dyn ScannerAdapter>> = Vec::new();
    let mut skipped_runs: Vec<ScannerRunSummary> = Vec::new();

    if policy.scanners.builtin_sast {
        adapters.push(Box::new(BuiltinSastScanner));
    } else {
        skipped_runs.push(ScannerRunSummary {
            scanner: "builtin_sast".into(),
            status: ScannerStatus::Skipped,
            finding_count: 0,
            detail: Some("disabled by policy".into()),
        });
    }
    if policy.scanners.gitleaks {
        adapters.push(Box::new(GitleaksScanner));
    } else {
        skipped_runs.push(ScannerRunSummary {
            scanner: "gitleaks".into(),
            status: ScannerStatus::Skipped,
            finding_count: 0,
            detail: Some("disabled by policy".into()),
        });
    }
    if policy.scanners.semgrep {
        adapters.push(Box::new(SemgrepScanner));
    } else {
        skipped_runs.push(ScannerRunSummary {
            scanner: "semgrep".into(),
            status: ScannerStatus::Skipped,
            finding_count: 0,
            detail: Some("disabled by policy".into()),
        });
    }
    if policy.scanners.osv {
        adapters.push(Box::new(OsvScanner));
    } else {
        skipped_runs.push(ScannerRunSummary {
            scanner: "osv".into(),
            status: ScannerStatus::Skipped,
            finding_count: 0,
            detail: Some("disabled by policy".into()),
        });
    }
    if policy.scanners.cicd {
        adapters.push(Box::new(CicdScanner));
    } else {
        skipped_runs.push(ScannerRunSummary {
            scanner: "cicd".into(),
            status: ScannerStatus::Skipped,
            finding_count: 0,
            detail: Some("disabled by policy".into()),
        });
    }

    let mut scanner_runs = skipped_runs;
    let mut limitations = Vec::new();
    let mut complete = true;
    let mut dedup: BTreeMap<String, Finding> = BTreeMap::new();

    for adapter in adapters {
        let out = adapter.scan(root, policy);
        record_scanner_coverage(&out.summary, &mut complete, &mut limitations);
        scanner_runs.push(out.summary);
        for f in out.findings {
            if let Some(ref changed) = opts.changed_files {
                let norm = f.file_path.replace('\\', "/");
                if !changed.contains(&norm)
                    && !changed
                        .iter()
                        .any(|c| norm.ends_with(c) || c.ends_with(&norm))
                {
                    continue;
                }
            }
            dedup.entry(f.fingerprint.clone()).or_insert(f);
        }
    }

    let mut findings: Vec<Finding> = dedup.into_values().collect();

    // Deterministic Tree-sitter dependency reachability enrichment for every
    // dependency finding, preserving raw severity/CVSS.
    if findings.iter().any(|f| f.scanner == "osv") {
        let index = index_repository(root, policy);
        let scopes = parse_manifest_scopes(root);
        annotate_osv_reachability(&mut findings, &index, &scopes);
    }

    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    // Apply policy suppressions (expired ones warn & remain active).
    let today = Utc::now().date_naive();
    let policy_outcome = policy.evaluate(findings, today, opts.fail_on_override);
    let suppressed_count = policy_outcome.suppressed_findings.len();
    let all_active_findings = policy_outcome.active_findings;

    // Apply baseline diffing if provided.
    let (effective_findings, baseline_count) = if let Some(ref baseline) = opts.baseline {
        let diff = diff_against_baseline(all_active_findings.clone(), baseline);
        (diff.new_findings, diff.baseline_count)
    } else {
        (all_active_findings.clone(), 0)
    };

    // Re-evaluate threshold strictly on *new/effective* findings.
    let threshold = opts
        .fail_on_override
        .or_else(|| policy.fail_on.as_deref().and_then(Severity::parse));
    let breach_count = match threshold {
        Some(th) => effective_findings
            .iter()
            .filter(|f| f.severity.rank() >= th.rank())
            .count(),
        None => 0,
    };

    let attack_graph = build_attack_graph(&effective_findings);
    let remediation = build_remediation_plan(&effective_findings);

    let report = ScanReport {
        schema_version: 1,
        tool_version: crate::CORE_VERSION.into(),
        target: root.display().to_string(),
        coverage: CoverageSummary {
            complete,
            scanner_runs,
            limitations,
        },
        findings: effective_findings,
        suppressed_count,
        baseline_count,
        warnings: policy_outcome.warnings,
        attack_graph,
        remediation,
    };

    ScanExecution {
        report,
        breached: breach_count > 0,
        breach_count,
        all_active_findings,
    }
}

fn record_scanner_coverage(
    summary: &ScannerRunSummary,
    complete: &mut bool,
    limitations: &mut Vec<String>,
) {
    if matches!(
        summary.status,
        ScannerStatus::Failed | ScannerStatus::Unavailable
    ) {
        *complete = false;
        if let Some(ref d) = summary.detail {
            limitations.push(format!("{}: {d}", summary.scanner));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_scanner_marks_coverage_incomplete() {
        let mut complete = true;
        let mut limitations = Vec::new();
        let summary = ScannerRunSummary {
            scanner: "gitleaks".into(),
            status: ScannerStatus::Unavailable,
            finding_count: 0,
            detail: Some("gitleaks binary not found on PATH".into()),
        };
        record_scanner_coverage(&summary, &mut complete, &mut limitations);
        assert!(
            !complete,
            "Unavailable scanner must mark coverage.complete = false"
        );
        assert_eq!(limitations.len(), 1);
    }
}

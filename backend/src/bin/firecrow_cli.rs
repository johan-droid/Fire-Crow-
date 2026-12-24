//! Deterministic CLI / CI-mode entrypoint for Firecrow.
//!
//! Zero LLM calls. Evaluates a [`CanonicalAuditReport`] JSON document, emits
//! SARIF 2.1.0 / JSON / remediation plan, supports baseline fingerprint diffing,
//! and returns deterministic CI exit codes:
//!   - `0`: policy passed (no new findings at/above threshold)
//!   - `1`: policy failed (new findings breached `--fail-on`, or incomplete coverage)
//!   - `2`: invalid arguments or unreadable/malformed input

use firecrow_backend::schemas::report::CanonicalAuditReport;
use firecrow_backend::services::evidence_normalizer::stable_fingerprint;
use firecrow_backend::services::remediation_planner::build_remediation_plan;
use firecrow_backend::services::reporter::ReportGenerator;
use std::collections::BTreeSet;
use std::process::ExitCode;

fn severity_rank(s: &str) -> Option<u8> {
    match s.to_lowercase().as_str() {
        "critical" => Some(4),
        "high" => Some(3),
        "medium" => Some(2),
        "low" => Some(1),
        _ => None,
    }
}

fn load_baseline_fingerprints(path: &str) -> Result<BTreeSet<String>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read baseline {path}: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse baseline JSON {path}: {e}"))?;
    let mut fps = BTreeSet::new();

    // Accept either a CanonicalAuditReport JSON or a SARIF 2.1.0 JSON baseline.
    if let Some(runs) = val.get("runs").and_then(|v| v.as_array()) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(|v| v.as_array()) {
                for r in results {
                    if let Some(fp) = r
                        .get("partialFingerprints")
                        .and_then(|p| p.get("firecrow/v1"))
                        .and_then(|v| v.as_str())
                    {
                        fps.insert(fp.to_string());
                    }
                    if let Some(fp) = r
                        .get("partialFingerprints")
                        .and_then(|p| p.get("canonical/v1"))
                        .and_then(|v| v.as_str())
                    {
                        fps.insert(fp.to_string());
                    }
                }
            }
        }
    } else if let Some(findings) = val.get("findings").and_then(|v| v.as_array()) {
        for f in findings {
            if let Some(cid) = f.get("id").and_then(|v| v.as_str()) {
                fps.insert(cid.to_string());
            }
            if let (Some(file), Some(rule), Some(ev)) = (
                f.get("location")
                    .and_then(|l| l.get("file"))
                    .and_then(|v| v.as_str()),
                f.get("provenance")
                    .and_then(|p| p.get("rule_id"))
                    .and_then(|v| v.as_str()),
                f.get("evidence").and_then(|v| v.as_str()),
            ) {
                let cwe = f.get("cwe_id").and_then(|v| v.as_str());
                fps.insert(stable_fingerprint(file, rule, cwe, ev));
            }
        }
    } else {
        return Err("baseline JSON must be a CanonicalAuditReport or SARIF 2.1.0 document".into());
    }
    Ok(fps)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut report_path: Option<String> = None;
    let mut format = "sarif".to_string();
    let mut baseline_path: Option<String> = None;
    let mut fail_on: Option<String> = None;
    let mut fail_on_incomplete = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--report" => {
                i += 1;
                report_path = args.get(i).cloned();
            }
            "--format" => {
                i += 1;
                if let Some(f) = args.get(i) {
                    format = f.to_lowercase();
                }
            }
            "--baseline" => {
                i += 1;
                baseline_path = args.get(i).cloned();
            }
            "--fail-on" => {
                i += 1;
                fail_on = args.get(i).cloned();
            }
            "--fail-on-incomplete" => fail_on_incomplete = true,
            "--help" | "-h" => {
                eprintln!(
                    "Usage: firecrow-cli --report <report.json> [--format sarif|json|remediation] \
                     [--baseline <baseline.json|sarif>] [--fail-on critical|high|medium|low] \
                     [--fail-on-incomplete]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown flag: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(path) = report_path else {
        eprintln!("error: --report <path> is required");
        return ExitCode::from(2);
    };

    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed reading {path}: {e}");
            return ExitCode::from(2);
        }
    };

    let mut report: CanonicalAuditReport = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: malformed CanonicalAuditReport JSON: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(ref bpath) = baseline_path {
        let baseline = match load_baseline_fingerprints(bpath) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        report.findings.retain(|f| {
            let fp = stable_fingerprint(
                &f.location.file,
                &f.provenance.rule_id,
                f.cwe_id.as_deref(),
                &f.evidence,
            );
            !baseline.contains(&fp) && !baseline.contains(&f.id)
        });
        report.summary.finding_count = report.findings.len();
    }

    let output = match format.as_str() {
        "sarif" => ReportGenerator::render_sarif(&report),
        "json" => ReportGenerator::render_json(&report),
        "remediation" => serde_json::to_string_pretty(&build_remediation_plan(&report))
            .map_err(|e| firecrow_backend::error::AppError::Internal(e.to_string())),
        other => {
            eprintln!("error: unsupported --format '{other}' (use sarif|json|remediation)");
            return ExitCode::from(2);
        }
    };

    match output {
        Ok(text) => println!("{text}"),
        Err(e) => {
            eprintln!("error: render failed: {e}");
            return ExitCode::from(2);
        }
    }

    if fail_on_incomplete && !report.coverage.complete {
        eprintln!(
            "policy failure: scan coverage is incomplete ({})",
            report.coverage.state.as_str()
        );
        return ExitCode::from(1);
    }

    if let Some(threshold_str) = fail_on {
        let Some(threshold) = severity_rank(&threshold_str) else {
            eprintln!("error: invalid --fail-on value '{threshold_str}'");
            return ExitCode::from(2);
        };
        let breaches = report
            .findings
            .iter()
            .filter(|f| severity_rank(f.severity.as_str()).unwrap_or(0) >= threshold)
            .count();
        if breaches > 0 {
            eprintln!(
                "policy failure: {breaches} finding(s) at or above severity '{threshold_str}'"
            );
            return ExitCode::from(1);
        }
    }

    ExitCode::SUCCESS
}

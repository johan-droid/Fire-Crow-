//! Deterministic baseline serialization and diffing by finding fingerprint.

use crate::fingerprint::stable_fingerprint;
use crate::types::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub const BASELINE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub schema_version: u32,
    pub tool_version: String,
    pub fingerprints: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BaselineDiff {
    pub new_findings: Vec<Finding>,
    pub baseline_findings: Vec<Finding>,
    pub baseline_count: usize,
}

impl BaselineFile {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut set = BTreeSet::new();
        for f in findings {
            set.insert(f.fingerprint.clone());
        }
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            tool_version: crate::CORE_VERSION.to_string(),
            fingerprints: set.into_iter().collect(),
        }
    }

    pub fn write_to_path(&self, path: &Path) -> Result<(), String> {
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("serialize baseline: {e}"))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create baseline dir {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(path, format!("{json}\n"))
            .map_err(|e| format!("write baseline {}: {e}", path.display()))
    }
}

/// Load fingerprints from a Firecrow baseline JSON, SARIF 2.1.0 JSON, or
/// CanonicalAuditReport JSON.
pub fn load_baseline_fingerprints(path: &Path) -> Result<BTreeSet<String>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("read baseline {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse baseline JSON {}: {e}", path.display()))?;
    let mut fps = BTreeSet::new();

    if let Some(list) = val.get("fingerprints").and_then(|v| v.as_array()) {
        for item in list {
            if let Some(fp) = item.as_str() {
                fps.insert(fp.to_string());
            }
        }
    } else if let Some(runs) = val.get("runs").and_then(|v| v.as_array()) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(|v| v.as_array()) {
                for r in results {
                    for key in ["firecrow/v1", "canonical/v1"] {
                        if let Some(fp) = r
                            .get("partialFingerprints")
                            .and_then(|p| p.get(key))
                            .and_then(|v| v.as_str())
                        {
                            fps.insert(fp.to_string());
                        }
                    }
                }
            }
        }
    } else if let Some(findings) = val.get("findings").and_then(|v| v.as_array()) {
        for f in findings {
            if let Some(fp) = f.get("fingerprint").and_then(|v| v.as_str()) {
                fps.insert(fp.to_string());
            }
            if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
                fps.insert(id.to_string());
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
        return Err(
            "baseline JSON must contain 'fingerprints', SARIF 'runs', or 'findings'".into(),
        );
    }

    Ok(fps)
}

/// Partition findings into new vs baseline-matched using exact fingerprints.
pub fn diff_against_baseline(findings: Vec<Finding>, baseline: &BTreeSet<String>) -> BaselineDiff {
    let mut new_findings = Vec::new();
    let mut baseline_findings = Vec::new();
    for f in findings {
        if baseline.contains(&f.fingerprint) {
            baseline_findings.push(f);
        } else {
            new_findings.push(f);
        }
    }
    let baseline_count = baseline_findings.len();
    BaselineDiff {
        new_findings,
        baseline_findings,
        baseline_count,
    }
}

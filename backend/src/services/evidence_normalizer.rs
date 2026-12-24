//! Deterministic evidence normalization, stable cross-commit fingerprinting,
//! severity weighting, and evidence-backed confidence calibration.
//!
//! Zero LLM calls. Every score, fingerprint, and confidence band derives
//! solely from deterministic fields emitted by verified scanners.

use crate::models::Severity;
use crate::schemas::audit_state::Finding;
use serde::{Deserialize, Serialize};

/// Calibrated confidence level grounded in concrete evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfidenceBand {
    High,
    Medium,
    Low,
}

impl ConfidenceBand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Normalized finding evidence record with commit-stable fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvidence {
    pub id: String,
    pub fingerprint: String,
    pub scanner: String,
    pub rule_id: String,
    pub cwe_id: Option<String>,
    pub category: String,
    pub severity: Severity,
    pub severity_weight: f64,
    pub confidence: ConfidenceBand,
    pub confidence_reason: String,
    pub file_path: String,
    pub is_test_or_fixture: bool,
    pub evidence_snippet: String,
}

/// Compute a deterministic, line-shift-stable SHA-256 fingerprint via `firecrow-core`
/// so CLI and server always produce byte-identical fingerprints.
pub use firecrow_core::fingerprint::{
    has_known_secret_prefix, is_test_or_fixture_path, normalized_context_hash, shannon_entropy,
    stable_fingerprint,
};

/// Deterministic severity weight rubric used by scoring and prioritization.
///
/// Replaces the flat `1.5` per-finding deduction so low-severity hints cannot
/// crush a repository's score to `0.0 / critical`.
pub fn severity_weight(severity: &Severity) -> f64 {
    match severity {
        Severity::Critical => 3.0,
        Severity::High => 1.8,
        Severity::Medium => 0.6,
        Severity::Low => 0.2,
        Severity::Info => 0.05,
        Severity::Unknown => 0.5,
    }
}

/// Deterministic, severity- and confidence-weighted repository score (`0.0..=9.0`).
/// Returns `None` when analysis coverage is incomplete (`failure != clean`).
pub fn score_findings_weighted(coverage_complete: bool, findings: &[Finding]) -> Option<f64> {
    if !coverage_complete {
        return None;
    }
    let penalty: f64 = findings
        .iter()
        .map(|f| {
            let base = severity_weight(&f.severity);
            let conf_mult = match f
                .confidence
                .as_deref()
                .unwrap_or("medium")
                .to_lowercase()
                .as_str()
            {
                "high" => 1.0,
                "medium" => 0.75,
                "low" => 0.4,
                _ => 0.75,
            };
            let path_mult = if is_test_or_fixture_path(f.file_path.as_deref().unwrap_or("")) {
                0.5
            } else {
                1.0
            };
            base * conf_mult * path_mult
        })
        .sum();
    // Never return 10.0 ("proven secure") — zero findings caps at 9.0.
    Some(((10.0 - penalty) * 10.0).round() / 10.0).map(|s| s.clamp(0.0, 9.0))
}

/// Calibrate finding confidence from concrete evidence fields.
pub fn classify_confidence(finding: &Finding) -> (ConfidenceBand, String) {
    let file_path = finding.file_path.as_deref().unwrap_or("");
    let in_test = is_test_or_fixture_path(file_path);
    let mode = finding.scanner_mode.as_deref().unwrap_or("");
    let meta: serde_json::Value = finding
        .metadata_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    if mode == "secret" {
        let evidence = finding.evidence.as_deref().unwrap_or("");
        let rule = meta["rule_id"]
            .as_str()
            .unwrap_or(&finding.title)
            .to_lowercase();
        let high_prefix = has_known_secret_prefix(evidence)
            || rule.contains("aws")
            || rule.contains("github")
            || rule.contains("stripe")
            || rule.contains("private-key");
        if in_test {
            return (
                ConfidenceBand::Low,
                "secret candidate located inside test/fixture path".into(),
            );
        }
        if high_prefix {
            return (
                ConfidenceBand::High,
                "provider-specific secret rule/prefix in production path".into(),
            );
        }
        if shannon_entropy(evidence) >= 3.5 {
            return (
                ConfidenceBand::Medium,
                "high-entropy secret match in non-test path".into(),
            );
        }
        return (
            ConfidenceBand::Low,
            "low-entropy secret match without provider prefix".into(),
        );
    }

    if mode == "dependency" {
        let direct = meta["direct"].as_bool();
        if in_test {
            return (
                ConfidenceBand::Low,
                "manifest resides in test/fixture path".into(),
            );
        }
        return match direct {
            Some(true) => (
                ConfidenceBand::High,
                "direct dependency declared in production manifest".into(),
            ),
            Some(false) => (
                ConfidenceBand::Medium,
                "transitive dependency in lockfile".into(),
            ),
            None => (
                ConfidenceBand::Medium,
                "dependency vulnerability matched lockfile (directness unknown)".into(),
            ),
        };
    }

    // SAST / generic
    if in_test {
        return (
            ConfidenceBand::Low,
            "SAST hit located inside test/fixture path".into(),
        );
    }
    match finding
        .confidence
        .as_deref()
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "high" => (
            ConfidenceBand::High,
            "scanner reported high confidence in production path".into(),
        ),
        "low" => (
            ConfidenceBand::Low,
            "scanner reported low confidence".into(),
        ),
        _ => (
            ConfidenceBand::Medium,
            "deterministic SAST rule match in production path".into(),
        ),
    }
}

/// Normalize a scanner `Finding` into a [`NormalizedEvidence`] record.
pub fn normalize_finding_record(f: &Finding) -> NormalizedEvidence {
    let meta: serde_json::Value = f
        .metadata_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let scanner = f
        .scanner_name
        .clone()
        .unwrap_or_else(|| f.agent_source.clone());
    let rule_id = meta["rule_id"]
        .as_str()
        .or_else(|| meta["advisory_id"].as_str())
        .unwrap_or(&f.title)
        .to_string();
    let file_path = f.file_path.clone().unwrap_or_default();
    let evidence = f.evidence.clone().unwrap_or_default();
    let fingerprint = stable_fingerprint(&file_path, &rule_id, f.cwe_id.as_deref(), &evidence);
    let (confidence, confidence_reason) = classify_confidence(f);
    let category = f
        .scanner_mode
        .clone()
        .unwrap_or_else(|| "security".to_string());

    NormalizedEvidence {
        id: f.id.clone(),
        fingerprint,
        scanner,
        rule_id,
        cwe_id: f.cwe_id.clone(),
        category,
        severity: f.severity,
        severity_weight: severity_weight(&f.severity),
        confidence,
        confidence_reason,
        is_test_or_fixture: is_test_or_fixture_path(&file_path),
        file_path,
        evidence_snippet: evidence,
    }
}

/// Normalize and deterministically sort a slice of findings (worst severity first).
pub fn normalize_findings(findings: &[Finding]) -> Vec<NormalizedEvidence> {
    let mut out: Vec<NormalizedEvidence> = findings.iter().map(normalize_finding_record).collect();
    out.sort_by(|a, b| {
        b.severity_weight
            .partial_cmp(&a.severity_weight)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(sev: Severity, path: &str, mode: &str, evidence: &str) -> Finding {
        Finding {
            id: "1".into(),
            agent_source: "test".into(),
            title: "rule-x".into(),
            description: "desc".into(),
            severity: sev,
            cvss_vector: None,
            cvss_score: None,
            evidence: Some(evidence.into()),
            remediation: None,
            cwe_id: Some("CWE-798".into()),
            owasp_category: None,
            confidence: Some("medium".into()),
            scanner_name: Some("gitleaks".into()),
            scanner_mode: Some(mode.into()),
            file_path: Some(path.into()),
            line_number: Some(10),
            route: None,
            metadata_json: Some(r#"{"rule_id":"aws-access-token","direct":true}"#.into()),
        }
    }

    #[test]
    fn fingerprint_is_stable_across_whitespace_and_path_normalization() {
        let a = stable_fingerprint(
            "./src/app.rs",
            "rule-1",
            Some("CWE-89"),
            "SELECT  *  FROM t",
        );
        let b = stable_fingerprint("src/app.rs", "RULE-1", Some("cwe-89"), "SELECT * FROM t");
        assert_eq!(a, b);
        assert!(a.starts_with("fc-fp-v1:"));
    }

    #[test]
    fn weighted_scoring_distinguishes_severity_and_respects_incomplete_coverage() {
        assert_eq!(score_findings_weighted(false, &[]), None);
        let lows: Vec<Finding> = (0..7)
            .map(|_| sample_finding(Severity::Low, "src/app.py", "sast", "x"))
            .collect();
        let low_score = score_findings_weighted(true, &lows).unwrap();
        assert!(
            low_score > 7.5,
            "7 low findings must not collapse to 0.0: {low_score}"
        );

        let crits: Vec<Finding> = (0..4)
            .map(|_| sample_finding(Severity::Critical, "src/app.py", "sast", "x"))
            .collect();
        let crit_score = score_findings_weighted(true, &crits).unwrap();
        assert!(
            crit_score < low_score,
            "criticals must score much lower than lows"
        );
    }

    #[test]
    fn confidence_drops_in_test_paths_and_rises_for_provider_secrets() {
        let prod_secret = sample_finding(
            Severity::High,
            "src/config.py",
            "secret",
            "AKIAIOSFODNN7EXAMPLE",
        );
        assert_eq!(classify_confidence(&prod_secret).0, ConfidenceBand::High);
        let test_secret = sample_finding(
            Severity::High,
            "tests/fixtures/aws.py",
            "secret",
            "AKIAIOSFODNN7EXAMPLE",
        );
        assert_eq!(classify_confidence(&test_secret).0, ConfidenceBand::Low);
    }
}

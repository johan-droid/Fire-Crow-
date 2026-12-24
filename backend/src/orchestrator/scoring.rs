use super::canonical_audit;
use crate::schemas::audit_state::{AuditState, Finding};
use std::collections::HashSet;

/// A finding is persistable only when it carries the scanner's file, line, and
/// evidence. Anything else is rejected and counted, so the report can never be
/// built from a row the schema refuses to hold.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ValidatedFindings {
    pub valid: Vec<Finding>,
    pub raw_count: usize,
    pub dropped_count: usize,
}

pub fn prepare_findings_for_persist(findings: Vec<Finding>) -> ValidatedFindings {
    let raw_count = findings.len();
    let valid: Vec<Finding> = findings
        .into_iter()
        .filter(|f| {
            f.file_path
                .as_deref()
                .map(|path| !path.trim().is_empty())
                .unwrap_or(false)
                && f.line_number.is_some()
                && f.evidence
                    .as_deref()
                    .map(|evidence| !evidence.trim().is_empty())
                    .unwrap_or(false)
        })
        .collect();
    ValidatedFindings {
        dropped_count: raw_count.saturating_sub(valid.len()),
        valid,
        raw_count,
    }
}

/// Score for a completed scan, in `[0, 9]`.
///
/// `None` when no analysis ran (which includes a failed scanner). A scan never
/// asserts perfection: zero findings yields `9.0`, not `10.0`, because "no
/// findings" is not the same as "proven secure".
pub fn score_scan(analysis_performed: bool, finding_count: usize) -> Option<f64> {
    if !analysis_performed {
        return None;
    }
    let penalty = finding_count as f64 * 1.5;
    Some((10.0 - penalty).clamp(0.0, 9.0))
}

// Idempotently replace a job's findings with the exact count given.
//
// Refuse to write findings to an audit that must not change.
//
// Two invariants are checked before a single row is written, inside the same
// transaction that performs the write:
//
// 1. **Terminal audits are immutable.** A finished audit is a historical
//    record. `persist_findings` replaces a job's whole finding set, so without
//    this check a duplicate or retried execution silently replaced the
//    findings of a completed audit while its status guard quietly did nothing.
// 2. **Findings belong to the audit's snapshot.** Each finding carries the
//    snapshot it was produced from; if that differs from the snapshot the job
//    is pinned to, the finding is evidence about a different tree and must not
//    be attached to this audit.

pub fn risk_summary(analysis_performed: bool, finding_count: usize) -> serde_json::Value {
    let score = score_scan(analysis_performed, finding_count);
    serde_json::json!({
        "score": score,
        "risk_level": risk_level(score),
        "total_findings": finding_count,
        "analysis_performed": analysis_performed,
    })
}

/// Coverage-aware risk summary: same score fields plus explicit coverage.
///
/// The score still comes from [`score_scan`], but only complete coverage may
/// carry one — the caller passes the count and the coverage flag separately
/// so a partial result can never be scored by accident.
pub fn coverage_risk_summary(state: &AuditState, finding_count: usize) -> serde_json::Value {
    let score = crate::services::evidence_normalizer::score_findings_weighted(
        state.coverage_complete,
        &state.findings,
    );
    serde_json::json!({
        "score": score,
        "risk_level": risk_level(score),
        "total_findings": finding_count,
        "analysis_performed": state.analysis_performed,
        "coverage_complete": state.coverage_complete,
        "coverage_status": if state.coverage_complete {
            "complete"
        } else {
            "partial"
        },
        "coverage_detail": state.coverage_detail,
        "coverage_limitations": state.coverage_limitations,
    })
}

/// Coarse risk label for a score. `unknown` whenever there is no score.
pub fn risk_level(score: Option<f64>) -> &'static str {
    match score {
        None => "unknown",
        Some(s) if s >= 8.0 => "low",
        Some(s) if s >= 5.0 => "medium",
        Some(s) if s >= 2.0 => "high",
        Some(_) => "critical",
    }
}

/// Stable identity for a finding: canonical scanner identity.
///
/// Canonical normalization decides identity from scanner, versions, rule,
/// native fingerprint, normalized location/target, and evidence digest. The
/// legacy rule|file|line|scanner fallback is used only when a finding cannot
/// be validated; invalid rows must stay distinct rather than collapse.
pub fn finding_fingerprint(f: &Finding) -> String {
    canonical_audit::canonical_identity(f).unwrap_or_else(|_| {
        let rule = f
            .metadata_json
            .as_deref()
            .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            .and_then(|v| {
                v.get("rule_id")
                    .and_then(|r| r.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| f.title.clone());
        format!(
            "legacy|{}|{}|{}|{}|{}",
            rule,
            f.file_path.clone().unwrap_or_default(),
            f.line_number.unwrap_or(0),
            f.scanner_name.clone().unwrap_or_default(),
            f.id,
        )
    })
}

/// Collapse findings that share a canonical identity, keeping the first
/// occurrence in canonical order.
///
/// Ordering is by canonical identity first, so scanner result order can never
/// change which representative survives.
pub fn dedupe_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut ordered = findings;
    ordered.sort_by_key(finding_fingerprint);
    let mut seen: HashSet<String> = HashSet::new();
    ordered
        .into_iter()
        .filter(|f| seen.insert(finding_fingerprint(f)))
        .collect()
}

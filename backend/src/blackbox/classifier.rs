//! Black Box 1.0 — Unified Error & Failure Classifier.
//!
//! Guarantees one invariant across every scanner, log line, API response, and
//! persisted record: **failure is never clean**. Every scanner result maps
//! onto one explicit [`FailureClass`].

use crate::scanners::{ScannerOutcome, ScannerResult};
use serde::{Deserialize, Serialize};

/// Exhaustive machine-readable classification of a single scanner run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// Scanner ran to completion and reported zero findings.
    SuccessClean,
    /// Scanner ran to completion and reported one or more findings.
    SuccessFindings,
    /// Scanner does not apply to this repository (excluded from coverage denominator).
    SkippedNotApplicable,
    /// Scanner was excluded by the requested scan profile.
    SkippedProfileExcluded,
    /// Scanner was skipped due to memory, file-count, repo-size, or timeout budget.
    SkippedResourceLimit,
    /// Required binary or proxy dependency is unavailable on this host.
    Unavailable,
    /// Scanner exceeded its wall-clock execution ceiling.
    Timeout,
    /// Operator or lease loss cancelled the scan.
    Cancelled,
    /// Scanner stdout/stderr/report exceeded memory safety bounds.
    OutputLimitExceeded,
    /// Scanner exited without a valid, parseable structured report.
    ParseError,
    /// Scanner subprocess or task panicked unexpectedly.
    TaskPanic,
    /// Generic execution failure (non-zero exit with no report, spawn error, etc.).
    ExecutionError,
}

impl FailureClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuccessClean => "success_clean",
            Self::SuccessFindings => "success_findings",
            Self::SkippedNotApplicable => "skipped_not_applicable",
            Self::SkippedProfileExcluded => "skipped_profile_excluded",
            Self::SkippedResourceLimit => "skipped_resource_limit",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::OutputLimitExceeded => "output_limit_exceeded",
            Self::ParseError => "parse_error",
            Self::TaskPanic => "task_panic",
            Self::ExecutionError => "execution_error",
        }
    }

    /// True only when the scanner genuinely completed and emitted trustworthy results.
    pub fn is_authoritative_success(self) -> bool {
        matches!(self, Self::SuccessClean | Self::SuccessFindings)
    }

    /// True when the outcome makes coverage incomplete / unknown.
    pub fn degrades_coverage(self) -> bool {
        !matches!(
            self,
            Self::SuccessClean | Self::SuccessFindings | Self::SkippedNotApplicable
        )
    }
}

/// Paired classification for one scanner execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifiedScannerOutcome {
    pub scanner: String,
    pub class: FailureClass,
    pub finding_count: Option<usize>,
    pub detail: Option<String>,
}

/// Classify a [`ScannerResult`] deterministically without discarding failure nuance.
pub fn classify_result(result: &ScannerResult) -> ClassifiedScannerOutcome {
    let record = &result.execution_record;
    let detail_tag = record
        .get("detail")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let decision_code = record
        .get("decision_code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let coverage = record
        .get("coverage")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let message = record
        .get("error")
        .and_then(|v| v.as_str())
        .or_else(|| record.get("reason").and_then(|v| v.as_str()))
        .map(str::to_string);

    let (class, finding_count) = match &result.outcome {
        ScannerOutcome::Success { finding_count: 0 } => (FailureClass::SuccessClean, Some(0)),
        ScannerOutcome::Success { finding_count } => {
            (FailureClass::SuccessFindings, Some(*finding_count))
        }
        ScannerOutcome::Cancelled => (FailureClass::Cancelled, None),
        ScannerOutcome::Timeout { .. } => (FailureClass::Timeout, None),
        ScannerOutcome::Skipped => {
            let class = match decision_code {
                "SKIP_PROFILE_EXCLUDED" => FailureClass::SkippedProfileExcluded,
                "SKIP_RESOURCE_LIMIT" | "SKIP_TIMEOUT_BUDGET" | "DEFER" => {
                    FailureClass::SkippedResourceLimit
                }
                "SKIP_DEPENDENCY_UNAVAILABLE" => FailureClass::Unavailable,
                _ if coverage == "unknown" => FailureClass::SkippedResourceLimit,
                _ => FailureClass::SkippedNotApplicable,
            };
            (class, None)
        }
        ScannerOutcome::Failed { .. } => {
            let class = if detail_tag == "scanner_unavailable"
                || decision_code == "SKIP_DEPENDENCY_UNAVAILABLE"
            {
                FailureClass::Unavailable
            } else if detail_tag == "output_limit_exceeded" {
                FailureClass::OutputLimitExceeded
            } else if detail_tag == "parse_error" || detail_tag == "missing_report" {
                FailureClass::ParseError
            } else if detail_tag == "task_panic" {
                FailureClass::TaskPanic
            } else {
                FailureClass::ExecutionError
            };
            (class, None)
        }
    };

    ClassifiedScannerOutcome {
        scanner: result.scanner.clone(),
        class,
        finding_count,
        detail: message,
    }
}

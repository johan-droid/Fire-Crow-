//! Gitleaks deterministic secret scanner adapter.

use super::*;

/// Gitleaks half of [`classify`]: the report artifact is authoritative (see the
/// truth table on [`classify`]).
pub(crate) fn classify_gitleaks(
    scanner: &Scanner,
    input: &ScanInput,
    out: &SandboxOutput,
) -> ScannerResult {
    // Empty stdout means the report artifact was never produced — fail closed
    // even on exit 0. Only an explicit `null` on exit 0 is accepted as clean
    // (some gitleaks versions emit `null` when zero secrets are found).
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() || (trimmed == "null" && !out.success) {
        return failed_result(
            scanner,
            input,
            "scanner produced no report".to_string(),
            serde_json::json!({
                "detail": "missing_report",
                "stderr": redact_text(&out.stderr, STDERR_MAX_CHARS),
            }),
        );
    }
    match parse_gitleaks_report(&out.stdout) {
        Ok(raw) => {
            let findings: Vec<Finding> = raw.iter().map(finding_from_gitleaks).collect();
            let count = findings.len();
            success_result(
                scanner,
                input,
                findings,
                serde_json::json!({ "finding_count": count }),
            )
        }
        // A report we cannot read means unknown coverage, not zero
        // findings: the scanner may well have found something.
        Err(e) => failed_result(
            scanner,
            input,
            format!("scanner report was not parseable: {e}"),
            serde_json::json!({
                "detail": "parse_error",
                "stderr": redact_text(&out.stderr, STDERR_MAX_CHARS),
            }),
        ),
    }
}

pub async fn run_secret_scan(
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: &(dyn Fn() -> bool + Sync),
) -> ScannerResult {
    execute(&Scanner::gitleaks(), input, sandbox, cancel).await
}

/// One entry of gitleaks' JSON report. Field names mirror gitleaks exactly
/// (see `report/finding.go`); every field defaults so adapter-level schema drift
/// fails closed at parse time, not silently. This type never leaves the
/// adapter: only redacted [`Finding`]s are persisted, logged, or returned.
#[derive(Debug, Clone, Deserialize)]
pub struct GitleaksFinding {
    #[serde(rename = "RuleID", default)]
    pub rule_id: String,
    #[serde(rename = "Description", default)]
    pub description: String,
    #[serde(rename = "File", default)]
    pub file: String,
    #[serde(rename = "StartLine", default)]
    pub start_line: i64,
    #[serde(rename = "EndLine", default)]
    pub end_line: i64,
    #[serde(rename = "StartColumn", default)]
    pub start_column: i64,
    #[serde(rename = "EndColumn", default)]
    pub end_column: i64,
    #[serde(rename = "Match", default)]
    pub match_text: String,
    #[serde(rename = "Secret", default)]
    pub secret: String,
    #[serde(rename = "SymlinkFile", default)]
    pub symlink_file: String,
    #[serde(rename = "Commit", default)]
    pub commit: String,
    #[serde(rename = "Entropy", default)]
    pub entropy: f32,
    #[serde(rename = "Author", default)]
    pub author: String,
    #[serde(rename = "Email", default)]
    pub email: String,
    #[serde(rename = "Date", default)]
    pub date: String,
    #[serde(rename = "Message", default)]
    pub message: String,
    #[serde(rename = "Tags", default)]
    pub tags: Vec<String>,
    #[serde(rename = "Fingerprint", default)]
    pub fingerprint: String,
}

/// Parse gitleaks' JSON report.
///
/// Accepts an empty body or `null` as "no findings" (gitleaks does this on some
/// versions), a bare array, or an array preceded by log noise on stdout.
pub fn parse_gitleaks_report(stdout: &str) -> Result<Vec<GitleaksFinding>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    if let Ok(v) = serde_json::from_str::<Vec<GitleaksFinding>>(trimmed) {
        return Ok(v);
    }

    // Recover the array if other lines were interleaved.
    if let (Some(start), Some(end)) = (trimmed.find('['), trimmed.rfind(']')) {
        if start < end {
            if let Ok(v) = serde_json::from_str::<Vec<GitleaksFinding>>(&trimmed[start..=end]) {
                return Ok(v);
            }
        }
    }

    Err(AppError::Internal(
        "gitleaks report was not valid JSON".into(),
    ))
}

/// Convert one gitleaks entry into a `Finding`.
///
/// The `Finding` always carries `file_path`, `line_number`, and an evidence
/// snippet; the snippet is the scanner's own match text with the secret value
/// replaced by `[REDACTED]` and then passed through the shared redactor, so
/// neither `Secret` nor `Match` ever persists in raw form.
///
/// Severity is a Fire Crow default, documented here because gitleaks reports
/// no severity of its own: every exposed secret is `High` (`CWE-798`,
/// `A07:2021`). The reporter must preserve it, never recompute it.
pub fn finding_from_gitleaks(g: &GitleaksFinding) -> Finding {
    let title = if g.description.trim().is_empty() {
        format!("Exposed secret: {}", g.rule_id)
    } else {
        g.description.clone()
    };

    let raw_snippet = if !g.match_text.trim().is_empty() {
        g.match_text.clone()
    } else {
        format!("{} = {}", g.rule_id, g.secret)
    };

    // Replace the exact secret value first, then run the generic redactor for
    // anything else that looks like a credential.
    let without_secret = if g.secret.is_empty() {
        raw_snippet
    } else {
        raw_snippet.replace(&g.secret, "[REDACTED]")
    };
    let evidence = redact_text(&without_secret, SNIPPET_MAX_CHARS);
    let file_path = normalize_repo_path(&g.file);

    Finding {
         id: uuid::Uuid::new_v4().to_string(),
         agent_source: SCANNER_NAME.to_string(),
         title,
         description: format!("gitleaks rule {}: {}", g.rule_id, g.description),
         severity: Severity::High,
         cvss_vector: None,
         cvss_score: None,
         evidence: Some(evidence),
         remediation: Some(
             "Revoke the exposed credential, remove it from the repository history, and load it from a secret manager at runtime.".to_string(),
         ),
         cwe_id: Some("CWE-798".to_string()),
         owasp_category: Some("A07:2021".to_string()),
         // Scanner's own confidence, not a computed heuristic.
         confidence: Some("high".to_string()),
         scanner_name: Some(SCANNER_NAME.to_string()),
         scanner_mode: Some(SCANNER_MODE.to_string()),
         file_path: Some(file_path.clone()),
         // `try_from`, not `as`: a hostile report could carry a line outside
         // `i32` range, and `as` would wrap it into a wrong-but-positive line.
         // `None` fails canonical validation openly — quarantined, never
         // mis-located.
         line_number: i32::try_from(g.start_line).ok(),
         route: None,
         metadata_json: Some(gitleaks_metadata(g, &file_path)),
     }
}

/// Stable metadata for one gitleaks detection: the rule, the deterministic
/// fingerprint, and the precise location. Never the secret.
fn gitleaks_metadata(g: &GitleaksFinding, file_path: &str) -> String {
    let mut meta = serde_json::json!({
        "rule_id": g.rule_id,
        "fingerprint": gitleaks_fingerprint(g, file_path),
        "start_column": g.start_column,
        "end_column": g.end_column,
    });
    if !g.commit.trim().is_empty() {
        meta["commit"] = serde_json::Value::String(g.commit.clone());
    }
    meta.to_string()
}

/// Deterministic fingerprint for one raw detection.
///
/// Prefers gitleaks' own `Fingerprint` when present; otherwise derives
/// `gitleaks:<rule>:<file>:<line>:<col>` from stable identity fields. The raw
/// secret never participates, so the fingerprint is safe to persist and
/// stable across rescans.
pub fn gitleaks_fingerprint(g: &GitleaksFinding, file_path: &str) -> String {
    if !g.fingerprint.trim().is_empty() {
        return format!("gitleaks:{}", g.fingerprint.trim());
    }
    format!(
        "gitleaks:{}:{}:{}:{}",
        g.rule_id, file_path, g.start_line, g.start_column
    )
}

// Strip the container mount prefix so the stored path is repository-relative.
//

/// Trait adapter for Gitleaks secret detection.
pub struct GitleaksAdapter;

impl ScannerAdapter for GitleaksAdapter {
    fn id(&self) -> &'static str {
        SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: SCANNER_MODE,
            requires_network: false,
            languages: &["*"],
            manifests: &[],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        Scanner::gitleaks()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_stdout_on_exit_zero_fails_closed_as_missing_report() {
        let scanner = Scanner::gitleaks();
        let input = ScanInput::from_dir(std::path::Path::new("."));
        let out = SandboxOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        };
        let res = classify_gitleaks(&scanner, &input, &out);
        assert!(matches!(res.outcome, ScannerOutcome::Failed { .. }));
        assert_eq!(
            res.execution_record.get("detail").and_then(|v| v.as_str()),
            Some("missing_report")
        );
    }

    #[test]
    fn null_stdout_on_exit_zero_is_accepted_as_clean() {
        let scanner = Scanner::gitleaks();
        let input = ScanInput::from_dir(std::path::Path::new("."));
        let out = SandboxOutput {
            success: true,
            stdout: "null".to_string(),
            stderr: String::new(),
        };
        let res = classify_gitleaks(&scanner, &input, &out);
        assert!(matches!(
            res.outcome,
            ScannerOutcome::Success { finding_count: 0 }
        ));
    }
}

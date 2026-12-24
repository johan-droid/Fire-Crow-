//! Semgrep deterministic SAST adapter.

use super::*;

pub const SEMGREP_SNIPPET_MAX_CHARS: usize = 400;

/// Maximum characters of a rule message retained in the description.
pub const SEMGREP_MESSAGE_MAX_CHARS: usize = 400;

/// `semgrep scan --json` output (v1.96.0), captured from the pinned image.
///
/// `errors`, `results` and `paths` are the three fields that decide the
/// outcome; the rest of the tool's output is ignored rather than modeled.
#[derive(Debug, Clone, Deserialize)]
struct SemgrepDoc {
    /// Per-file errors. Non-empty means the run is not trustworthy even when
    /// the exit code is 0 — verified against the pinned image, where a bad
    /// ruleset exits 7 and a partial scan exits 0.
    #[serde(default)]
    errors: Vec<SemgrepError>,
    /// Findings.
    #[serde(default)]
    results: Vec<SemgrepResult>,
    /// What the tool actually looked at.
    #[serde(default)]
    paths: SemgrepPaths,
    /// Tool version, recorded when it reports one.
    #[serde(default)]
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SemgrepError {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    code: i64,
    #[serde(default)]
    level: String,
    #[serde(default)]
    message: String,
}

/// One detection.
#[derive(Debug, Clone, Deserialize)]
struct SemgrepResult {
    /// Preserved verbatim: this is the detection's identity.
    #[serde(default)]
    check_id: String,
    /// Path as the tool saw it, i.e. under [`SCAN_MOUNT`].
    #[serde(default)]
    path: String,
    #[serde(default)]
    start: SemgrepPos,
    #[serde(default)]
    end: SemgrepPos,
    #[serde(default)]
    extra: SemgrepExtra,
}

/// A position in a file. `offset` is a byte offset and is not modeled: line
/// and column are what a canonical finding needs.
#[derive(Debug, Clone, Default, Deserialize)]
struct SemgrepPos {
    #[serde(default)]
    line: i64,
    #[serde(default)]
    col: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct SemgrepExtra {
    /// The tool's own band: `ERROR`, `WARNING`, or `INFO`.
    #[serde(default)]
    severity: String,
    #[serde(default)]
    message: String,
    /// Matched source text. Bounded before it is stored.
    #[serde(default)]
    lines: String,
    /// Semgrep's own stable fingerprint.
    #[serde(default)]
    fingerprint: String,
    /// Rule-supplied metadata. Only fields the rule author set are present.
    #[serde(default)]
    metadata: SemgrepMetadata,
}

/// Rule metadata, modeled field by field because each is independently
/// optional and Fire Crow treats "absent" as "unknown" rather than guessing.
#[derive(Debug, Clone, Default, Deserialize)]
struct SemgrepMetadata {
    #[serde(default)]
    category: String,
    #[serde(default)]
    confidence: String,
    #[serde(default)]
    likelihood: String,
    #[serde(default)]
    impact: String,
    /// Free-form `"CWE-89: description"` strings.
    #[serde(default)]
    cwe: Vec<String>,
    /// Free-form `"A03:2021 - Injection"` strings.
    #[serde(default)]
    owasp: Vec<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    technology: Vec<String>,
    /// Autofix/fix hints, kept as scanner suggestions only.
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    fix_regex: Option<serde_json::Value>,
}

/// What semgrep actually scanned. `scanned` being empty is the signal that
/// would otherwise turn "I looked at nothing" into "clean".
#[derive(Debug, Clone, Default, Deserialize)]
struct SemgrepPaths {
    #[serde(default)]
    scanned: Vec<String>,
}

/// Parse the Semgrep JSON artifact.
///
/// An empty body is a missing report, not a clean scan: the wrapper `cat`s the
/// artifact, so no bytes means semgrep never wrote one.
fn parse_semgrep_report(stdout: &str) -> Result<SemgrepDoc> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(AppError::Internal("semgrep produced no report".into()));
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| AppError::Internal("semgrep report was not valid JSON".into()))?;
    // Both keys must be present. serde would otherwise build an all-defaults
    // document from a `[]` or a truncated body and read schema drift as clean.
    for key in ["results", "paths"] {
        if value.get(key).is_none() {
            return Err(AppError::BadRequest(format!(
                "semgrep report had no {key:?} key"
            )));
        }
    }
    serde_json::from_value(value)
        .map_err(|_| AppError::Internal("semgrep report did not match the expected shape".into()))
}

/// Canonicalize a Semgrep report body.
///
/// `source_dir` is accepted for symmetry with the other adapters and is
/// deliberately unused: semgrep already reports the matched source in
/// `extra.lines`, so no part of the canonical finding depends on re-reading the
/// snapshot. Keeping the parameter means the orchestrator cannot accidentally
/// depend on which adapter it is calling.
pub fn findings_from_semgrep(
    report: &str,
    source_dir: &std::path::Path,
) -> Result<SemgrepFindings> {
    let _ = source_dir;
    Ok(findings_from_semgrep_doc(&parse_semgrep_report(report)?))
}

/// Semgrep half of [`classify`].
///
/// Truth table, established by running the pinned image:
///
/// ```text
/// exit  report                       meaning              outcome
/// 0     results>0, errors=[]          findings             SUCCESS N
/// 0     results=[], paths.scanned>0   clean                SUCCESS 0
/// 0     results=[], scanned=[]        nothing analyzed     FAILED
/// any   errors[] non-empty            partial/failed run   FAILED
/// any   missing / malformed report    no usable report     FAILED
/// ```
///
/// Two of those rows are the whole reason this table exists. Semgrep exits 0
/// both when it finds something and when it finds nothing, so the exit code
/// carries no signal; and it reports `paths.scanned: []` with zero findings for
/// a tree it could not analyze — an empty repo, a repository whose files are
/// all unsupported, or one whose own `.semgrepignore` excludes everything.
/// Reporting that as "clean" would be a silent false negative, so a run that
/// scanned nothing is treated as unknown coverage.
pub(crate) fn classify_semgrep(
    scanner: &Scanner,
    input: &ScanInput,
    out: &SandboxOutput,
) -> ScannerResult {
    if out.stdout.trim().is_empty() && !out.success {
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
    let doc = match parse_semgrep_report(&out.stdout) {
        Ok(doc) => doc,
        Err(e) => {
            return failed_result(
                scanner,
                input,
                format!("scanner report was not parseable: {e}"),
                serde_json::json!({
                    "detail": "parse_error",
                    "stderr": redact_text(&out.stderr, STDERR_MAX_CHARS),
                }),
            )
        }
    };

    // A run that reported errors has unknown coverage even if it also produced
    // findings: the findings it did produce are not evidence that the rest of
    // the tree was analyzed.
    if !doc.errors.is_empty() {
        return failed_result(
            scanner,
            input,
            format!("scanner reported {} error(s)", doc.errors.len()),
            serde_json::json!({
                "detail": "scanner_errors",
                "errors": doc
                    .errors
                    .iter()
                    .take(MAX_REPORTED_ERRORS)
                    .map(|e| serde_json::json!({
                        "type": e.r#type,
                        "code": e.code,
                        "level": e.level,
                        // Messages can echo a path or a fragment of source.
                        "message": truncate_chars(&e.message, STDERR_MAX_CHARS),
                    }))
                    .collect::<Vec<_>>(),
            }),
        );
    }

    let scanned = doc.paths.scanned.len();
    if scanned == 0 {
        // "Semgrep scanned zero usable files" must never become "clean".
        return failed_result(
            scanner,
            input,
            "scanner analyzed no files".to_string(),
            serde_json::json!({
                "detail": "no_files_analyzed",
                "scanned_file_count": 0,
            }),
        );
    }

    let parsed = findings_from_semgrep_doc(&doc);
    // Refusals are recorded, never discarded silently: a run that could not
    // locate some of its own detections has partial coverage.
    let rejected_count = parsed.rejected.len();
    let mut record = serde_json::json!({
        "finding_count": parsed.valid.len(),
        "scanned_file_count": scanned,
        "tool_version": doc.version,
    });
    if rejected_count > 0 {
        record["rejected_count"] = serde_json::json!(rejected_count);
        record["rejected"] = serde_json::json!(parsed
            .rejected
            .iter()
            .take(MAX_REPORTED_ERRORS)
            .map(|(check_id, path, reason)| serde_json::json!({
                "check_id": check_id,
                "path": path,
                "reason": reason,
            }))
            .collect::<Vec<_>>());
    }
    success_result(scanner, input, parsed.valid, record)
}

/// How many scanner errors are echoed into an execution record. Bounded so a
/// pathological run cannot inflate the record.
const MAX_REPORTED_ERRORS: usize = 5;

/// Canonical findings plus the detections that were refused.
///
/// A refusal is never silent: a detection with no path, a non-positive line, or
/// an end before its start cannot be located by a developer, so it is excluded
/// and counted rather than stored with a repaired coordinate.
#[derive(Debug, Clone, Default)]
pub struct SemgrepFindings {
    pub valid: Vec<Finding>,
    /// `(check_id, path, reason)` for each refused detection.
    pub rejected: Vec<(String, String, String)>,
}

fn findings_from_semgrep_doc(doc: &SemgrepDoc) -> SemgrepFindings {
    let mut valid = Vec::new();
    let mut rejected = Vec::new();
    for result in &doc.results {
        match validate_semgrep_location(result) {
            Ok(()) => valid.push(finding_from_semgrep(result)),
            Err(reason) => rejected.push((
                result.check_id.clone(),
                result.path.clone(),
                reason.to_string(),
            )),
        }
    }
    SemgrepFindings { valid, rejected }
}

/// Whether a detection's location is usable as-is.
///
/// Coordinates are never repaired. A scanner reporting line 0, a negative line,
/// or an end that precedes its start is describing something that cannot be
/// opened; guessing a location would send a developer to the wrong file.
fn validate_semgrep_location(r: &SemgrepResult) -> std::result::Result<(), &'static str> {
    if r.check_id.trim().is_empty() {
        return Err("missing check_id");
    }
    if r.path.trim().is_empty() {
        return Err("missing path");
    }
    if r.start.line < 1 {
        return Err("start line is not positive");
    }
    if r.end.line < 1 {
        return Err("end line is not positive");
    }
    if r.end.line < r.start.line {
        return Err("end line precedes start line");
    }
    Ok(())
}

/// Convert one Semgrep detection into a canonical `Finding`.
///
/// Discipline, and the reason this function is longer than the OSV one:
///
/// * `check_id` is preserved verbatim. It is the detection's identity; rewriting
///   it into a Fire Crow name would break traceability back to the rule.
/// * CWE, OWASP, and confidence appear **only** when the rule supplies them.
///   A missing `metadata.cwe` yields `None`, never a guess derived from the rule
///   id.
/// * Severity is mapped explicitly; an unrecognized band becomes
///   [`Severity::Unknown`], and the tool's original string is always kept.
/// * The snippet is bounded before it is stored.
fn finding_from_semgrep(r: &SemgrepResult) -> Finding {
    let meta = &r.extra.metadata;
    let file_path = normalize_repo_path(&r.path);
    let start_line = r.start.line;
    let end_line = if r.end.line >= r.start.line {
        r.end.line
    } else {
        r.start.line
    };
    let severity = semgrep_severity(&r.extra.severity);
    let cwe = first_cwe_id(&meta.cwe);
    let owasp = first_owasp_id(&meta.owasp);
    let references = semgrep_references(&meta.references);
    let fingerprint = semgrep_fingerprint(r, &file_path);

    let snippet = truncate_chars(r.extra.lines.trim_end(), SEMGREP_SNIPPET_MAX_CHARS);
    let evidence = redact_text(&snippet, SNIPPET_MAX_CHARS);

    let description = truncate_chars(r.extra.message.trim(), SEMGREP_MESSAGE_MAX_CHARS);

    let mut metadata = serde_json::json!({
        "rule_id": r.check_id,
        "check_id": r.check_id,
        "fingerprint": fingerprint,
        "fingerprint_source": if r.extra.fingerprint.trim().is_empty() {
            "derived"
        } else {
            "semgrep"
        },
        "start_line": r.start.line,
        "start_column": r.start.col,
        "end_line": r.end.line,
        "end_column": r.end.col,
        // The tool's own band, kept verbatim beside the mapped value.
        "scanner_severity": r.extra.severity,
    });
    if !meta.confidence.trim().is_empty() {
        metadata["confidence"] = serde_json::Value::String(meta.confidence.trim().into());
    }
    if !meta.likelihood.trim().is_empty() {
        metadata["likelihood"] = serde_json::Value::String(meta.likelihood.trim().into());
    }
    if !meta.impact.trim().is_empty() {
        metadata["impact"] = serde_json::Value::String(meta.impact.trim().into());
    }
    if !meta.category.trim().is_empty() {
        metadata["category"] = serde_json::Value::String(meta.category.trim().into());
    }
    if !meta.technology.is_empty() {
        metadata["technology"] = serde_json::json!(meta.technology);
    }
    if !meta.cwe.is_empty() {
        metadata["cwe"] = serde_json::json!(meta.cwe);
    }
    if !meta.owasp.is_empty() {
        metadata["owasp"] = serde_json::json!(meta.owasp);
    }
    if !references.is_empty() {
        metadata["references"] = serde_json::json!(references);
    }
    // An autofix is the rule author's suggestion. It is recorded as such and is
    // never promoted into `remediation`, which the report presents as guidance.
    // Scanner suggestions can echo matched source, so they pass through the
    // same credential redactor as evidence before they are persisted.
    if let Some(fix) = meta.fix.as_deref().filter(|f| !f.trim().is_empty()) {
        metadata["scanner_suggestion"] = serde_json::json!({
            "kind": "autofix",
            "unverified": true,
            "diff": redact_text(fix, SEMGREP_MESSAGE_MAX_CHARS),
        });
    }

    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        agent_source: SEMGREP_SCANNER_NAME.to_string(),
        title: r.check_id.clone(),
        description,
        severity,
        cvss_vector: None,
        cvss_score: None,
        evidence: Some(evidence),
        // No verified remediation: nothing here has been confirmed as a fix,
        // and the rule's message is already the description.
        remediation: None,
        cwe_id: cwe,
        owasp_category: owasp,
        // The rule's own confidence, or `None` when it declared none. Never
        // derived from field completeness.
        confidence: non_empty(meta.confidence.trim()),
        scanner_name: Some(SEMGREP_SCANNER_NAME.to_string()),
        scanner_mode: Some(SEMGREP_SCANNER_MODE.to_string()),
        file_path: Some(file_path),
        // Canonical findings carry a single anchor line; the full range lives in
        // metadata so a multiline match is never reduced to one line.
        //
        // `try_from`, not `as`: a hostile or corrupt report could carry a line
        // number outside `i32` range, and `as` would silently wrap it into a
        // wrong-but-positive line. `None` fails canonical validation openly, so
        // the finding is quarantined and counted rather than mis-located.
        line_number: i32::try_from(start_line).ok(),
        route: None,
        metadata_json: Some(metadata.to_string()),
    }
}

/// Map a Semgrep band onto Fire Crow's.
///
/// ```text
/// ERROR    -> Critical
/// WARNING  -> Medium
/// INFO     -> Low
/// anything else, or absent -> Unknown
/// ```
///
/// `INFO` maps to `Low` rather than `Info`: an advisory-grade detection is
/// still a finding. Nothing is promoted above what the tool reported, and an
/// unrecognized value is `Unknown` rather than a guess.
pub fn semgrep_severity(scanner_severity: &str) -> Severity {
    match scanner_severity.trim().to_ascii_uppercase().as_str() {
        "ERROR" => Severity::Critical,
        "WARNING" => Severity::Medium,
        "INFO" => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// Extract the identifier from `"CWE-89: description"`, keeping the full
/// string too. `None` when the rule supplied nothing.
fn first_cwe_id(entries: &[String]) -> Option<String> {
    entries
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(|s| s.split(':').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Extract the identifier from `"A03:2021 - Injection"`. `None` when absent.
fn first_owasp_id(entries: &[String]) -> Option<String> {
    entries
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(|s| s.split(" - ").next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Normalize Semgrep's string references into the same `{type, url}` shape the
/// OSV adapter uses, so both land in one canonical representation.
fn semgrep_references(entries: &[String]) -> Vec<serde_json::Value> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        let url = entry.trim();
        if url.is_empty() || !seen.insert(url.to_string()) {
            continue;
        }
        out.push(serde_json::json!({ "type": "WEB", "url": url }));
    }
    out.sort_by(|a, b| a["url"].as_str().cmp(&b["url"].as_str()));
    out
}

/// Deterministic identity for one detection.
///
/// Prefers Semgrep's own fingerprint, which is content-derived and stable for
/// the same rule at the same location. When absent, derives identity from
/// rule, file, and the full position range — including both columns, so two
/// rules matching the same line at different columns stay distinct. Source text
/// is deliberately excluded: editing a line must not re-identify the finding.
pub fn semgrep_fingerprint_for_test(
    check_id: &str,
    tool_fingerprint: &str,
    file_path: &str,
    start_line: i64,
    start_col: i64,
    end_line: i64,
    end_col: i64,
) -> String {
    if !tool_fingerprint.trim().is_empty() {
        // Scoped by `check_id`. The tool's fingerprint is content-derived and
        // not rule-scoped, so two different rules matching at one location can
        // carry the same value; keying on it alone would let the pipeline
        // dedupe drop one of two genuine findings.
        return format!("semgrep:{check_id}:{}", tool_fingerprint.trim());
    }
    semgrep_derived_fingerprint(
        check_id, file_path, start_line, start_col, end_line, end_col,
    )
}

fn semgrep_derived_fingerprint(
    check_id: &str,
    file_path: &str,
    start_line: i64,
    start_col: i64,
    end_line: i64,
    end_col: i64,
) -> String {
    let payload =
        format!("semgrep|{check_id}|{file_path}|{start_line}:{start_col}|{end_line}:{end_col}",);
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    format!("semgrep:{:x}", hasher.finalize())
}

fn semgrep_fingerprint(r: &SemgrepResult, file_path: &str) -> String {
    semgrep_fingerprint_for_test(
        &r.check_id,
        &r.extra.fingerprint,
        file_path,
        r.start.line,
        r.start.col,
        r.end.line,
        r.end.col,
    )
}

pub async fn run_sast_scan(
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: &(dyn Fn() -> bool + Sync),
) -> ScannerResult {
    execute(&Scanner::semgrep(), input, sandbox, cancel).await
}

// Parse the OSV JSON artifact.
//
// An empty body is **not** a report: the wrapper `cat`s the artifact, so
// nothing on stdout means the scanner never produced one. That is a missing
// report, and the caller fails the run. Only a real report — including the
// pinned version's `"results": null` for a clean run — is a result.

/// Trait adapter for Semgrep multi-language SAST detection.
pub struct SemgrepAdapter;

impl ScannerAdapter for SemgrepAdapter {
    fn id(&self) -> &'static str {
        SEMGREP_SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: SEMGREP_SCANNER_MODE,
            requires_network: false,
            languages: &[
                "python",
                "javascript",
                "typescript",
                "rust",
                "go",
                "dockerfile",
                "yaml",
            ],
            manifests: &[],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        Scanner::semgrep()
    }
}

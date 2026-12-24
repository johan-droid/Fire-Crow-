//! Deterministic, verified autofix for a small set of high-confidence rules.
//!
//! This is deliberately separate from scanner-provided `autofix` suggestion
//! metadata: a proposal becomes a fix only after it is applied to disk, the
//! repository is rescanned, every targeted finding is gone, no new finding
//! appeared, and coverage stayed complete. Otherwise every modified file is
//! restored to its exact original contents.

use crate::engine::{scan_directory, ScanOptions};
use crate::policy::Policy;
use crate::types::{Finding, ScanReport};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AutofixError {
    #[error("unsafe file path for autofix: {0}")]
    UnsafePath(String),
    #[error("failed reading {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed writing {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("rollback failed after verification error: {0}")]
    Rollback(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixProposal {
    pub fingerprint: String,
    pub rule_id: String,
    pub file_path: String,
    pub line_number: i32,
    pub before: String,
    pub after: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixResult {
    pub dry_run: bool,
    pub proposals: Vec<FixProposal>,
    pub applied_count: usize,
    pub verified: bool,
    pub rolled_back: bool,
    /// Targeted fixes confirmed gone after rescan (`rule_id path:line`).
    pub resolved: Vec<String>,
    /// Targeted fixes still present after rescan (`rule_id path:line`).
    pub unresolved: Vec<String>,
    /// New findings introduced by the change (`rule_id path:line`).
    pub regressions: Vec<String>,
    pub message: String,
}

type LocationKey = (String, String, i32);
type FullIdentity = (String, String, String, i32);

fn location_key(finding: &Finding) -> LocationKey {
    (
        finding.rule_id.clone(),
        finding.file_path.clone(),
        finding.line_number,
    )
}

fn full_identity(finding: &Finding) -> FullIdentity {
    (
        finding.scanner.clone(),
        finding.rule_id.clone(),
        finding.file_path.clone(),
        finding.line_number,
    )
}

fn format_key(key: &LocationKey) -> String {
    format!("{} {}:{}", key.0, key.1, key.2)
}

fn describe(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "firecrow.python.unsafe-yaml" | "firecrow.python.unsafe-deserialization" => {
            Some("Replace yaml.load() with yaml.safe_load()")
        }
        "firecrow.python.weak-hash" | "firecrow.python.weak-cryptographic-hash" => {
            Some("Replace MD5/SHA-1 with SHA-256")
        }
        "firecrow.rust.tls-accept-invalid-certs" => Some("Re-enable TLS certificate validation"),
        "firecrow.jsts.tls-reject-unauthorized-false" => {
            Some("Re-enable TLS certificate validation")
        }
        "firecrow.go.insecure-skip-verify" => Some("Re-enable TLS certificate validation"),
        _ => None,
    }
}

/// Apply the deterministic transform for `rule_id` to one source line.
/// Returns `None` when the rule has no safe deterministic transform or the line
/// cannot be changed without breaking a safe form.
fn transform_line(rule_id: &str, line: &str) -> Option<String> {
    let changed = match rule_id {
        "firecrow.python.unsafe-yaml" | "firecrow.python.unsafe-deserialization" => {
            // `yaml.load(data, Loader=yaml.SafeLoader)` is already safe and
            // `yaml.safe_load` does not accept a Loader keyword.
            if line.contains("Loader") {
                return None;
            }
            line.replace("yaml.load(", "yaml.safe_load(")
        }
        "firecrow.python.weak-hash" | "firecrow.python.weak-cryptographic-hash" => {
            if line.contains("hashlib.md5(") {
                line.replace("hashlib.md5(", "hashlib.sha256(")
            } else if line.contains("hashlib.sha1(") {
                line.replace("hashlib.sha1(", "hashlib.sha256(")
            } else {
                return None;
            }
        }
        "firecrow.rust.tls-accept-invalid-certs" => line.replace(
            ".danger_accept_invalid_certs(true)",
            ".danger_accept_invalid_certs(false)",
        ),
        "firecrow.jsts.tls-reject-unauthorized-false" => {
            let re = Regex::new(r"rejectUnauthorized(\s*:\s*)false").ok()?;
            re.replace_all(line, "rejectUnauthorized${1}true")
                .into_owned()
        }
        "firecrow.go.insecure-skip-verify" => {
            let re = Regex::new(r"InsecureSkipVerify(\s*:\s*)true").ok()?;
            re.replace_all(line, "InsecureSkipVerify${1}false")
                .into_owned()
        }
        _ => return None,
    };
    (changed != line).then_some(changed)
}

fn safe_existing_file(root: &Path, rel: &str) -> Result<PathBuf, AutofixError> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(AutofixError::UnsafePath(rel.to_string()));
    }
    let root_canon = root.canonicalize().map_err(|source| AutofixError::Read {
        path: root.display().to_string(),
        source,
    })?;
    let joined = root.join(rel_path);
    let file_canon = joined.canonicalize().map_err(|source| AutofixError::Read {
        path: rel.to_string(),
        source,
    })?;
    if !file_canon.starts_with(&root_canon) {
        return Err(AutofixError::UnsafePath(rel.to_string()));
    }
    Ok(file_canon)
}

fn proposals_for(root: &Path, findings: &[Finding]) -> Result<Vec<FixProposal>, AutofixError> {
    let mut proposals = Vec::new();
    let mut seen = BTreeSet::new();
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for finding in findings {
        let Some(description) = describe(&finding.rule_id) else {
            continue;
        };
        if finding.line_number < 1 {
            continue;
        }
        let path = match safe_existing_file(root, &finding.file_path) {
            Ok(path) => path,
            Err(_) => continue,
        };
        if !seen.contains(&finding.file_path) {
            let content = std::fs::read_to_string(&path).map_err(|source| AutofixError::Read {
                path: finding.file_path.clone(),
                source,
            })?;
            let lines = content
                .split_inclusive('\n')
                .map(str::to_string)
                .collect::<Vec<_>>();
            files.insert(finding.file_path.clone(), lines);
            seen.insert(finding.file_path.clone());
        }
        let Some(lines) = files.get(&finding.file_path) else {
            continue;
        };
        let Some(before) = lines.get((finding.line_number - 1) as usize).cloned() else {
            continue;
        };
        let Some(after) = transform_line(&finding.rule_id, &before) else {
            continue;
        };
        let key = (
            finding.rule_id.clone(),
            finding.file_path.clone(),
            finding.line_number,
        );
        if proposals.iter().any(|p: &FixProposal| {
            (p.rule_id.as_str(), p.file_path.as_str(), p.line_number)
                == (key.0.as_str(), key.1.as_str(), key.2)
        }) {
            continue;
        }
        proposals.push(FixProposal {
            fingerprint: finding.fingerprint.clone(),
            rule_id: finding.rule_id.clone(),
            file_path: finding.file_path.clone(),
            line_number: finding.line_number,
            before,
            after,
            description: description.to_string(),
        });
    }
    proposals.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    Ok(proposals)
}

fn report_findings(report: &ScanReport) -> &[Finding] {
    &report.findings
}

/// Plan deterministic fixes for a scan report and, when `apply` is true, apply
/// them, rescan, verify resolution plus zero regressions, and roll back on any
/// verification failure.
pub fn apply_verified_fixes(
    root: &Path,
    policy: &Policy,
    apply: bool,
) -> Result<FixResult, AutofixError> {
    let before = scan_directory(root, policy, &ScanOptions::default());
    let proposals = proposals_for(root, report_findings(&before.report))?;
    if proposals.is_empty() {
        return Ok(FixResult {
            dry_run: !apply,
            proposals,
            applied_count: 0,
            verified: true,
            rolled_back: false,
            resolved: Vec::new(),
            unresolved: Vec::new(),
            regressions: Vec::new(),
            message: "no deterministic fixes available".into(),
        });
    }
    if !apply {
        return Ok(FixResult {
            dry_run: true,
            proposals,
            applied_count: 0,
            verified: false,
            rolled_back: false,
            resolved: Vec::new(),
            unresolved: Vec::new(),
            regressions: Vec::new(),
            message: "dry run: no files modified (pass --apply to write verified fixes)".into(),
        });
    }

    let before_identities: BTreeSet<FullIdentity> = report_findings(&before.report)
        .iter()
        .map(full_identity)
        .collect();
    let targeted: Vec<LocationKey> = proposals
        .iter()
        .map(|p| (p.rule_id.clone(), p.file_path.clone(), p.line_number))
        .collect();

    // Group proposals by file, validate every path and compute new contents
    // before writing anything so a bad path cannot partially mutate the tree.
    let mut grouped: BTreeMap<String, Vec<&FixProposal>> = BTreeMap::new();
    for proposal in &proposals {
        grouped
            .entry(proposal.file_path.clone())
            .or_default()
            .push(proposal);
    }
    let mut planned: Vec<(PathBuf, String, String, usize)> = Vec::new();
    for (rel, file_proposals) in grouped {
        let path = safe_existing_file(root, &rel)?;
        let original = std::fs::read_to_string(&path).map_err(|source| AutofixError::Read {
            path: rel.clone(),
            source,
        })?;
        let mut lines: Vec<String> = original.split_inclusive('\n').map(str::to_string).collect();
        let mut applied_here = 0usize;
        for proposal in file_proposals {
            let index = (proposal.line_number - 1) as usize;
            if lines.get(index) == Some(&proposal.before) {
                lines[index] = proposal.after.clone();
                applied_here += 1;
            }
        }
        if applied_here > 0 {
            planned.push((path, original, lines.concat(), applied_here));
        }
    }

    let mut written: Vec<usize> = Vec::new();
    for index in 0..planned.len() {
        let (path, _, new_content, _) = &planned[index];
        if let Err(source) = std::fs::write(path, new_content) {
            for rollback_index in written.iter().rev() {
                let (old_path, old_content, _, _) = &planned[*rollback_index];
                let _ = std::fs::write(old_path, old_content);
            }
            return Err(AutofixError::Write {
                path: path.display().to_string(),
                source,
            });
        }
        written.push(index);
    }
    let applied_count: usize = planned.iter().map(|(_, _, _, count)| count).sum();

    let after = scan_directory(root, policy, &ScanOptions::default());
    let after_findings = report_findings(&after.report);
    let after_locations: BTreeSet<LocationKey> = after_findings.iter().map(location_key).collect();
    let after_identities: BTreeSet<FullIdentity> =
        after_findings.iter().map(full_identity).collect();

    let mut resolved = Vec::new();
    let mut unresolved = Vec::new();
    for key in &targeted {
        if after_locations.contains(key) {
            unresolved.push(format_key(key));
        } else {
            resolved.push(format_key(key));
        }
    }
    let mut regressions: Vec<String> = after_identities
        .difference(&before_identities)
        .map(|(_, rule, file, line)| format!("{rule} {file}:{line}"))
        .collect();
    regressions.sort();
    regressions.dedup();

    let verified =
        after.report.coverage.complete && unresolved.is_empty() && regressions.is_empty();
    if !verified {
        for (path, old_content, _, _) in planned.iter().rev() {
            std::fs::write(path, old_content).map_err(|source| {
                AutofixError::Rollback(format!("{}: {source}", path.display()))
            })?;
        }
        let mut reasons = Vec::new();
        if !after.report.coverage.complete {
            reasons.push("rescan coverage was incomplete".to_string());
        }
        if !unresolved.is_empty() {
            reasons.push(format!("{} targeted finding(s) remain", unresolved.len()));
        }
        if !regressions.is_empty() {
            reasons.push(format!("{} new finding(s) introduced", regressions.len()));
        }
        return Ok(FixResult {
            dry_run: false,
            proposals,
            applied_count,
            verified: false,
            rolled_back: true,
            resolved,
            unresolved,
            regressions,
            message: format!(
                "verification failed ({}); rolled back {} file(s)",
                reasons.join(", "),
                planned.len()
            ),
        });
    }

    Ok(FixResult {
        dry_run: false,
        proposals,
        applied_count,
        verified: true,
        rolled_back: false,
        resolved,
        unresolved,
        regressions,
        message: format!(
            "applied and verified {applied_count} fix(es) across {} file(s)",
            planned.len()
        ),
    })
}

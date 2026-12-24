//! Native CI/CD (GitHub Actions) & Dockerfile supply-chain analyzer.
//!
//! Zero external binaries. Parses `.github/workflows/*.{yml,yaml}` via `yaml-rust2`
//! and `Dockerfile*` instruction blocks deterministically.
//!
//! Detects:
//!   1. `cicd.gha.pull-request-target-checkout` — `pull_request_target` + checkout of untrusted PR head
//!   2. `cicd.gha.script-injection` — `${{ github.event.* }}` interpolation directly in `run:` blocks
//!   3. `cicd.gha.unpinned-action` — third-party `uses:` not pinned to a 40-char commit SHA
//!   4. `cicd.gha.missing-or-write-all-permissions` — missing `permissions:` or `write-all`
//!   5. `cicd.docker.*` — runs as root, `ADD` from remote URL, or secrets passed via `ARG`/`ENV`

use crate::fingerprint::stable_fingerprint;
use crate::policy::Policy;
use crate::scanners::{ScannerAdapter, ScannerOutput};
use crate::types::{ConfidenceBand, Finding, ScannerRunSummary, ScannerStatus, Severity};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;
use yaml_rust2::{Yaml, YamlLoader};

pub struct CicdScanner;

impl ScannerAdapter for CicdScanner {
    fn id(&self) -> &'static str {
        "cicd"
    }

    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput {
        let mut findings = Vec::new();

        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if policy.is_excluded(&rel) {
                continue;
            }

            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_workflow = rel.starts_with(".github/workflows/")
                && (file_name.ends_with(".yml") || file_name.ends_with(".yaml"));
            let is_dockerfile = file_name == "Dockerfile"
                || file_name.starts_with("Dockerfile.")
                || file_name.ends_with(".Dockerfile");

            if !is_workflow && !is_dockerfile {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(path) else {
                continue;
            };

            if is_workflow {
                findings.extend(analyze_github_workflow(&rel, &content));
            } else {
                findings.extend(analyze_dockerfile(&rel, &content));
            }
        }

        findings.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.line_number.cmp(&b.line_number))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        let status = if findings.is_empty() {
            ScannerStatus::SuccessClean
        } else {
            ScannerStatus::SuccessFindings
        };
        ScannerOutput {
            summary: ScannerRunSummary {
                scanner: "cicd".into(),
                status,
                finding_count: findings.len(),
                detail: None,
            },
            findings,
        }
    }
}

fn find_line(content: &str, needle: &str) -> i32 {
    content
        .lines()
        .position(|l| l.contains(needle))
        .map(|i| (i + 1) as i32)
        .unwrap_or(1)
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    title: &str,
    description: &str,
    severity: Severity,
    file_path: &str,
    line_number: i32,
    cwe_id: &str,
    evidence: &str,
    remediation: &str,
) -> Finding {
    Finding {
        fingerprint: stable_fingerprint(file_path, rule_id, Some(cwe_id), evidence),
        scanner: "cicd".into(),
        rule_id: rule_id.into(),
        title: title.into(),
        description: description.into(),
        severity,
        confidence: ConfidenceBand::High,
        file_path: file_path.into(),
        line_number: line_number.max(1),
        cwe_id: Some(cwe_id.into()),
        owasp_category: Some("A05:2021".into()),
        evidence: evidence.chars().take(300).collect(),
        remediation: Some(remediation.into()),
        references: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

fn yaml_get<'a>(map: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    match map {
        Yaml::Hash(h) => h
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, v)| v),
        _ => None,
    }
}

fn is_sha_pinned(uses_ref: &str) -> bool {
    let trimmed = uses_ref.trim();
    if trimmed.starts_with("./") {
        return true;
    }
    if let Some(image) = trimmed.strip_prefix("docker://") {
        // Container actions are pinned only by an immutable digest, never a tag.
        let Some((_, digest)) = image.rsplit_once('@') else {
            return false;
        };
        let Some(hex) = digest.strip_prefix("sha256:") else {
            return false;
        };
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let Some((_, r)) = trimmed.rsplit_once('@') else {
        return false;
    };
    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit())
}

fn yaml_get_on(doc: &Yaml) -> Option<&Yaml> {
    match doc {
        Yaml::Hash(h) => h
            .iter()
            .find(|(k, _)| k.as_str() == Some("on") || matches!(k, Yaml::Boolean(true)))
            .map(|(_, v)| v),
        _ => None,
    }
}

fn has_pull_request_target_trigger(doc: &Yaml) -> bool {
    let Some(on_node) = yaml_get_on(doc) else {
        return false;
    };
    match on_node {
        Yaml::String(s) => s.trim() == "pull_request_target",
        Yaml::Array(arr) => arr
            .iter()
            .any(|v| v.as_str().map(str::trim) == Some("pull_request_target")),
        Yaml::Hash(h) => h
            .iter()
            .any(|(k, _)| k.as_str() == Some("pull_request_target")),
        _ => false,
    }
}

/// Analyze one GitHub Actions workflow YAML document deterministically.
pub fn analyze_github_workflow(rel_path: &str, content: &str) -> Vec<Finding> {
    static EXPR_RE: OnceLock<Regex> = OnceLock::new();
    let expr_re = EXPR_RE.get_or_init(|| {
        Regex::new(r"\$\{\{\s*(github\.event\.[^}]+)\}\}").expect("valid workflow expr regex")
    });

    let Ok(docs) = YamlLoader::load_from_str(content) else {
        return Vec::new();
    };
    let Some(doc) = docs.first() else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    let is_prt = has_pull_request_target_trigger(doc);

    let top_permissions = yaml_get(doc, "permissions");
    let top_has_permissions = top_permissions.is_some();
    if let Some(perm) = top_permissions {
        if perm
            .as_str()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
            == Some("write-all")
        {
            findings.push(make_finding(
                "cicd.gha.missing-or-write-all-permissions",
                "GitHub Actions workflow grants write-all permissions",
                "Setting `permissions: write-all` violates least privilege for GITHUB_TOKEN.",
                Severity::High,
                rel_path,
                find_line(content, "write-all"),
                "CWE-250",
                "permissions: write-all",
                "Declare explicit least-privilege permissions (e.g., `permissions: { contents: read }`).",
            ));
        }
    }

    let Some(jobs) = yaml_get(doc, "jobs").and_then(|j| j.as_hash()) else {
        if !top_has_permissions {
            findings.push(make_finding(
                "cicd.gha.missing-or-write-all-permissions",
                "GitHub Actions workflow is missing explicit permissions block",
                "Without an explicit `permissions:` block, GITHUB_TOKEN inherits repository default permissions.",
                Severity::Medium,
                rel_path,
                1,
                "CWE-250",
                "missing top-level permissions block",
                "Add `permissions: { contents: read }` at workflow level and elevate per job only as required.",
            ));
        }
        return findings;
    };

    let mut all_jobs_define_permissions = !jobs.is_empty();
    for (job_key, job_val) in jobs {
        let job_name = job_key.as_str().unwrap_or("job");
        let job_perm = yaml_get(job_val, "permissions");
        if job_perm.is_none() {
            all_jobs_define_permissions = false;
        } else if let Some(p) = job_perm {
            if p.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() == Some("write-all") {
                findings.push(make_finding(
                    "cicd.gha.missing-or-write-all-permissions",
                    &format!("Job '{job_name}' grants write-all permissions"),
                    "Setting `permissions: write-all` violates least privilege for GITHUB_TOKEN.",
                    Severity::High,
                    rel_path,
                    find_line(content, "write-all"),
                    "CWE-250",
                    "permissions: write-all",
                    "Declare explicit least-privilege permissions (e.g., `contents: read`).",
                ));
            }
        }

        let Some(steps) = yaml_get(job_val, "steps").and_then(|s| s.as_vec()) else {
            continue;
        };

        for step in steps {
            // 1. Check third-party `uses:` SHA pinning
            if let Some(uses) = yaml_get(step, "uses").and_then(|u| u.as_str()) {
                if !is_sha_pinned(uses) {
                    findings.push(make_finding(
                        "cicd.gha.unpinned-action",
                        &format!("Unpinned GitHub Action '{uses}'"),
                        "Third-party action is not pinned to a full 40-character commit SHA.",
                        Severity::Medium,
                        rel_path,
                        find_line(content, uses),
                        "CWE-829",
                        uses,
                        "Pin `uses:` to a full 40-character commit SHA with an optional version comment.",
                    ));
                }

                // 2. Check `pull_request_target` + checkout of untrusted PR head
                if is_prt && uses.starts_with("actions/checkout") {
                    if let Some(with_map) = yaml_get(step, "with") {
                        let ref_val = yaml_get(with_map, "ref")
                            .and_then(|r| r.as_str())
                            .unwrap_or("");
                        let lower_ref = ref_val.to_ascii_lowercase();
                        if lower_ref.contains("pull_request.head")
                            || lower_ref.contains("refs/pull/")
                            || lower_ref.contains("github.head_ref")
                        {
                            findings.push(make_finding(
                                "cicd.gha.pull-request-target-checkout",
                                "pull_request_target checks out untrusted PR head",
                                "Combining `pull_request_target` with checking out the PR head exposes repository secrets and write tokens to untrusted fork code.",
                                Severity::Critical,
                                rel_path,
                                find_line(content, ref_val),
                                "CWE-94",
                                &format!("uses: {uses} | ref: {ref_val}"),
                                "Use `pull_request` instead, or split privileged operations into a separate workflow without checking out untrusted code.",
                            ));
                        }
                    }
                }
            }

            // 3. Check `${{ github.event.* }}` interpolation directly in `run:` blocks
            if let Some(run_script) = yaml_get(step, "run").and_then(|r| r.as_str()) {
                for cap in expr_re.captures_iter(run_script) {
                    let expr = cap.get(0).map(|m| m.as_str()).unwrap_or("");
                    findings.push(make_finding(
                        "cicd.gha.script-injection",
                        "Potential GitHub Actions script injection in run block",
                        "Untrusted `${{ github.event.* }}` expression is interpolated directly into a shell command.",
                        Severity::High,
                        rel_path,
                        find_line(content, expr),
                        "CWE-78",
                        expr,
                        "Pass the expression through a step `env:` variable and reference it double-quoted in the shell script (e.g., `\"$TITLE\"`).",
                    ));
                }
            }
        }
    }

    if !top_has_permissions && !all_jobs_define_permissions {
        findings.push(make_finding(
            "cicd.gha.missing-or-write-all-permissions",
            "GitHub Actions workflow is missing explicit permissions block",
            "Without an explicit `permissions:` block, GITHUB_TOKEN inherits repository default permissions.",
            Severity::Medium,
            rel_path,
            1,
            "CWE-250",
            "missing top-level permissions block",
            "Add `permissions: { contents: read }` at workflow level and elevate per job only as required.",
        ));
    }

    findings
}

/// Analyze one Dockerfile deterministically across all build stages.
pub fn analyze_dockerfile(rel_path: &str, content: &str) -> Vec<Finding> {
    static SECRET_KEY_RE: OnceLock<Regex> = OnceLock::new();
    let secret_key_re = SECRET_KEY_RE.get_or_init(|| {
        Regex::new(r"(?i)(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS)")
            .expect("valid secret key regex")
    });

    let mut findings = Vec::new();
    let mut final_stage_user: Option<(String, i32)> = None;
    let mut seen_from = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = (idx + 1) as i32;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let instr = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest: String = parts.collect::<Vec<_>>().join(" ");

        match instr.as_str() {
            "FROM" => {
                seen_from = true;
                // Reset effective user for each new build stage
                final_stage_user = None;
            }
            "USER" => {
                let user = rest.split(':').next().unwrap_or("").trim().to_string();
                final_stage_user = Some((user, line_no));
            }
            "ADD" => {
                let lower = rest.to_ascii_lowercase();
                if lower.contains("http://") || lower.contains("https://") {
                    findings.push(make_finding(
                        "cicd.docker.remote-add",
                        "Dockerfile uses ADD with a remote URL",
                        "`ADD` fetching remote URLs skips checksum verification and can silently unpack archives.",
                        Severity::Medium,
                        rel_path,
                        line_no,
                        "CWE-829",
                        line,
                        "Download artifacts via `curl`/`wget` with TLS and verify SHA-256 checksums, or use `COPY` from a trusted build stage.",
                    ));
                }
            }
            "ARG" | "ENV" => {
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                let has_pairs = tokens.iter().any(|t| t.contains('='));
                let keys: Vec<&str> = if has_pairs {
                    tokens
                        .iter()
                        .filter_map(|t| t.split_once('=').map(|(k, _)| k.trim()))
                        .filter(|k| !k.is_empty())
                        .collect()
                } else {
                    tokens.first().map(|t| vec![t.trim()]).unwrap_or_default()
                };
                for key in keys {
                    if secret_key_re.is_match(key) {
                        findings.push(make_finding(
                            "cicd.docker.secret-in-arg-env",
                            &format!("Secret-like variable '{key}' passed via Dockerfile {instr}"),
                            "Passing secrets in `ARG` or `ENV` bakes them into image metadata and layer history.",
                            Severity::High,
                            rel_path,
                            line_no,
                            "CWE-798",
                            &format!("{instr} {key}"),
                            "Use BuildKit secret mounts (`RUN --mount=type=secret,id=...`) during build and runtime secret injection.",
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    if seen_from {
        match final_stage_user {
            None => {
                findings.push(make_finding(
                    "cicd.docker.runs-as-root",
                    "Dockerfile runs final stage as root (missing USER)",
                    "No non-root `USER` instruction is set in the final container stage.",
                    Severity::High,
                    rel_path,
                    1,
                    "CWE-250",
                    "missing USER instruction in final stage",
                    "Create an unprivileged user and add `USER <non-root>` in the final stage.",
                ));
            }
            Some((u, ln)) if u == "root" || u == "0" => {
                findings.push(make_finding(
                    "cicd.docker.runs-as-root",
                    "Dockerfile explicitly runs final stage as root",
                    "Running container processes as UID 0 widens blast radius on container escape.",
                    Severity::High,
                    rel_path,
                    ln,
                    "CWE-250",
                    &format!("USER {u}"),
                    "Switch to a non-root numeric UID (e.g., `USER 65534:65534` or an app user) in the final stage.",
                ));
            }
            Some(_) => {}
        }
    }

    findings
}

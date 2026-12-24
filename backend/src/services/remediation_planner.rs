//! Deterministic, prioritized remediation planner.
//!
//! Zero LLM calls. Generates concrete upgrade targets from OSV fixed ranges,
//! provider-specific secret revocation/rotation checklists, and CWE-specific
//! remediation patterns derived strictly from [`CanonicalAuditReport`].

use crate::models::Severity;
use crate::schemas::canonical_audit::CanonicalAuditFinding;
use crate::schemas::report::CanonicalAuditReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationAction {
    pub priority: u32,
    pub canonical_id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub file_path: String,
    pub line_number: i32,
    pub summary: String,
    pub steps: Vec<String>,
    pub fixed_version: Option<String>,
}

fn severity_priority_base(sev: &Severity) -> u32 {
    match sev {
        Severity::Critical => 10,
        Severity::High => 20,
        Severity::Medium => 30,
        Severity::Low => 40,
        Severity::Info => 45,
        Severity::Unknown => 50,
    }
}

/// Build a deterministically sorted list of remediation actions for a report.
pub fn build_remediation_plan(report: &CanonicalAuditReport) -> Vec<RemediationAction> {
    let mut actions: Vec<RemediationAction> = report
        .findings
        .iter()
        .map(remediation_for_finding)
        .collect();
    actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    actions
}

/// Produce one concrete remediation action for a single canonical finding.
pub fn remediation_for_finding(f: &CanonicalAuditFinding) -> RemediationAction {
    let base = severity_priority_base(&f.severity);
    let scanner = f.provenance.scanner.as_str();

    if scanner == "osv" {
        let pkg = f
            .scanner_metadata
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or("package");
        let installed = f
            .scanner_metadata
            .get("installed_version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let fixed = f
            .scanner_metadata
            .get("fixed_versions")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.iter().find_map(|v| v.as_str().map(String::from)))
            .or_else(|| {
                f.scanner_metadata
                    .get("fixed_version")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });

        let (summary, steps) = if let Some(ref target) = fixed {
            (
                format!("Upgrade `{pkg}` from `{installed}` to `{target}` or newer."),
                vec![
                    format!(
                        "Update `{pkg}` in `{}` to version `{target}` (or latest patched release).",
                        f.location.file
                    ),
                    "Regenerate the lockfile and verify transitive resolution.".into(),
                    "Re-run the Firecrow scan to confirm the advisory no longer matches.".into(),
                ],
            )
        } else {
            (
                format!("No fixed version published for `{pkg}@{installed}` yet."),
                vec![
                    format!("Audit whether `{pkg}` is reachable in production code paths."),
                    "Apply upstream workaround, pin alternative maintained package, or isolate execution.".into(),
                    "Track the advisory URL for a patched release.".into(),
                ],
            )
        };

        return RemediationAction {
            priority: base,
            canonical_id: f.id.clone(),
            severity: f.severity.as_str().to_string(),
            category: "dependency".into(),
            title: f.title.clone(),
            file_path: f.location.file.clone(),
            line_number: f.location.line,
            summary,
            steps,
            fixed_version: fixed,
        };
    }

    if scanner == "gitleaks" {
        let rule = f.provenance.rule_id.to_lowercase();
        let (provider, revoke_step) = if rule.contains("aws") {
            ("AWS IAM", "Deactivate and delete the exposed IAM access key in AWS IAM Console / CLI immediately; review CloudTrail for unauthorized use.")
        } else if rule.contains("github") {
            ("GitHub", "Revoke the personal/OAuth/App token in GitHub Settings → Developer settings; review audit log and security events.")
        } else if rule.contains("gcp") || rule.contains("google") {
            ("Google Cloud", "Disable/delete the exposed API key or service-account key in GCP Console; check Cloud Audit Logs.")
        } else if rule.contains("stripe") {
            (
                "Stripe",
                "Roll the exposed secret key in the Stripe Dashboard → Developers → API keys.",
            )
        } else if rule.contains("slack") {
            (
                "Slack",
                "Revoke and regenerate the Slack app/bot token in api.slack.com/apps.",
            )
        } else if rule.contains("openai") {
            (
                "OpenAI",
                "Revoke the API key in platform.openai.com/api-keys and inspect usage logs.",
            )
        } else if rule.contains("private-key") {
            ("PKI / SSH", "Revoke the exposed private key/certificate, rotate authorized_keys/trust stores, and issue a fresh key pair.")
        } else {
            ("Credential Provider", "Revoke and rotate the exposed credential at the issuing provider immediately; inspect access logs.")
        };

        return RemediationAction {
            priority: base,
            canonical_id: f.id.clone(),
            severity: f.severity.as_str().to_string(),
            category: "secret".into(),
            title: f.title.clone(),
            file_path: f.location.file.clone(),
            line_number: f.location.line,
            summary: format!("Rotate exposed {provider} secret detected in `{}:{}`.", f.location.file, f.location.line),
            steps: vec![
                revoke_step.into(),
                format!("Remove the secret from `{}` and move it to a secret manager / environment variable.", f.location.file),
                "Rewrite git history (e.g. git-filter-repo) if committed to a shared branch, and enable pre-commit secret scanning.".into(),
            ],
            fixed_version: None,
        };
    }

    // SAST / CWE-specific deterministic patterns.
    let (summary, steps) = cwe_fix_pattern(f.cwe_id.as_deref());
    RemediationAction {
        priority: base,
        canonical_id: f.id.clone(),
        severity: f.severity.as_str().to_string(),
        category: "sast".into(),
        title: f.title.clone(),
        file_path: f.location.file.clone(),
        line_number: f.location.line,
        summary,
        steps,
        fixed_version: None,
    }
}

fn cwe_fix_pattern(cwe: Option<&str>) -> (String, Vec<String>) {
    match cwe.unwrap_or("") {
        "CWE-89" | "CWE-943" => (
            "Replace string-interpolated SQL/query construction with parameterized bindings.".into(),
            vec![
                "Pass user-controlled values strictly via prepared statement placeholders ($1, ?).".into(),
                "Allowlist dynamic column/table names or sort directions.".into(),
            ],
        ),
        "CWE-78" => (
            "Eliminate shell invocation; pass command arguments as an explicit argv array.".into(),
            vec![
                "Avoid `shell=True`, `sh -c`, or `os.system` on any dynamic input.".into(),
                "Validate allowed binary names and reject leading `-` flag injection.".into(),
            ],
        ),
        "CWE-22" => (
            "Enforce canonical path containment inside the intended base directory.".into(),
            vec![
                "Reject `..`, absolute paths, NUL bytes, and symlinks (`O_NOFOLLOW`).".into(),
                "Canonicalize both root and resolved path and assert `target.starts_with(root)`.".into(),
            ],
        ),
        "CWE-79" => (
            "Escape untrusted output for its exact HTML/JS/attribute context.".into(),
            vec![
                "Use auto-escaping templates or framework JSX bindings instead of raw HTML concatenation.".into(),
                "Apply a strict Content-Security-Policy without `'unsafe-inline'`.".into(),
            ],
        ),
        "CWE-918" => (
            "Restrict outbound URLs to an explicit host allowlist and block private/metadata IPs.".into(),
            vec![
                "Resolve DNS once, reject loopback/RFC1918/link-local/169.254.169.254/IPv6 transition ranges, and pin the validated IP.".into(),
                "Disable automatic HTTP redirects on sensitive outbound clients.".into(),
            ],
        ),
        "CWE-502" => (
            "Replace unsafe deserialization with safe data-only parsing.".into(),
            vec![
                "Use `yaml.safe_load` / JSON with strict schemas instead of `pickle`/`marshal`/`yaml.load`.".into(),
            ],
        ),
        "CWE-327" => (
            "Replace broken hash/cipher algorithms (MD5, SHA-1) with modern primitives.".into(),
            vec![
                "Use SHA-256/SHA-3 for integrity, Argon2id for passwords, and AES-GCM/ChaCha20-Poly1305 for encryption.".into(),
            ],
        ),
        "CWE-330" => (
            "Use a cryptographically secure RNG (`secrets`, `crypto.randomBytes`, `getrandom`) for security tokens.".into(),
            vec![
                "Reserve `random`/`Math.random`/`math/rand` strictly for non-security logic.".into(),
            ],
        ),
        "CWE-798" => (
            "Remove hardcoded credentials from source code and load from runtime secrets.".into(),
            vec![
                "Rotate the credential if it is valid.".into(),
                "Inject via environment variable or secret manager; fail closed if absent.".into(),
            ],
        ),
        "CWE-94" => (
            "Eliminate dynamic code execution (`eval`, `exec`, `new Function`).".into(),
            vec![
                "Replace with explicit dispatch tables or safe structured parsers (`ast.literal_eval`, JSON).".into(),
            ],
        ),
        "CWE-295" => (
            "Enable strict TLS certificate verification on outbound connections.".into(),
            vec![
                "Remove `danger_accept_invalid_certs(true)` / `InsecureSkipVerify: true` / `rejectUnauthorized: false`.".into(),
            ],
        ),
        _ => (
            "Review the flagged code location and apply the least-privilege defensive fix.".into(),
            vec![
                "Validate untrusted inputs against strict schemas/allowlists at the trust boundary.".into(),
                "Add a regression test reproducing the finding before closing.".into(),
            ],
        ),
    }
}

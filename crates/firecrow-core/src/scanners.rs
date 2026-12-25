//! Zero-server deterministic scanner adapters (builtin SAST + optional local
//! `gitleaks`, `semgrep`, `osv-scanner` binaries executed with `.env_clear()`).

use crate::fingerprint::{
    has_known_secret_prefix, is_test_or_fixture_path, redact_secret, shannon_entropy,
    stable_fingerprint,
};
use crate::policy::Policy;
use crate::types::{
    CanonicalReference, ConfidenceBand, Finding, ScannerRunSummary, ScannerStatus, Severity,
};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use walkdir::WalkDir;

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary scratch directory removed on every exit path (including panic).
struct ScopedScratchDir(PathBuf);

impl ScopedScratchDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Apply a strict cleared-environment allowlist to any scanner subprocess so
/// parent credentials (`DATABASE_URL`, API keys, signing keys) never leak.
fn apply_safe_subprocess_env(cmd: &mut Command, scratch: &Path) {
    let safe_path = "/usr/local/bin:/usr/bin:/bin";
    cmd.env_clear()
        .env("PATH", safe_path)
        .env("HOME", scratch)
        .env("TMPDIR", scratch)
        .env("LC_ALL", "C.UTF-8")
        .env("GIT_TERMINAL_PROMPT", "0");
}

pub struct ScannerOutput {
    pub summary: ScannerRunSummary,
    pub findings: Vec<Finding>,
}

// Expose native analyzers under the scanners namespace as well as their
// crate-root modules for ergonomic `scanners::cicd` / `scanners::sbom` imports.
pub use crate::cicd;
pub use crate::sbom;

pub trait ScannerAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput;
}

pub fn resolve_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn rel_path_string(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

struct BuiltinRule {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    severity: Severity,
    cwe: &'static str,
    owasp: &'static str,
    extensions: &'static [&'static str],
    pattern: &'static str,
    remediation: &'static str,
    is_secret: bool,
}

const BUILTIN_RULES: &[BuiltinRule] = &[
    BuiltinRule {
        id: "firecrow.python.sql-injection",
        title: "Possible SQL injection via string concatenation",
        description: "SQL query constructed by concatenating strings inside execute().",
        severity: Severity::High,
        cwe: "CWE-89",
        owasp: "A03:2021",
        extensions: &["py"],
        pattern: r#"\.execute\(\s*(?:"[^"]*"|'[^']*')\s*\+"#,
        remediation: "Use parameterized queries with bound placeholders instead of string concatenation.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.command-injection",
        title: "OS command execution with shell=True",
        description: "subprocess invocation with shell=True allows shell metacharacter injection.",
        severity: Severity::High,
        cwe: "CWE-78",
        owasp: "A03:2021",
        extensions: &["py"],
        pattern: r#"subprocess\.(call|run|Popen|check_output|check_call)\(.*shell\s*=\s*True"#,
        remediation: "Pass an argument list with shell=False and validate untrusted inputs.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.code-injection",
        title: "Dynamic code execution via eval()/exec()",
        description: "Calling eval() or exec() on untrusted input enables arbitrary code execution.",
        severity: Severity::Critical,
        cwe: "CWE-95",
        owasp: "A03:2021",
        extensions: &["py", "js", "ts", "jsx", "tsx"],
        pattern: r#"(?:^|[^.\w])(eval|exec)\s*\("#,
        remediation: "Replace eval/exec with structured parsing (e.g., json.loads or ast.literal_eval).",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.path-traversal",
        title: "Potential path traversal in file open()",
        description: "File path concatenated dynamically in open() without canonical containment check.",
        severity: Severity::High,
        cwe: "CWE-22",
        owasp: "A01:2021",
        extensions: &["py"],
        pattern: r#"\bopen\(\s*(?:"[^"]*"|'[^']*')\s*\+"#,
        remediation: "Resolve and verify the canonical path stays strictly within an allowed base directory.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.unsafe-pickle",
        title: "Unsafe deserialization via pickle.loads()",
        description: "Unpickling untrusted data can execute arbitrary code.",
        severity: Severity::Critical,
        cwe: "CWE-502",
        owasp: "A08:2021",
        extensions: &["py"],
        pattern: r#"\bpickle\.loads?\("#,
        remediation: "Replace pickle with JSON or another safe, non-executable serialization format.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.unsafe-yaml",
        title: "Unsafe YAML load without SafeLoader",
        description: "yaml.load() without SafeLoader can construct arbitrary objects.",
        severity: Severity::High,
        cwe: "CWE-502",
        owasp: "A08:2021",
        extensions: &["py"],
        pattern: r#"\byaml\.load\("#,
        remediation: "Use yaml.safe_load() instead of yaml.load().",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.weak-hash",
        title: "Weak cryptographic hash algorithm (MD5/SHA-1)",
        description: "MD5 and SHA-1 are collision-prone and unsuitable for password or integrity hashing.",
        severity: Severity::Medium,
        cwe: "CWE-327",
        owasp: "A02:2021",
        extensions: &["py"],
        pattern: r#"hashlib\.(md5|sha1)\("#,
        remediation: "Use SHA-256/SHA-3 for digests or Argon2id/scrypt/bcrypt for passwords.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.weak-random",
        title: "Non-cryptographic PRNG (random module)",
        description: "Python's random module is predictable and unsuitable for security tokens.",
        severity: Severity::Low,
        cwe: "CWE-330",
        owasp: "A02:2021",
        extensions: &["py"],
        pattern: r#"\brandom\.(randint|random|randrange|choice)\("#,
        remediation: "Use the secrets module for tokens, nonces, or security-sensitive randomness.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.ssrf-urlopen",
        title: "Potential SSRF via urllib.request.urlopen()",
        description: "Outbound HTTP fetch with dynamic URL requires scheme/host/IP allowlisting.",
        severity: Severity::High,
        cwe: "CWE-918",
        owasp: "A10:2021",
        extensions: &["py"],
        pattern: r#"urllib\.request\.urlopen\("#,
        remediation: "Validate scheme, hostname, and resolved IP against a strict allowlist; block private/metadata ranges.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.python.xss-response-write",
        title: "Potential XSS via unescaped HTML concatenation",
        description: "Dynamic data concatenated into an HTML response body without escaping.",
        severity: Severity::Medium,
        cwe: "CWE-79",
        owasp: "A03:2021",
        extensions: &["py"],
        pattern: r#"response\.write\(\s*(?:"<[a-zA-Z]+>[^"]*"|'<[a-zA-Z]+>[^']*')\s*\+"#,
        remediation: "HTML-escape dynamic values or use a template engine with auto-escaping.",
        is_secret: false,
    },
    BuiltinRule {
        id: "firecrow.secret.hardcoded-credential",
        title: "Hardcoded secret or API token detected",
        description: "High-signal credential pattern committed directly in source code.",
        severity: Severity::Critical,
        cwe: "CWE-798",
        owasp: "A07:2021",
        extensions: &["py", "js", "ts", "jsx", "tsx", "rs", "go", "env", "yml", "yaml", "toml", "json"],
        pattern: r#"(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|(?i)(?:^|[^.\w]|_)(?:password|api_token|secret_key|aws_secret_access_key)\s*=\s*["'][^"'{}]{8,}["'])"#,
        remediation: "Revoke the exposed credential immediately and load secrets from environment or KMS.",
        is_secret: true,
    },
];

pub struct BuiltinSastScanner;

impl ScannerAdapter for BuiltinSastScanner {
    fn id(&self) -> &'static str {
        "builtin_sast"
    }

    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput {
        static COMPILED: OnceLock<Vec<Regex>> = OnceLock::new();
        let regexes = COMPILED.get_or_init(|| {
            BUILTIN_RULES
                .iter()
                .map(|r| Regex::new(r.pattern).expect("builtin rule regex must compile"))
                .collect()
        });

        let mut findings = Vec::new();
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = rel_path_string(root, entry.path());
            if policy.is_excluded(&rel) {
                continue;
            }
            let ext = entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > 1024 * 1024 {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(entry.path()) else {
                continue;
            };

            let in_test = is_test_or_fixture_path(&rel);
            for (line_idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                for (rule, re) in BUILTIN_RULES.iter().zip(regexes.iter()) {
                    if !rule.extensions.contains(&ext.as_str()) {
                        continue;
                    }
                    if !re.is_match(line) {
                        continue;
                    }
                    let evidence = if rule.is_secret {
                        redact_secret(trimmed, 300)
                    } else {
                        trimmed.chars().take(300).collect()
                    };
                    let confidence = if rule.is_secret
                        && (has_known_secret_prefix(line) || shannon_entropy(trimmed) >= 3.8)
                    {
                        ConfidenceBand::High
                    } else if in_test {
                        ConfidenceBand::Low
                    } else {
                        ConfidenceBand::Medium
                    };
                    let fp = stable_fingerprint(&rel, rule.id, Some(rule.cwe), &evidence);
                    findings.push(Finding {
                        fingerprint: fp,
                        scanner: "builtin_sast".into(),
                        rule_id: rule.id.into(),
                        title: rule.title.into(),
                        description: rule.description.into(),
                        severity: rule.severity,
                        confidence,
                        file_path: rel.clone(),
                        line_number: (line_idx + 1) as i32,
                        cwe_id: Some(rule.cwe.into()),
                        owasp_category: Some(rule.owasp.into()),
                        evidence,
                        remediation: Some(rule.remediation.into()),
                        references: Vec::new(),
                        metadata: BTreeMap::new(),
                    });
                }
            }
        }

        let status = if findings.is_empty() {
            ScannerStatus::SuccessClean
        } else {
            ScannerStatus::SuccessFindings
        };
        ScannerOutput {
            summary: ScannerRunSummary {
                scanner: "builtin_sast".into(),
                status,
                finding_count: findings.len(),
                detail: None,
            },
            findings,
        }
    }
}

pub struct GitleaksScanner;

impl ScannerAdapter for GitleaksScanner {
    fn id(&self) -> &'static str {
        "gitleaks"
    }

    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput {
        let Some(bin) = resolve_bin("gitleaks") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "gitleaks".into(),
                    status: ScannerStatus::Unavailable,
                    finding_count: 0,
                    detail: Some("gitleaks binary not found on PATH".into()),
                },
                findings: Vec::new(),
            };
        };
        let Ok(scratch) = ScopedScratchDir::new("firecrow-gl") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "gitleaks".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed creating isolated gitleaks scratch dir".into()),
                },
                findings: Vec::new(),
            };
        };
        let report_path = scratch.path().join("gitleaks.json");
        let mut cmd = Command::new(bin);
        apply_safe_subprocess_env(&mut cmd, scratch.path());
        let out = cmd
            .args([
                "detect",
                "--no-git",
                "--source",
                &root.to_string_lossy(),
                "--report-format",
                "json",
                "--report-path",
                &report_path.to_string_lossy(),
                "--exit-code",
                "1",
                "--log-level=error",
            ])
            .output();
        let raw = std::fs::read_to_string(&report_path).unwrap_or_default();

        let Ok(out) = out else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "gitleaks".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed executing gitleaks".into()),
                },
                findings: Vec::new(),
            };
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "gitleaks".into(),
                    status: if out.status.success() {
                        ScannerStatus::SuccessClean
                    } else {
                        ScannerStatus::Failed
                    },
                    finding_count: 0,
                    detail: if out.status.success() {
                        None
                    } else {
                        Some("gitleaks exited non-zero without report".into())
                    },
                },
                findings: Vec::new(),
            };
        }
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "gitleaks".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("unparseable gitleaks JSON report".into()),
                },
                findings: Vec::new(),
            };
        };

        let mut findings = Vec::new();
        for item in items {
            let file_raw = item.get("File").and_then(|v| v.as_str()).unwrap_or("");
            let rel = rel_path_string(root, Path::new(file_raw));
            if policy.is_excluded(&rel) {
                continue;
            }
            let rule_id = item
                .get("RuleID")
                .and_then(|v| v.as_str())
                .unwrap_or("generic-secret");
            let line = item.get("StartLine").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
            let evidence = redact_secret(
                item.get("Match")
                    .and_then(|v| v.as_str())
                    .unwrap_or("[REDACTED]"),
                300,
            );
            let fp = stable_fingerprint(&rel, rule_id, Some("CWE-798"), &evidence);
            findings.push(Finding {
                fingerprint: fp,
                scanner: "gitleaks".into(),
                rule_id: rule_id.into(),
                title: item
                    .get("Description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Exposed secret detected")
                    .into(),
                description: format!("Gitleaks rule '{rule_id}' detected a hardcoded secret."),
                severity: Severity::Critical,
                confidence: ConfidenceBand::High,
                file_path: rel,
                line_number: line.max(1),
                cwe_id: Some("CWE-798".into()),
                owasp_category: Some("A07:2021".into()),
                evidence,
                remediation: Some(
                    "Revoke the exposed secret and migrate to runtime secret injection.".into(),
                ),
                references: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }

        let status = if findings.is_empty() {
            ScannerStatus::SuccessClean
        } else {
            ScannerStatus::SuccessFindings
        };
        ScannerOutput {
            summary: ScannerRunSummary {
                scanner: "gitleaks".into(),
                status,
                finding_count: findings.len(),
                detail: None,
            },
            findings,
        }
    }
}

pub struct OsvScanner;

impl ScannerAdapter for OsvScanner {
    fn id(&self) -> &'static str {
        "osv"
    }

    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput {
        let Some(bin) = resolve_bin("osv-scanner") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "osv".into(),
                    status: ScannerStatus::Unavailable,
                    finding_count: 0,
                    detail: Some("osv-scanner binary not found on PATH".into()),
                },
                findings: Vec::new(),
            };
        };

        let Ok(scratch) = ScopedScratchDir::new("firecrow-osv") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "osv".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed creating isolated osv scratch dir".into()),
                },
                findings: Vec::new(),
            };
        };
        let mut cmd = Command::new(bin);
        apply_safe_subprocess_env(&mut cmd, scratch.path());
        let out = cmd
            .args([
                "scan",
                "source",
                "-r",
                &root.to_string_lossy(),
                "--format",
                "json",
            ])
            .output();
        let Ok(out) = out else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "osv".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed executing osv-scanner".into()),
                },
                findings: Vec::new(),
            };
        };
        let raw = String::from_utf8_lossy(&out.stdout);
        let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "osv".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("unparseable osv-scanner JSON output".into()),
                },
                findings: Vec::new(),
            };
        };

        let mut findings = Vec::new();
        if let Some(results) = val.get("results").and_then(|v| v.as_array()) {
            for r in results {
                let src_path = r
                    .get("source")
                    .and_then(|s| s.get("path"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let rel = rel_path_string(root, Path::new(src_path));
                if policy.is_excluded(&rel) {
                    continue;
                }
                for pkg_entry in r
                    .get("packages")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    let pkg = pkg_entry
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let ver = pkg_entry
                        .get("package")
                        .and_then(|p| p.get("version"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    for v in pkg_entry
                        .get("vulnerabilities")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                    {
                        let adv_id = v
                            .get("id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("OSV-UNKNOWN");
                        let summary = v
                            .get("summary")
                            .and_then(|x| x.as_str())
                            .unwrap_or("Known vulnerable dependency");
                        let evidence = format!("{pkg}@{ver} affected by {adv_id}");
                        let fp = stable_fingerprint(&rel, adv_id, Some("CWE-1395"), &evidence);
                        let mut meta = BTreeMap::new();
                        meta.insert("package".into(), serde_json::json!(pkg));
                        meta.insert("installed_version".into(), serde_json::json!(ver));
                        findings.push(Finding {
                            fingerprint: fp,
                            scanner: "osv".into(),
                            rule_id: adv_id.into(),
                            title: format!("{pkg}@{ver}: {summary}"),
                            description: summary.into(),
                            severity: Severity::High,
                            confidence: ConfidenceBand::High,
                            file_path: rel.clone(),
                            line_number: 1,
                            cwe_id: Some("CWE-1395".into()),
                            owasp_category: Some("A06:2021".into()),
                            evidence,
                            remediation: Some(format!(
                                "Upgrade `{pkg}` in `{rel}` to a patched version."
                            )),
                            references: vec![CanonicalReference {
                                reference_type: "advisory".into(),
                                url: format!("https://osv.dev/vulnerability/{adv_id}"),
                            }],
                            metadata: meta,
                        });
                    }
                }
            }
        }

        let status = if findings.is_empty() {
            ScannerStatus::SuccessClean
        } else {
            ScannerStatus::SuccessFindings
        };
        ScannerOutput {
            summary: ScannerRunSummary {
                scanner: "osv".into(),
                status,
                finding_count: findings.len(),
                detail: None,
            },
            findings,
        }
    }
}

pub struct SemgrepScanner;

impl ScannerAdapter for SemgrepScanner {
    fn id(&self) -> &'static str {
        "semgrep"
    }

    fn scan(&self, root: &Path, policy: &Policy) -> ScannerOutput {
        let Some(bin) = resolve_bin("semgrep") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "semgrep".into(),
                    status: ScannerStatus::Unavailable,
                    finding_count: 0,
                    detail: Some("semgrep binary not found on PATH".into()),
                },
                findings: Vec::new(),
            };
        };

        let rules_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../backend/scanners/semgrep/firecrow-sast.yml");
        if !rules_path.is_file() {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "semgrep".into(),
                    status: ScannerStatus::Unavailable,
                    finding_count: 0,
                    detail: Some(
                        "pinned local semgrep ruleset not found (refusing remote auto config)"
                            .into(),
                    ),
                },
                findings: Vec::new(),
            };
        }
        let config_arg = rules_path.to_string_lossy().into_owned();

        let Ok(scratch) = ScopedScratchDir::new("firecrow-sg") else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "semgrep".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed creating isolated semgrep scratch dir".into()),
                },
                findings: Vec::new(),
            };
        };
        let mut cmd = Command::new(bin);
        apply_safe_subprocess_env(&mut cmd, scratch.path());
        let out = cmd
            .args([
                "scan",
                "--config",
                &config_arg,
                "--json",
                "--quiet",
                "--no-git-ignore",
                "--disable-version-check",
                "--metrics=off",
                &root.to_string_lossy(),
            ])
            .output();

        let Ok(out) = out else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "semgrep".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("failed executing semgrep".into()),
                },
                findings: Vec::new(),
            };
        };

        let raw = String::from_utf8_lossy(&out.stdout);
        let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
            return ScannerOutput {
                summary: ScannerRunSummary {
                    scanner: "semgrep".into(),
                    status: ScannerStatus::Failed,
                    finding_count: 0,
                    detail: Some("unparseable semgrep JSON output".into()),
                },
                findings: Vec::new(),
            };
        };

        let mut findings = Vec::new();
        for r in val
            .get("results")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let file_raw = r.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let rel = rel_path_string(root, Path::new(file_raw));
            if policy.is_excluded(&rel) {
                continue;
            }
            let rule_id = r
                .get("check_id")
                .and_then(|v| v.as_str())
                .unwrap_or("semgrep-rule");
            let line = r
                .get("start")
                .and_then(|s| s.get("line"))
                .and_then(|v| v.as_i64())
                .unwrap_or(1) as i32;
            let extra = r.get("extra");
            let msg = extra
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("Semgrep static analysis finding");
            let sev_raw = extra
                .and_then(|e| e.get("severity"))
                .and_then(|v| v.as_str())
                .unwrap_or("WARNING");
            let severity = match sev_raw.to_ascii_uppercase().as_str() {
                "ERROR" => Severity::High,
                "WARNING" => Severity::Medium,
                "INFO" => Severity::Low,
                _ => Severity::Medium,
            };
            let lines_text = extra
                .and_then(|e| e.get("lines"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let cwe_id = extra
                .and_then(|e| e.get("metadata"))
                .and_then(|m| m.get("cwe"))
                .and_then(|c| {
                    c.as_str().map(String::from).or_else(|| {
                        c.as_array()
                            .and_then(|a| a.first()?.as_str().map(String::from))
                    })
                })
                .map(|s| s.split(':').next().unwrap_or(&s).trim().to_string());
            let owasp = extra
                .and_then(|e| e.get("metadata"))
                .and_then(|m| m.get("owasp"))
                .and_then(|o| {
                    o.as_str().map(String::from).or_else(|| {
                        o.as_array()
                            .and_then(|a| a.first()?.as_str().map(String::from))
                    })
                });
            let evidence = redact_secret(lines_text.trim(), 300);
            let fp = stable_fingerprint(&rel, rule_id, cwe_id.as_deref(), &evidence);
            findings.push(Finding {
                fingerprint: fp,
                scanner: "semgrep".into(),
                rule_id: rule_id.into(),
                title: msg.into(),
                description: msg.into(),
                severity,
                confidence: ConfidenceBand::Medium,
                file_path: rel,
                line_number: line.max(1),
                cwe_id,
                owasp_category: owasp,
                evidence,
                remediation: None,
                references: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }

        let status = if findings.is_empty() {
            ScannerStatus::SuccessClean
        } else {
            ScannerStatus::SuccessFindings
        };
        ScannerOutput {
            summary: ScannerRunSummary {
                scanner: "semgrep".into(),
                status,
                finding_count: findings.len(),
                detail: None,
            },
            findings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_subprocess_env_clears_secrets_and_sets_allowlist() {
        let scratch = ScopedScratchDir::new("firecrow-env-test").expect("scratch");
        let scratch_path = scratch.path().to_path_buf();
        let mut cmd = Command::new("sh");
        apply_safe_subprocess_env(&mut cmd, &scratch_path);
        let envs: BTreeMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|x| x.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs.get("LC_ALL").and_then(|v| v.as_deref()),
            Some("C.UTF-8")
        );
        assert_eq!(
            envs.get("GIT_TERMINAL_PROMPT").and_then(|v| v.as_deref()),
            Some("0")
        );
        assert!(envs.contains_key("PATH"));
        assert!(envs.contains_key("HOME"));
        assert!(envs.contains_key("TMPDIR"));
        assert!(!envs.contains_key("DATABASE_URL"));
        assert!(!envs.contains_key("SECRET_KEY"));
        drop(scratch);
        assert!(
            !scratch_path.exists(),
            "RAII scratch dir must be deleted on drop"
        );
    }
}

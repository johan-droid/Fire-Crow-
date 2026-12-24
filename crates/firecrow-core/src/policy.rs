//! Policy-as-Code loader and evaluator (`.firecrow.toml`).
//!
//! Enforces required `reason` and `expires_on` (`YYYY-MM-DD`) on every
//! fingerprint suppression, and surfaces expired suppressions as explicit
//! warnings (never silently ignored).

use crate::types::{ExpiredSuppressionWarning, Finding, Severity};
use chrono::NaiveDate;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed reading policy file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed parsing policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid policy: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerToggles {
    #[serde(default = "default_true")]
    pub builtin_sast: bool,
    #[serde(default = "default_true")]
    pub gitleaks: bool,
    #[serde(default = "default_true")]
    pub semgrep: bool,
    #[serde(default = "default_true")]
    pub osv: bool,
    #[serde(default = "default_true")]
    pub cicd: bool,
}

impl Default for ScannerToggles {
    fn default() -> Self {
        Self {
            builtin_sast: true,
            gitleaks: true,
            semgrep: true,
            osv: true,
            cicd: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suppression {
    pub fingerprint: String,
    pub reason: String,
    pub expires_on: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub fail_on: Option<String>,
    #[serde(default)]
    pub scanners: ScannerToggles,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub suppressions: Vec<Suppression>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyOutcome {
    pub active_findings: Vec<Finding>,
    pub suppressed_findings: Vec<Finding>,
    pub expired_suppressions: Vec<ExpiredSuppressionWarning>,
    pub warnings: Vec<String>,
    pub breached: bool,
    pub breach_count: usize,
}

impl Policy {
    pub fn load_from_path(path: &Path) -> Result<Self, PolicyError> {
        let raw = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse_toml(&raw)
    }

    pub fn parse_toml(raw: &str) -> Result<Self, PolicyError> {
        let policy: Policy = toml::from_str(raw)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if let Some(ref level) = self.fail_on {
            if Severity::parse(level).is_none() {
                return Err(PolicyError::Validation(format!(
                    "unknown fail_on severity '{level}'; expected critical|high|medium|low"
                )));
            }
        }
        for (idx, s) in self.suppressions.iter().enumerate() {
            if s.fingerprint.trim().is_empty() {
                return Err(PolicyError::Validation(format!(
                    "suppressions[{idx}].fingerprint must not be empty"
                )));
            }
            if s.reason.trim().is_empty() {
                return Err(PolicyError::Validation(format!(
                    "suppressions[{idx}] ({}) requires a non-empty 'reason'",
                    s.fingerprint
                )));
            }
            if NaiveDate::parse_from_str(s.expires_on.trim(), "%Y-%m-%d").is_err() {
                return Err(PolicyError::Validation(format!(
                    "suppressions[{idx}] ({}) requires 'expires_on' in YYYY-MM-DD format, got '{}'",
                    s.fingerprint, s.expires_on
                )));
            }
        }
        for pat in &self.exclude_paths {
            glob_to_regex(pat)?;
        }
        Ok(())
    }

    /// True if the repo-relative path matches any configured `exclude_paths` glob.
    pub fn is_excluded(&self, rel_path: &str) -> bool {
        let normalized = rel_path.replace('\\', "/");
        let trimmed = normalized.trim_start_matches("./");
        self.exclude_paths.iter().any(|pat| {
            glob_to_regex(pat)
                .map(|re| re.is_match(trimmed))
                .unwrap_or(false)
        })
    }

    /// Apply suppressions (warning on expired ones and keeping them active)
    /// and check severity threshold breaches.
    pub fn evaluate(
        &self,
        findings: Vec<Finding>,
        today: NaiveDate,
        fail_on_override: Option<Severity>,
    ) -> PolicyOutcome {
        let mut by_fp: BTreeMap<&str, &Suppression> = BTreeMap::new();
        for s in &self.suppressions {
            by_fp.insert(s.fingerprint.trim(), s);
        }

        let mut active_findings = Vec::new();
        let mut suppressed_findings = Vec::new();
        let mut expired_suppressions = Vec::new();
        let mut warnings = Vec::new();

        for s in &self.suppressions {
            if let Ok(exp) = NaiveDate::parse_from_str(s.expires_on.trim(), "%Y-%m-%d") {
                if exp < today {
                    let message = format!(
                        "suppression expired on {} for '{}' (reason: {}) — finding remains active",
                        s.expires_on, s.fingerprint, s.reason
                    );
                    warnings.push(message.clone());
                    expired_suppressions.push(ExpiredSuppressionWarning {
                        fingerprint: s.fingerprint.clone(),
                        reason: s.reason.clone(),
                        expires_on: s.expires_on.clone(),
                        message,
                    });
                }
            }
        }

        for f in findings {
            if let Some(sup) = by_fp.get(f.fingerprint.as_str()) {
                if let Ok(exp) = NaiveDate::parse_from_str(sup.expires_on.trim(), "%Y-%m-%d") {
                    if exp >= today {
                        suppressed_findings.push(f);
                        continue;
                    }
                }
            }
            active_findings.push(f);
        }

        let threshold =
            fail_on_override.or_else(|| self.fail_on.as_deref().and_then(Severity::parse));
        let breach_count = match threshold {
            Some(th) => active_findings
                .iter()
                .filter(|f| f.severity.rank() >= th.rank())
                .count(),
            None => 0,
        };

        PolicyOutcome {
            active_findings,
            suppressed_findings,
            expired_suppressions,
            warnings,
            breached: breach_count > 0,
            breach_count,
        }
    }

    pub fn starter_toml() -> &'static str {
        r#"# Firecrow Policy-as-Code (.firecrow.toml)
# Deterministic local + CI scan policy. Zero LLM calls.

# Fail CI when any new finding meets or exceeds this severity:
# critical | high | medium | low
fail_on = "high"

# Repo-relative glob patterns excluded from scanning
exclude_paths = [
  "node_modules/**",
  "target/**",
  "dist/**",
  "**/fixtures/**",
]

[scanners]
builtin_sast = true
gitleaks = true
semgrep = true
osv = true
cicd = true

# Time-bounded fingerprint suppressions.
# Both `reason` and `expires_on` (YYYY-MM-DD) are REQUIRED.
# Expired suppressions emit a warning and keep the finding active.
# [[suppressions]]
# fingerprint = "fc-fp-v1:replace-with-fingerprint"
# reason = "Accepted risk pending Q1 refactor"
# expires_on = "2027-03-31"
"#
    }
}

/// Convert a simple glob (`**`, `*`, `?`) into an anchored regex.
pub fn glob_to_regex(glob: &str) -> Result<Regex, PolicyError> {
    let mut out = String::from("^");
    let chars: Vec<char> = glob.replace('\\', "/").chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    out.push_str(".*");
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                    }
                    continue;
                }
                out.push_str("[^/]*");
            }
            '?' => out.push_str("[^/]"),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' => {
                out.push('\\');
                out.push(chars[i]);
            }
            c => out.push(c),
        }
        i += 1;
    }
    out.push('$');
    Regex::new(&out).map_err(|e| PolicyError::Validation(format!("invalid glob '{glob}': {e}")))
}

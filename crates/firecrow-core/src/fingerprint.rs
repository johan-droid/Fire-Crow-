//! Deterministic commit-stable fingerprinting, entropy checks, and redaction.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Compute a deterministic, line-shift-stable SHA-256 fingerprint from:
/// normalized relative path + rule/symbol id + CWE + whitespace-normalized context hash.
pub fn stable_fingerprint(
    file_path: &str,
    rule_id: &str,
    cwe_id: Option<&str>,
    evidence: &str,
) -> String {
    let norm_path = file_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_lowercase();
    let norm_rule = rule_id.trim().to_lowercase();
    let norm_cwe = cwe_id.unwrap_or("").trim().to_uppercase();
    let context_hash = normalized_context_hash(evidence);

    let mut hasher = Sha256::new();
    hasher.update(b"firecrow-fp-v1|");
    hasher.update(norm_path.as_bytes());
    hasher.update(b"|");
    hasher.update(norm_rule.as_bytes());
    hasher.update(b"|");
    hasher.update(norm_cwe.as_bytes());
    hasher.update(b"|");
    hasher.update(context_hash.as_bytes());
    format!("fc-fp-v1:{}", hex::encode(hasher.finalize()))
}

/// Hash evidence with collapsed whitespace so formatting-only edits keep fingerprints stable.
pub fn normalized_context_hash(snippet: &str) -> String {
    let collapsed: String = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut hasher = Sha256::new();
    hasher.update(collapsed.as_bytes());
    hex::encode(hasher.finalize())
}

/// True when a repository-relative path clearly resides in test, spec, mock, or fixture trees.
pub fn is_test_or_fixture_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    lower.split('/').any(|seg| {
        matches!(
            seg,
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "fixtures"
                | "test-fixtures"
                | "testdata"
                | "mocks"
                | "__mocks__"
                | "examples"
                | "example"
                | "docs"
        )
    }) || lower.ends_with("_test.go")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.js")
}

/// Compute Shannon entropy (bits per character) for secret-signal calibration.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Known high-confidence secret provider token prefixes.
pub fn has_known_secret_prefix(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "AKIA",
        "ASIA",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "sk_live_",
        "rk_live_",
        "sk-",
        "AIza",
        "-----BEGIN ",
    ];
    PREFIXES.iter().any(|p| text.contains(p))
}

/// Redact common credential patterns before persisting or emitting findings.
pub fn redact_secret(text: &str, max_chars: usize) -> String {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let regexes = PATTERNS.get_or_init(|| {
        [
            r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----",
            r"(?:AKIA|ASIA)[0-9A-Z]{16}",
            r"gh[pousr]_[A-Za-z0-9_]{16,}",
            r"github_pat_[A-Za-z0-9_]{20,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
            r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
            r"sk-[A-Za-z0-9_-]{20,}",
            r"AIza[0-9A-Za-z_-]{20,}",
            r#"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*["'][^"']{6,}["']"#,
        ]
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect()
    });
    let mut out = text.to_string();
    for re in regexes {
        out = re.replace_all(&out, "[REDACTED]").into_owned();
    }
    if out.chars().count() > max_chars {
        out.chars().take(max_chars).collect()
    } else {
        out
    }
}

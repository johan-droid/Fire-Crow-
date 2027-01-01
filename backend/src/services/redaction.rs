use regex::Regex;
use std::sync::OnceLock;

const CREDENTIAL_ASSIGNMENT_PATTERNS: [&str; 26] = [
    r#"(?i)["']?(?:password|passwd|pwd)["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\S+)"#,
    r#"(?i)["']?(?:access_token|refresh_token|auth_token|oauth_token|api_token|token)["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\S+)"#,
    r#"(?i)["']?(?:client_secret|secret_key|encryption_key|secret)["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\S+)"#,
    r#"(?i)["']?(?:api[_-]?key|apikey)["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\S+)"#,
    r#"(?i)["']?authorization["']?\s*[=:]\s*(?:["']?AWS4-HMAC-SHA256\s+[^"'\r\n]+|["']?(?:(?:bearer|basic|token|digest)\s+)?[^\s"',}\r\n]+)"#,
    r#"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"#,
    r#"(?i)\b(?:basic|digest)\s+[A-Za-z0-9._~+/=-]{8,}"#,
    r#"AKIA[0-9A-Z]{16}"#,
    r#"ASIA[0-9A-Z]{16}"#,
    r#"gh[pousr]_[A-Za-z0-9]{20,}"#,
    r#"github_pat_[A-Za-z0-9_]{22,}"#,
    // Phase 4: additional high-signal provider/key shapes.
    r#"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#,
    r#"xox[baprs]-[A-Za-z0-9-]{10,}"#,
    r#"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"#,
    r#"sk-(?:ant-)?[A-Za-z0-9_-]{20,}"#,
    r#"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"#,
    // URL-embedded credentials (e.g., https://user:pass@host, https://token@host, postgres://user:pass@host/db)
    r#"(?i)\b(?:https?|postgres(?:ql)?|mysql|mariadb|mssql|cockroachdb|redis|rediss|mongodb(?:\+srv)?|amqps?|ldaps?|ftps?|sftp|ssh|git|smtps?|wss?)://[^/\s@]+@"#,
    // Additional provider token formats
    r#"AIza[0-9A-Za-z_-]{35}"#,
    r#"re_[A-Za-z0-9_]{20,}"#,
    r#"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"#,
    r#"glpat-[A-Za-z0-9_-]{20,}"#,
    r#"hf_[A-Za-z0-9]{20,}"#,
    r#"(?:npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,})"#,
    // Truncated header-only private keys (no closing END line)
    r#"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n(?:[A-Za-z0-9+/=_-]+|[A-Za-z0-9_-]+:\s*[^\r\n]+))*[^\r\n]*"#,
    // Additional cloud/SaaS provider token prefixes
    r#"(?:ya29\.[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|sbp_[A-Za-z0-9]{20,}|lin_api_[A-Za-z0-9]{20,}|dapi[a-f0-9]{24,}|glc_[A-Za-z0-9+/=_-]{20,})"#,
    // Cookie / Set-Cookie headers
    r#"(?i)["']?(?:set-)?cookie["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\r\n]+)"#,
];

fn credential_regexes() -> &'static Vec<Regex> {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        CREDENTIAL_ASSIGNMENT_PATTERNS
            .iter()
            .filter_map(|p| Regex::new(p).ok())
            .collect()
    })
}

fn redact_rules() -> &'static Vec<(Regex, &'static str)> {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: [(&str, &str); 27] = [
            (CREDENTIAL_ASSIGNMENT_PATTERNS[0], "password=[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[1], "token=[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[2], "secret=[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[3], "api_key=[REDACTED]"),
            (
                CREDENTIAL_ASSIGNMENT_PATTERNS[4],
                "authorization: [REDACTED]",
            ),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[5], "bearer [REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[6], "[AUTH_REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[7], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[8], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[9], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[10], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[11], "[PRIVATE_KEY_REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[12], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[13], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[14], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[15], "[JWT_REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[16], "[URL_CREDS_REDACTED]@"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[17], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[18], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[19], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[20], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[21], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[22], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[23], "[PRIVATE_KEY_REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[24], "[REDACTED]"),
            (CREDENTIAL_ASSIGNMENT_PATTERNS[25], "cookie: [REDACTED]"),
            (r"[A-Za-z0-9+/_-]{40,}={0,2}", "[BASE64_REDACTED]"),
        ];
        specs
            .iter()
            .filter_map(|(p, r)| Regex::new(p).ok().map(|re| (re, *r)))
            .collect()
    })
}

/// Whether text contains a high-precision credential assignment.
///
/// This is a validation gate, not a redactor: it deliberately excludes the
/// broad base64 pattern used by [`redact_text`], so legitimate hashes and
/// encoded payloads are not treated as leaked secrets.
pub fn contains_known_credential_assignment(text: &str) -> bool {
    credential_regexes().iter().any(|re| re.is_match(text))
}

/// Truncates `s` to at most `max` bytes, backing off to the nearest UTF-8
/// character boundary.
///
/// `String::truncate` panics when `max` splits a multi-byte character, and
/// every caller here feeds it attacker-controlled text (scanner stderr,
/// report snippets) — the panic would be remotely reachable.
pub fn truncate_at_char_boundary(s: &mut String, max: usize) {
    if s.len() > max {
        let end = s.as_str().floor_char_boundary(max);
        s.truncate(end);
    }
}

pub fn redact_text(text: &str, max_length: usize) -> String {
    let mut result = text.to_string();
    for (re, replacement) in redact_rules() {
        result = re.replace_all(&result, *replacement).to_string();
    }
    if max_length > 0 && result.len() > max_length {
        truncate_at_char_boundary(&mut result, max_length);
        result.push_str("... [truncated]");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{redact_text, truncate_at_char_boundary};

    /// A 300-char multibyte string truncated to a byte length that splits a
    /// character must not panic and must stay within the byte budget.
    #[test]
    fn truncate_multibyte_never_panics_and_respects_limit() {
        let mut s = "é".repeat(300); // 600 bytes
        let max = 451; // splits the 226th char (odd byte index)
        truncate_at_char_boundary(&mut s, max);
        assert!(s.len() <= max);
        assert_eq!(s, "é".repeat(225)); // backed off to byte 450
    }

    /// Same guarantee through the public redaction entry point, including the
    /// truncation marker.
    #[test]
    fn redact_text_multibyte_truncation_no_panic() {
        let text = "日".repeat(300); // 900 bytes, 3 bytes/char
        let out = redact_text(&text, 401); // splits a char if unguarded
        assert!(out.len() <= 401 + "... [truncated]".len());
        let kept = out.trim_end_matches("... [truncated]");
        assert!(text.starts_with(kept), "kept must be a prefix of input");
    }

    #[test]
    fn truncate_empty_string_is_noop() {
        let mut s = String::new();
        truncate_at_char_boundary(&mut s, 0);
        assert!(s.is_empty());
        truncate_at_char_boundary(&mut s, 10);
        assert!(s.is_empty());
    }

    #[test]
    fn truncate_exact_boundary_is_noop() {
        let mut s = "é".repeat(10); // exactly 20 bytes
        truncate_at_char_boundary(&mut s, 20);
        assert_eq!(s, "é".repeat(10));
        // Exact-limit input is not truncated at all by redact_text either.
        let out = redact_text(&s, 20);
        assert!(!out.contains("[truncated]"));
    }
}

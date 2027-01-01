//! Safe HTTP Request & Response Audit Logger Middleware
//! Redacts all security keys, secrets, passwords, tokens, and authorization headers,
//! while printing clean, unbuffered, color-coded HTTP traffic logs for AI flaw analysis.

use crate::middleware::cloudflare::{peer_ip_of, resolve_client_ip};
use axum::{
    body::{to_bytes, Body, HttpBody},
    extract::Request,
    middleware::Next,
    response::Response,
};
use std::time::Instant;
use tracing::info;

/// Recursively redacts sensitive keys in JSON payloads
pub fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                let k_lower = key.to_lowercase();
                if k_lower.contains("password")
                    || k_lower.contains("secret")
                    || k_lower.contains("token")
                    || k_lower.contains("auth")
                    || k_lower.contains("cookie")
                    || k_lower.contains("key")
                    || k_lower.contains("credential")
                    || k_lower.contains("p256dh")
                    || k_lower.contains("private")
                    // Phase 20: request bodies carry user PII and finding
                    // evidence. Both are attacker-influenceable (an email
                    // field, a report response) and neither belongs in logs.
                    || k_lower.contains("email")
                    || k_lower.contains("evidence")
                    || k_lower.contains("snippet")
                    // F2: one-time OAuth/exchange credentials arrive as
                    // `{"code": "..."}` (routes_auth::exchange_token). The
                    // match is the exact field name, at any nesting depth, so
                    // `status_code` / `error_code` / `codec` stay useful while
                    // the credential itself is never logged.
                    || k_lower == "code"
                    || k_lower == "codes"
                    // HIGH-16: additional sensitive credential, session, and
                    // connection-string fields.
                    || k_lower.contains("oauth_code")
                    || k_lower.contains("exchange_code")
                    || k_lower.contains("mfa_code")
                    || k_lower.contains("backup_code")
                    || k_lower.contains("recovery_code")
                    || k_lower.contains("totp")
                    || k_lower.contains("otp")
                    || k_lower.contains("jwt")
                    || k_lower.contains("session")
                    || k_lower.contains("csrf")
                    || k_lower.contains("signature")
                    || k_lower.contains("hmac")
                    || k_lower.contains("dsn")
                    || k_lower.contains("database_url")
                    || k_lower.contains("redis_url")
                {
                    *v = serde_json::Value::String("[REDACTED]".into());
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(s)
            if (s.starts_with("Bearer ")
                || s.starts_with("Basic ")
                || s.starts_with("Token ")
                || s.starts_with("eyJ")) =>
        {
            *s = "[REDACTED_JWT_TOKEN]".to_string();
        }
        // HIGH-16: catch embedded provider tokens (ghp_/AKIA/AIza/DB URIs)
        // inside non-matching JSON string fields without collapsing benign
        // long text/hashes via the broad base64 fallback regex.
        serde_json::Value::String(s)
            if crate::services::redaction::contains_known_credential_assignment(s) =>
        {
            *s = crate::services::redaction::redact_text(s, 0);
        }
        _ => {}
    }
}

/// Query-string keys whose values must never reach the log.
/// `token`/`access_token` are accepted by `AuthenticatedUser` (middleware/auth.rs),
/// so a bearer JWT arrives in the URI on every SSE connect.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "code",
    "state",
    "password",
    "secret",
    // Exact match, so "secret" does not cover this: an OAuth client secret in
    // the query string would otherwise be logged verbatim.
    "client_secret",
    "api_key",
    "session",
    "session_id",
    "jwt",
    "id_token",
    "oauth_token",
    "csrf",
    "csrf_token",
    "sig",
    "signature",
    "key",
    "apikey",
    "email",
    "otp",
    "totp",
    "mfa_code",
    "mfa_token",
    "recovery_code",
    "backup_code",
    "oauth_code",
    "exchange_code",
    "cancel_token",
    "reset_token",
    "api-key",
];

/// Removes C0/C1 control characters (including CR, LF, ESC) to prevent log injection.
fn strip_control_chars(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// Percent-decodes a query key (up to two passes for double-encoded bypasses).
fn decode_query_key(key: &str) -> String {
    let mut current = key.to_string();
    for _ in 0..2 {
        let decoded = percent_encoding::percent_decode_str(&current)
            .decode_utf8_lossy()
            .into_owned();
        if decoded == current {
            break;
        }
        current = decoded;
    }
    current
}

/// Strips sensitive query-string values and fragments from a URI before it is logged.
///
/// Returns the URI unchanged when it has no query string, fragment, or control
/// characters. The path is never modified — only the *values* of sensitive keys
/// are replaced, so the log stays useful for debugging while never containing a
/// usable credential.
///
/// security_p0_1b: the audit logger must not write bearer tokens to disk.
pub fn redact_uri_for_log(uri: &str) -> String {
    // Strip any URL fragment (`#access_token=...`) before logging.
    let without_fragment = uri.split('#').next().unwrap_or(uri);
    let Some((path, query)) = without_fragment.split_once('?') else {
        return strip_control_chars(without_fragment);
    };
    if query.is_empty() {
        return strip_control_chars(without_fragment);
    }

    let mut out = String::with_capacity(without_fragment.len());
    out.push_str(path);
    out.push('?');

    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((k, _)) => {
                let normalized_key = decode_query_key(k);
                let normalized_key = normalized_key.trim();
                if SENSITIVE_QUERY_KEYS
                    .iter()
                    .any(|sensitive| sensitive.eq_ignore_ascii_case(normalized_key))
                {
                    out.push_str(k);
                    out.push_str("=[REDACTED]");
                } else {
                    out.push_str(pair);
                }
            }
            _ => out.push_str(pair),
        }
    }
    strip_control_chars(&out)
}

/// Truncates on a UTF-8 character boundary.
///
/// `&s[..max_len]` panics when `max_len` lands inside a multi-byte character.
/// An attacker fully controls request bodies, so that panic is remotely
/// reachable and, under `panic = "abort"`, terminates the process.
///
/// security_p0_1: all audit-log truncation goes through here.
pub fn truncate_utf8_safe(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_string();
    }
    let end = s.floor_char_boundary(max_len);
    format!("{}... [truncated]", &s[..end])
}

/// Patterns for redacting `key: value` / `key=value` pairs in non-JSON bodies.
///
/// Compiled once. Compiling these per request let an attacker force 10 regex
/// compilations for every 2 MB non-JSON POST.
static TEXT_REDACT_PATTERNS: std::sync::OnceLock<Vec<regex::Regex>> = std::sync::OnceLock::new();

fn text_redact_patterns() -> &'static [regex::Regex] {
    TEXT_REDACT_PATTERNS.get_or_init(|| {
        [
            // F2: `\bcode\b` rather than bare `code` so identifiers such as
            // `status_code=404` keep their values while an exchange/OAuth
            // `code=...` in a non-JSON body is redacted.
            r#"(?i)(["']?password["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?secret["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?token["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?authorization["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|token|digest)\s+)?[^\s&,}"']+"#,
            r#"(?i)(["']?bearer["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?cookie["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?api_key["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?gemini_api_key["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?encryption_key["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?secret_key["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?\bcode\b["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?mfa_code["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?recovery_code["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?backup_code["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?totp["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?otp["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?jwt["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?csrf["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(["']?session["']?\s*[:=]\s*)["']?[^\s&,}"']+"#,
            r#"(?i)(\b(?:basic|digest)\s+)[A-Za-z0-9+/=_-]{8,}"#,
        ]
        .iter()
        .filter_map(|pat| regex::Regex::new(pat).ok())
        .collect()
    })
}

/// Helper to parse and safely redact JSON or text payloads
pub fn safe_payload_snippet(bytes: &[u8], max_len: usize) -> String {
    if bytes.is_empty() {
        return "<empty>".to_string();
    }

    if let Ok(utf8_str) = std::str::from_utf8(bytes) {
        if let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(utf8_str) {
            redact_json_value(&mut json_val);
            truncate_utf8_safe(&json_val.to_string(), max_len)
        } else {
            let mut text = utf8_str.to_string();
            for re in text_redact_patterns() {
                text = re.replace_all(&text, "${1}[REDACTED]").to_string();
            }
            if crate::services::redaction::contains_known_credential_assignment(&text) {
                text = crate::services::redaction::redact_text(&text, 0);
            }
            // P2-D (ZT-13-19): non-JSON bodies are attacker-controlled text;
            // a raw CR/LF (or any other C0/C1 control char, e.g. ANSI ESC)
            // would let the sender forge additional `http_audit` log lines.
            // Strip every control character before the line is logged — the
            // JSON branch already escapes them via serde.
            text.retain(|c| !c.is_control());
            truncate_utf8_safe(&text, max_len)
        }
    } else {
        format!("<binary data {} bytes>", bytes.len())
    }
}

/// Body bytes buffered for the audit-log snippet. Bodies that are larger
/// than this, or whose size is unknown up-front (streaming/chunked), are
/// forwarded byte-for-byte and logged as a marker only (F-02-10 / ZT-06-10:
/// buffering used to consume and then discard them, emptying request bodies
/// and returning empty 200s for large artifact downloads).
const BODY_CAPTURE_LIMIT: usize = 2 * 1024 * 1024;

/// Middleware that logs every incoming HTTP request and outgoing response cleanly with secret redaction.
pub async fn http_audit_logger(
    req: Request,
    next: Next,
) -> Result<Response, axum::http::StatusCode> {
    let method = req.method().clone();
    let uri = redact_uri_for_log(&req.uri().to_string());
    let client_ip = strip_control_chars(&resolve_client_ip(req.headers(), peer_ip_of(&req)));
    let start_time = Instant::now();

    // 1. Inspect Request Body
    let (parts, body) = req.into_parts();
    let (req_bytes, req_body, req_omitted) = if method == axum::http::Method::GET
        || method == axum::http::Method::HEAD
        || method == axum::http::Method::OPTIONS
    {
        (Vec::new(), body, false)
    } else if let Some(exact) = body.size_hint().exact() {
        if exact <= BODY_CAPTURE_LIMIT as u64 {
            match to_bytes(body, BODY_CAPTURE_LIMIT).await {
                Ok(b) => (b.to_vec(), Body::from(b), false),
                // The hint was wrong (liar body): the bytes are consumed and
                // unrecoverable. Log the fact instead of silently emptying.
                Err(_) => (Vec::new(), Body::empty(), true),
            }
        } else {
            // F-02-10: oversized — pass the ORIGINAL body through untouched.
            (Vec::new(), body, true)
        }
    } else {
        // F-02-10: unknown size (streaming/chunked) — never buffer what we
        // cannot bound; pass the ORIGINAL body through untouched.
        (Vec::new(), body, true)
    };

    let req_payload_summary = if req_omitted && req_bytes.is_empty() {
        "<payload passed through, not logged (over capture limit or unknown size)>".to_string()
    } else {
        safe_payload_snippet(&req_bytes, 800)
    };

    info!(target: "http_audit", "[HTTP REQ] {} {} | Client: {} | Payload: {}", method, uri, client_ip, req_payload_summary);

    // Reconstruct Request
    let req = Request::from_parts(parts, req_body);

    // 2. Execute Handler
    let res = next.run(req).await;
    let duration_ms = start_time.elapsed().as_millis();
    let status = res.status();

    // Check if response is a streaming response (e.g. SSE stream)
    let is_stream = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("text/event-stream"))
        .unwrap_or(false);

    if is_stream {
        info!(target: "http_audit", "[HTTP RES] {} {} -> {} ({}ms) | Payload: <event-stream>", method, uri, status, duration_ms);
        return Ok(res);
    }

    // 3. Inspect Response Body for normal JSON/text responses
    let (res_parts, res_body) = res.into_parts();
    let (res_bytes, new_res_body, res_omitted) = match res_body.size_hint().exact() {
        Some(exact) if exact <= BODY_CAPTURE_LIMIT as u64 => {
            match to_bytes(res_body, BODY_CAPTURE_LIMIT).await {
                Ok(b) => (b.to_vec(), Body::from(b), false),
                Err(_) => (Vec::new(), Body::empty(), true),
            }
        }
        // F-02-10: oversized or unknown-size responses are forwarded intact —
        // the old code returned an EMPTY 200 for large artifact downloads.
        _ => (Vec::new(), res_body, true),
    };

    let res_payload_summary = if res_omitted && res_bytes.is_empty() {
        "<payload passed through, not logged (over capture limit or unknown size)>".to_string()
    } else {
        safe_payload_snippet(&res_bytes, 800)
    };

    info!(target: "http_audit", "[HTTP RES] {} {} -> {} ({}ms) | Payload: {}", method, uri, status, duration_ms, res_payload_summary);

    // Reconstruct Response
    let res = Response::from_parts(res_parts, new_res_body);
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::{http_audit_logger, safe_payload_snippet};

    /// P2-D (ZT-13-19): a non-JSON body must not be able to forge log lines
    /// by carrying CR/LF (or other control characters) into the audit log.
    #[test]
    fn redact_uri_for_log_redacts_oauth_state_and_code() {
        let uri = "/api/v1/auth/github/callback?code=secret123&state=nonce456&ok=1";
        let redacted = super::redact_uri_for_log(uri);
        assert!(!redacted.contains("secret123"), "{redacted}");
        assert!(!redacted.contains("nonce456"), "{redacted}");
        assert!(redacted.contains("code=[REDACTED]"), "{redacted}");
        assert!(redacted.contains("state=[REDACTED]"), "{redacted}");
        assert!(redacted.contains("ok=1"), "{redacted}");
    }

    #[test]
    fn safe_payload_snippet_strips_control_chars_from_text() {
        let out = safe_payload_snippet(b"a\r\nFAKE [HTTP REQ] injected", 800);
        assert!(!out.contains('\r'), "CR survived: {out:?}");
        assert!(!out.contains('\n'), "LF survived: {out:?}");
        assert!(out.contains("FAKE"), "visible text should remain: {out:?}");

        // Other C0 controls and ANSI ESC are stripped too.
        let out = safe_payload_snippet(b"x\x1b[31mred\x00y", 800);
        assert!(
            !out.chars().any(|c| c.is_control()),
            "control survived: {out:?}"
        );
    }

    #[test]
    fn safe_payload_snippet_redacts_full_authorization_header_value() {
        for header in [
            "Authorization: Bearer super_secret_token_12345",
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization: Token tok_abc123",
            "authorization=Bearer my-jwt-value, other=ok",
        ] {
            let out = safe_payload_snippet(header.as_bytes(), 800);
            assert!(
                !out.contains("super_secret_token_12345")
                    && !out.contains("dXNlcjpwYXNz")
                    && !out.contains("tok_abc123")
                    && !out.contains("my-jwt-value"),
                "authorization value leaked in {out:?}"
            );
            assert!(out.contains("[REDACTED]"), "missing marker in {out:?}");
        }
    }

    #[test]
    fn redact_json_value_redacts_expanded_keys_and_embedded_secrets() {
        let mut payload = serde_json::json!({
            "nested": {
                "oauth_code": "oa-1",
                "exchange_code": "ex-1",
                "mfa_code": "123456",
                "backup_code": "bk-1",
                "recovery_code": "rc-1",
                "totp": "654321",
                "otp": "999999",
                "jwt": "aaa.bbb.ccc",
                "session": "sess-1",
                "session_id": "sid-1",
                "csrf": "csrf-1",
                "signature": "sig-1",
                "hmac": "hmac-1",
                "dsn": "postgres://u:p@h/db",
                "database_url": "postgres://u:p@h/db2",
                "redis_url": "redis://:pass@h:6379",
                "message": format!(
                    "leaked {} and {} and {} and postgres://admin:{}@db.internal/app",
                    ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat(),
                    ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
                    ["AIza", "SyD0123456789abcdefghijklmnopqrstuv"].concat(),
                    "supersecret"
                )
            }
        });
        super::redact_json_value(&mut payload);
        let serialized = payload.to_string();
        let fake_gh = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let fake_gcp = ["AIza", "SyD0123456789abcdefghijklmnopqrstuv"].concat();
        for secret in [
            "oa-1",
            "ex-1",
            "123456",
            "bk-1",
            "rc-1",
            "654321",
            "999999",
            "aaa.bbb.ccc",
            "sess-1",
            "sid-1",
            "csrf-1",
            "sig-1",
            "hmac-1",
            "db2",
            "6379",
            fake_gh.as_str(),
            fake_aws.as_str(),
            fake_gcp.as_str(),
            "supersecret",
        ] {
            assert!(
                !serialized.contains(secret),
                "secret {secret} leaked in {serialized}"
            );
        }
    }

    #[test]
    fn redact_uri_for_log_handles_expanded_keys_percent_encoding_fragments_and_controls() {
        let uri = "/api/v1/cb?%74oken=t1&%2561pi_key=k1&session_id=s1&jwt=j1&id_token=id1&oauth_token=ot1&csrf_token=c1&sig=sg1&signature=sg2&key=ky1&apikey=ak1&email=u@example.com&otp=111&totp=222&mfa_code=333&ok=1\r\nINJECTED#access_token=fragsecret";
        let out = super::redact_uri_for_log(uri);
        for secret in [
            "t1",
            "k1",
            "s1",
            "j1",
            "id1",
            "ot1",
            "c1",
            "sg1",
            "sg2",
            "ky1",
            "ak1",
            "u@example.com",
            "111",
            "222",
            "333",
            "fragsecret",
        ] {
            assert!(!out.contains(secret), "secret {secret} leaked in {out:?}");
        }
        assert!(out.contains("ok=1"), "safe param lost in {out:?}");
        assert!(!out.contains('#'), "fragment survived in {out:?}");
        assert!(
            !out.chars().any(|c| c.is_control()),
            "control survived in {out:?}"
        );
        assert_eq!(
            super::strip_control_chars("127.0.0.1\r\nFAKE"),
            "127.0.0.1FAKE"
        );
    }

    /// F-02-10 (ZT-06-10): bodies over the 2 MiB capture limit must pass
    /// through the audit logger intact in BOTH directions. The old code
    /// consumed the body via `to_bytes` and, on limit-exceeded, replaced it
    /// with `Body::empty()` — emptying oversized requests for the handler and
    /// returning an empty 200 to the client for large artifact downloads.
    mod body_passthrough {
        use super::http_audit_logger;
        use axum::{
            body::Bytes,
            middleware,
            routing::{get, post},
            Router,
        };
        use axum_test::TestServer;

        const THREE_MB: usize = 3 * 1024 * 1024;

        async fn echo_len(body: Bytes) -> String {
            format!("{}", body.len())
        }

        async fn big_body() -> Vec<u8> {
            vec![b'x'; THREE_MB]
        }

        fn app() -> Router {
            Router::new()
                .route("/echo", post(echo_len))
                .route("/big", get(big_body))
                // Mirror the real app's explicit body limit (app.rs sets
                // max_json_body_bytes / RequestBodyLimitLayer); without this
                // axum's default 2 MiB Bytes-extractor limit rejects the
                // oversized request before the middleware's behavior matters.
                .layer(axum::extract::DefaultBodyLimit::max(THREE_MB + 1024))
                .layer(middleware::from_fn(http_audit_logger))
        }

        #[tokio::test]
        async fn oversized_request_body_reaches_handler_intact() {
            let server = TestServer::new(app()).unwrap();
            let res = server
                .post("/echo")
                .bytes(axum::body::Bytes::from(vec![b'y'; THREE_MB]))
                .await;
            assert_eq!(
                res.text(),
                THREE_MB.to_string(),
                "handler must receive every byte of an oversized request body"
            );
        }

        #[tokio::test]
        async fn oversized_response_body_reaches_client_intact() {
            let server = TestServer::new(app()).unwrap();
            let res = server.get("/big").await;
            assert_eq!(
                res.as_bytes().len(),
                THREE_MB,
                "client must receive every byte of an oversized response body"
            );
        }

        #[tokio::test]
        async fn small_bodies_still_round_trip() {
            let server = TestServer::new(app()).unwrap();
            let res = server
                .post("/echo")
                .bytes(axum::body::Bytes::from_static(b"hello"))
                .await;
            assert_eq!(res.text(), "5");
        }
    }
}

//! FireCrow Docker authorization plugin — plugin-protocol server.
//!
//! Speaks the legacy Docker authorization plugin protocol (M1-M3) over the
//! unix socket the daemon resolves from the plugin name:
//! `--authorization-plugin=<name>` -> `/run/docker/plugins/<name>.sock`.
//!
//! Environment:
//!   FIRECROW_AUTHZ_NAME          plugin name (default `firecrow`)
//!   FIRECROW_AUTHZ_LOG           decision-log path (default /var/log/firecrow-authz.jsonl)
//!   FIRECROW_AUTHZ_ALLOWED_CNS   comma-separated TLS CN allowlist
//!                               (default `firecrow-backend`)
//!
//! The process holds no secrets and opens no outbound connections; it only
//! listens on the local socket. If it dies, the daemon fails closed (M7).

use docker_authz_plugin::{
    parse_json_strict, parse_request_bytes, valid_plugin_name, AuthzRequest, Decision, Plugin,
};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Hard cap on a single inbound HTTP request body (defense in depth; matches
/// `MAX_BODY_BYTES` plus base64/envelope overhead).
const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;
/// Maximum length of a single HTTP request or header line (MED-09).
const MAX_LINE_BYTES: usize = 16 * 1024;
/// Maximum number of HTTP headers accepted per request (MED-09).
const MAX_HEADERS: usize = 64;
/// Maximum concurrent client handler threads (MED-09).
const MAX_CONCURRENT_CONNS: usize = 64;
/// Read/write timeout applied to each plugin socket connection (MED-09).
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
/// Total deadline allowed for reading a single complete HTTP request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);
/// Chunk size used when incrementally reading HTTP request bodies.
const BODY_CHUNK_BYTES: usize = 8 * 1024;

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn main() {
    let name = std::env::var("FIRECROW_AUTHZ_NAME").unwrap_or_else(|_| "firecrow".to_string());
    if !valid_plugin_name(&name) {
        eprintln!(
            "docker-authz-plugin: invalid FIRECROW_AUTHZ_NAME '{name}' (must match ^[a-zA-Z0-9_-]+$)"
        );
        std::process::exit(1);
    }
    let log_path = std::env::var("FIRECROW_AUTHZ_LOG")
        .unwrap_or_else(|_| "/var/log/firecrow-authz.jsonl".to_string());
    let cns = std::env::var("FIRECROW_AUTHZ_ALLOWED_CNS")
        .unwrap_or_else(|_| "firecrow-backend".to_string());
    let allowed_cns: HashSet<String> = cns
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let dir = "/run/docker/plugins";
    std::fs::create_dir_all(dir).expect("create plugin socket dir");
    let sock_path = format!("{dir}/{name}.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind plugin socket");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict plugin socket");

    let plugin = Arc::new(Plugin::new(allowed_cns, &log_path));
    let active_conns = Arc::new(AtomicUsize::new(0));
    eprintln!("docker-authz-plugin: listening on {sock_path}");

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                // Atomically enforce concurrent connection/thread cap (MED-09).
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let guard = ConnGuard(active_conns.clone());
                let p = plugin.clone();
                if std::thread::Builder::new()
                    .spawn(move || {
                        let _guard = guard;
                        handle_conn(stream, p);
                    })
                    .is_err()
                {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Err(_) => continue,
        }
    }
}

struct RawRequest {
    method: String,
    path: String,
    body: Vec<u8>,
    connection_close: bool,
}

fn handle_conn(stream: UnixStream, plugin: Arc<Plugin>) {
    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
    let mut reader = match stream.try_clone() {
        Ok(r) => BufReader::new(r),
        Err(_) => return,
    };
    let mut writer = stream;
    while let Ok(Some(req)) = read_request(&mut reader) {
        let (resp, close) = dispatch(&plugin, &req);
        if writer.write_all(&resp).is_err() || writer.flush().is_err() || close {
            break;
        }
    }
}

/// Refresh the underlying socket read timeout so a trickling peer cannot
/// exceed the total per-request deadline.
fn apply_remaining_timeout(
    reader: &BufReader<UnixStream>,
    deadline: Instant,
) -> std::io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request deadline exceeded",
        ));
    }
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(remaining.min(SOCKET_TIMEOUT)));
    Ok(())
}

/// Read a single LF-terminated line capped at `MAX_LINE_BYTES` (MED-09).
fn read_bounded_line(
    reader: &mut BufReader<UnixStream>,
    deadline: Instant,
) -> std::io::Result<Option<String>> {
    apply_remaining_timeout(reader, deadline)?;
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_LINE_BYTES + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_LINE_BYTES || !buf.ends_with(b"\n") {
        return Err(std::io::Error::other("line too long or unterminated"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::other("non-utf8 header line"))
}

fn read_request(reader: &mut BufReader<UnixStream>) -> std::io::Result<Option<RawRequest>> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let Some(line) = read_bounded_line(reader, deadline)? else {
        return Ok(None);
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || path.is_empty()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(std::io::Error::other("malformed request line"));
    }
    let is_http10 = version == "HTTP/1.0";
    let mut content_length = 0usize;
    let mut seen_content_length = false;
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut header_count = 0usize;
    loop {
        let Some(header) = read_bounded_line(reader, deadline)? else {
            return Ok(None);
        };
        if header == "\r\n" || header == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(std::io::Error::other("too many headers"));
        }
        let Some((k, v)) = header.split_once(':') else {
            return Err(std::io::Error::other("malformed header"));
        };
        let k = k.trim_end();
        let v = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(std::io::Error::other("transfer-encoding not supported"));
        } else if k.eq_ignore_ascii_case("content-length") {
            if seen_content_length {
                return Err(std::io::Error::other("duplicate content-length header"));
            }
            seen_content_length = true;
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(std::io::Error::other("bad content-length"));
            }
            content_length = v
                .parse()
                .map_err(|_| std::io::Error::other("bad content-length"))?;
        } else if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let token = token.trim();
                if token.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if content_length > MAX_REQUEST_BODY {
        return Err(std::io::Error::other("request body too large"));
    }
    // Incrementally read the body in bounded chunks so a client declaring a
    // large Content-Length without sending bytes cannot force upfront allocation.
    let mut body = Vec::with_capacity(content_length.min(BODY_CHUNK_BYTES));
    let mut remaining = content_length;
    let mut chunk = [0u8; BODY_CHUNK_BYTES];
    while remaining > 0 {
        apply_remaining_timeout(reader, deadline)?;
        let to_read = remaining.min(chunk.len());
        let n = reader.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated request body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    let connection_close = saw_close || (is_http10 && !saw_keep_alive);
    Ok(Some(RawRequest {
        method,
        path,
        body,
        connection_close,
    }))
}

fn dispatch(plugin: &Plugin, req: &RawRequest) -> (Vec<u8>, bool) {
    let (status, payload, close) = match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/Plugin.Activate") => (
            "200 OK",
            r#"{"Implements":["authz"]}"#.to_string(),
            req.connection_close,
        ),
        ("POST", "/AuthZPlugin.AuthZReq") => {
            let started = Instant::now();
            // Gap 6 + CRIT-01: parse raw wire bytes strictly (reject duplicate
            // and case-folded duplicate keys at every object depth) and log
            // the actual parsed Docker request, never the plugin envelope.
            let (decision, logged) = match parse_request_bytes(&req.body) {
                Ok(parsed) => {
                    let d = plugin.decide(&parsed);
                    (d, parsed)
                }
                Err(reason) => (
                    Decision {
                        allow: false,
                        rule: reason,
                        msg: format!("unusable authorization request: {reason}"),
                        target: None,
                    },
                    AuthzRequest {
                        method: String::new(),
                        uri: String::new(),
                        user: None,
                        user_authn: None,
                        body: None,
                    },
                ),
            };
            plugin.log_decision(&decision, &logged, started.elapsed());
            let body = format!(
                "{{\"Allow\":{},\"Msg\":{}}}",
                decision.allow,
                serde_json::to_string(&decision.msg).unwrap_or_else(|_| "\"\"".to_string())
            );
            ("200 OK", body, req.connection_close)
        }
        ("POST", "/AuthZPlugin.AuthZRes") => {
            if let Ok(text) = std::str::from_utf8(&req.body) {
                if let Ok(v) = parse_json_strict(text) {
                    plugin.handle_authz_res(&v);
                }
            }
            (
                "200 OK",
                r#"{"Allow":true}"#.to_string(),
                req.connection_close,
            )
        }
        _ => (
            "404 Not Found",
            r#"{"Allow":false,"Msg":"unknown plugin method"}"#.to_string(),
            true,
        ),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        payload.len(),
        payload
    );
    (resp.into_bytes(), close)
}

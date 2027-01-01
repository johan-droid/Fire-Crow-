//! FireCrow Docker daemon authorization plugin — decision engine.
//!
//! Enforces the frozen T1 strict-channel policy (FC-ZT-SEC-002-G2-AUTHZ-DESIGN
//! §4, as ratified in FC-ZT-SEC-002-G2-AUTHZ-IMPLEMENTATION-PLAN §3) at the
//! Docker authorization boundary. Deny-by-default: anything not explicitly
//! allowed is denied; unknown identities, request shapes, and policy errors
//! never default to allow (R-a).
//!
//! The engine is pure I/O-free logic so the whole matrix is unit-testable
//! against captured real wire payloads; `main.rs` adds the plugin-protocol
//! HTTP server.

use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::io::Write as _;
use std::sync::Mutex;

/// Scanner images the backend may pull/create (sandbox.rs:618-622).
/// Exact references only: the tag is part of the reference; a CLI-style
/// split `fromImage=name&tag=tag` must recombine to exactly one of these
/// before it is allowed (gap 7).
pub const APPROVED_IMAGES: &[&str] = &[
    "ghcr.io/gitleaks/gitleaks:v8.30.1",
    "ghcr.io/google/osv-scanner:v2.7.0",
    "semgrep/semgrep:1.96.0",
];

/// Scanner containers are always named `firecrow-scan-<uuid>` (sandbox.rs:526).
/// The suffix must be a lowercase UUID (hex + dashes); anything else is
/// denied so `firecrow-scan-../../x` style spellings cannot widen scope.
pub const SCAN_NAME_PREFIX: &str = "firecrow-scan-";

/// The unprivileged uid:gid every scanner runs as (sandbox.rs:50).
pub const SANDBOX_USER: &str = "65534:65534";

/// Container paths a bind may target, read-only (sandbox.rs:391:
/// `ALLOWED_CONTAINER_PATHS = [SCAN_MOUNT, CONFIG_MOUNT]`).
pub const ALLOWED_BIND_TARGETS: &[&str] = &["/scan", "/config"];

/// Host sources that may back a staging bind. Mirrors the backend
/// `reject_sensitive_host_path` contract (sandbox.rs:652-769): absolute
/// canonical paths only, never the filesystem root, the Docker socket, or
/// sensitive trees. Server tempdir staging and the pinned ruleset are the
/// legitimate sources; everything else is denied (gap 2).
const DENIED_HOST_EXACT: &[&str] = &["/", "/var/run/docker.sock", "/run/docker.sock"];
const DENIED_HOST_PREFIXES: &[&str] = &[
    "/proc/",
    "/sys/",
    "/dev/",
    "/etc/",
    "/root/",
    "/var/run/",
    "/run/",
    "/var/lib/docker/",
    "/boot/",
    "/home/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/opt/",
    "/var/log/",
    "/app/",
];

/// Maximum JSON nesting depth accepted by the strict parser (DoS guard).
const MAX_JSON_DEPTH: usize = 64;

/// Maximum resource limits permitted on scanner containers (CRIT-02).
const MAX_MEMORY_BYTES: i64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const MAX_NANO_CPUS: i64 = 4_000_000_000; // 4 vCPUs
const MAX_PIDS_LIMIT: i64 = 1024;

/// Maximum number of container IDs retained in the plugin registry.
pub const MAX_REGISTRY_ENTRIES: usize = 4096;

/// Explicit allowlist of exact environment variable names allowed on scanner
/// containers. Loader/runtime hijack variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
/// `PYTHONPATH`, etc.) are denied by default.
const ALLOWED_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "LC_ALL",
    "LANG",
    "GIT_TERMINAL_PROMPT",
    "SSL_CERT_FILE",
];
/// Explicit allowlist of environment variable key prefixes allowed on scanners.
const ALLOWED_ENV_PREFIXES: &[&str] = &["GITLEAKS_", "OSV_", "SEMGREP_"];

fn is_allowed_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.bytes().any(|b| b.is_ascii_control())
        && (ALLOWED_ENV_KEYS.contains(&key)
            || ALLOWED_ENV_PREFIXES.iter().any(|p| key.starts_with(*p)))
}

/// Exact-case canonical keys allowed in an `AuthZPlugin.AuthZReq` envelope.
/// Unrelated future keys are tolerated, but miscased spellings of these keys
/// (which Go `encoding/json` would fold into the real field) are rejected.
const CANONICAL_ENVELOPE_KEYS: &[&str] = &[
    "RequestUri",
    "RequestURI",
    "RequestMethod",
    "RequestBody",
    "User",
    "UserAuthNMethod",
    "RequestHeaders",
    "ResponseBody",
    "ResponseHeaders",
    "ResponseStatusCode",
];

/// Exact-case top-level container creation keys permitted (CRIT-01).
/// Covers the verbatim Docker CLI 29.1.3 wire shape plus strictly validated
/// benign/denied fields. Any unknown or miscased key is rejected.
const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "AttachStderr",
    "AttachStdin",
    "AttachStdout",
    "Cmd",
    "Domainname",
    "Entrypoint",
    "Env",
    "Healthcheck",
    "HostConfig",
    "Hostname",
    "Image",
    "Labels",
    "NetworkingConfig",
    "OpenStdin",
    "Shell",
    "StdinOnce",
    "StopSignal",
    "Tty",
    "User",
    "Volumes",
    "WorkingDir",
];

/// Exact-case `HostConfig` keys permitted (CRIT-01).
/// Covers the verbatim Docker CLI 29.1.3 wire shape plus strictly validated
/// security fields. Any unknown or miscased key is rejected.
const ALLOWED_HOST_CONFIG_KEYS: &[&str] = &[
    "AutoRemove",
    "Binds",
    "BlkioDeviceReadBps",
    "BlkioDeviceReadIOps",
    "BlkioDeviceWriteBps",
    "BlkioDeviceWriteIOps",
    "BlkioWeight",
    "BlkioWeightDevice",
    "CapAdd",
    "CapDrop",
    "Cgroup",
    "CgroupParent",
    "CgroupnsMode",
    "ConsoleSize",
    "ContainerIDFile",
    "CpuCount",
    "CpuPercent",
    "CpuPeriod",
    "CpuQuota",
    "CpuRealtimePeriod",
    "CpuRealtimeRuntime",
    "CpuShares",
    "CpusetCpus",
    "CpusetMems",
    "DeviceCgroupRules",
    "DeviceRequests",
    "Devices",
    "Dns",
    "DnsOptions",
    "DnsSearch",
    "ExtraHosts",
    "GroupAdd",
    "IOMaximumBandwidth",
    "IOMaximumIOps",
    "IpcMode",
    "Isolation",
    "Links",
    "LogConfig",
    "MaskedPaths",
    "Memory",
    "MemoryReservation",
    "MemorySwap",
    "MemorySwappiness",
    "Mounts",
    "NanoCpus",
    "NetworkMode",
    "OomKillDisable",
    "OomScoreAdj",
    "PidMode",
    "PidsLimit",
    "PortBindings",
    "Privileged",
    "PublishAllPorts",
    "ReadonlyPaths",
    "ReadonlyRootfs",
    "RestartPolicy",
    "Runtime",
    "SecurityOpt",
    "ShmSize",
    "Sysctls",
    "Tmpfs",
    "UTSMode",
    "Ulimits",
    "UsernsMode",
    "VolumeDriver",
    "VolumesFrom",
];

/// Validate `FIRECROW_AUTHZ_NAME` against `^[a-zA-Z0-9_-]+$` (MED-09).
pub fn valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Case-fold a JSON object key the way Go `encoding/json` (`strings.EqualFold`)
/// matches struct fields, including Unicode Kelvin sign and long-s edge cases.
fn fold_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '\u{017f}' => out.push('s'),
            '\u{212a}' => out.push('k'),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Strict RFC 8259 JSON parser rejecting exact and case-folded duplicate keys
/// at EVERY object depth and enforcing `MAX_JSON_DEPTH`.
pub fn parse_json_strict(input: &str) -> Result<Value, &'static str> {
    let mut p = StrictJsonParser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("invalid-json");
    }
    Ok(val)
}

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json-too-deep");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => self.expect_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(Value::Number),
            _ => Err("invalid-json"),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, &'static str> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid-json")
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json-too-deep");
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = serde_json::Map::new();
        let mut seen_folded: HashSet<String> = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("invalid-json");
            }
            let key = self.parse_string()?;
            let folded = fold_key(&key);
            if !seen_folded.insert(folded) {
                return Err("duplicate-json-key");
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("invalid-json");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("invalid-json"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json-too-deep");
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(arr));
        }
        loop {
            let val = self.parse_value(depth)?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(arr));
                }
                _ => return Err("invalid-json"),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("invalid-json");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                0x00..=0x1f => return Err("invalid-json"),
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or("invalid-json")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by \uXXXX low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("invalid-json");
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid-json");
                                }
                                let combined = 0x10000u32
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or("invalid-json")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("invalid-json");
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or("invalid-json")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid-json"),
                    }
                }
                0x20..=0x7f => {
                    out.push(b as char);
                    self.pos += 1;
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().ok_or("invalid-json")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("invalid-json")
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("invalid-json");
        }
        let s = &self.src[self.pos..self.pos + 4];
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid-json");
        }
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid-json")
    }

    fn parse_number(&mut self) -> Result<serde_json::Number, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid-json"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("invalid-json");
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("invalid-json");
            }
        }
        let slice = &self.src[start..self.pos];
        serde_json::from_str::<serde_json::Number>(slice).map_err(|_| "invalid-json")
    }
}

/// Network modes a scanner container may use (sandbox.rs NetworkMode).
pub const ALLOWED_NETWORKS: &[&str] = &["none", "scanners-internal"];

/// Defensive cap on a single forwarded request body. Real create bodies are
/// kilobytes; the daemon's own limits apply upstream of the plugin.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub allow: bool,
    /// Stable rule identifier (logged; never contains request content).
    pub rule: &'static str,
    pub msg: String,
    /// Resolved container target (id or name) when the URI addressed one.
    pub target: Option<String>,
}

impl Decision {
    fn allow(rule: &'static str, target: Option<String>) -> Self {
        Decision {
            allow: true,
            rule,
            msg: String::new(),
            target,
        }
    }
    fn deny(rule: &'static str, msg: impl Into<String>, target: Option<String>) -> Self {
        Decision {
            allow: false,
            rule,
            msg: msg.into(),
            target,
        }
    }
}

/// The plugin-facing request shape (M2). Only fields the policy uses are
/// modeled; identity comes exclusively from the mTLS-verified `User` /
/// `UserAuthNMethod` pair — never from request headers.
#[derive(Debug, Clone)]
pub struct AuthzRequest {
    pub method: String,
    pub uri: String,
    pub user: Option<String>,
    pub user_authn: Option<String>,
    /// Decoded `RequestBody` (base64). `None` = absent or undecodable.
    pub body: Option<String>,
}

/// Parse an `AuthZPlugin.AuthZReq` payload directly from raw wire bytes,
/// rejecting invalid UTF-8, duplicate keys (exact or case-folded) at every
/// nesting depth, and miscased canonical envelope keys (CRIT-01).
pub fn parse_request_bytes(bytes: &[u8]) -> Result<AuthzRequest, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid-utf8")?;
    let v = parse_json_strict(text)?;
    parse_request(&v)
}

/// Parse an `AuthZPlugin.AuthZReq` payload per R-a/R-b/R-c.
/// Any missing/mistyped required field is a deny reason, never a default.
/// Also rejects exact/case-folded duplicate keys in the envelope (including
/// simultaneous `RequestUri` and `RequestURI`) and miscased spellings of
/// canonical envelope fields.
pub fn parse_request(v: &Value) -> Result<AuthzRequest, &'static str> {
    let obj = v.as_object().ok_or("payload-not-object")?;
    let mut seen_folded: HashSet<String> = HashSet::new();
    for k in obj.keys() {
        let folded = fold_key(k);
        if !seen_folded.insert(folded.clone()) {
            return Err("duplicate-json-key");
        }
        for canon in CANONICAL_ENVELOPE_KEYS {
            if folded == fold_key(canon) && !CANONICAL_ENVELOPE_KEYS.contains(&k.as_str()) {
                return Err("envelope-miscased-key");
            }
        }
    }
    let get_str = |k: &str| obj.get(k).and_then(|x| x.as_str());
    // R-b: accept both wire spellings; neither (or empty) => deny.
    let uri = get_str("RequestUri")
        .or_else(|| get_str("RequestURI"))
        .filter(|s| !s.is_empty())
        .ok_or("uri-missing")?
        .to_string();
    let method = get_str("RequestMethod")
        .filter(|s| !s.is_empty())
        .ok_or("method-missing")?
        .to_string();
    let user = get_str("User").map(str::to_string);
    let user_authn = get_str("UserAuthNMethod").map(str::to_string);
    // R-c: bodies are base64 and optional; undecodable => deny-worthy None.
    let body = match obj.get("RequestBody") {
        Some(Value::String(s)) => {
            let raw = b64_decode(s).ok_or("body-undecodable")?;
            Some(String::from_utf8(raw).map_err(|_| "body-undecodable")?)
        }
        _ => None,
    };
    Ok(AuthzRequest {
        method,
        uri,
        user,
        user_authn,
        body,
    })
}

/// Standard base64 (padding-enforced). Returns None on any invalid input.
/// Padding `=` may only appear as the final one or two characters; interior
/// padding and any non-alphabet byte (after ASCII-whitespace stripping) is
/// rejected (gap 5: strict decode, fail closed).
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let table = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    // `=` is padding: it may only terminate the input (last 1-2 bytes), may
    // not appear in the first two positions of any quantum, and any data
    // after padding is malformed.
    if bytes[0] == b'=' || bytes[1] == b'=' {
        return None;
    }
    if let Some(pos) = bytes.iter().position(|&b| b == b'=') {
        if pos < bytes.len().saturating_sub(2) {
            return None;
        }
        if !bytes[pos..].iter().all(|&b| b == b'=') {
            return None;
        }
        if bytes.len() - pos > 2 {
            return None;
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (qi, chunk) in bytes.chunks(4).enumerate() {
        let last = qi == bytes.len() / 4 - 1;
        let a = table(chunk[0])?;
        let b = table(chunk[1])?;
        let (c, d, n) = match (chunk[2], chunk[3]) {
            (b'=', b'=') if last => (0, 0, 1),
            (c, b'=') if last => (table(c)?, 0, 2),
            (c, d) if c != b'=' && d != b'=' => (table(c)?, table(d)?, 3),
            _ => return None,
        };
        out.push((a << 2) | (b >> 4));
        if n >= 2 {
            out.push((b << 4) | (c >> 2));
        }
        if n >= 3 {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

/// Strip query/fragment and the `/vX.Y/` version prefix so versioned and
/// unversioned shapes normalize identically (M5). Fail-closed canonical form
/// (gap 8): collapse duplicate slashes, drop a single trailing slash, and
/// reject (return empty → endpoint-denied) any path containing `.` / `..`
/// segments. Percent-decoded separators (`%2F`) are rejected before they can
/// smuggle path structure; matching stays case-sensitive.
pub fn normalize_path(uri: &str) -> String {
    let raw = uri.split(['?', '#']).next().unwrap_or("");
    if raw.is_empty() || !raw.starts_with('/') {
        return String::new();
    }
    if raw.contains("%2f")
        || raw.contains("%2F")
        || raw.contains("%2e")
        || raw.contains("%2E")
        || raw.contains("%5c")
        || raw.contains("%5C")
        || raw.contains("%00")
        || raw.contains('\\')
    {
        return String::new();
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" => continue,
            "." | ".." => return String::new(),
            s => segs.push(s),
        }
    }
    if segs.is_empty() {
        return String::new();
    }
    let joined = format!("/{}", segs.join("/"));
    let rest = joined.strip_prefix('/').unwrap_or(&joined);
    if let Some((ver, tail)) = rest.split_once('/') {
        let digits = &ver[1..];
        if !tail.is_empty()
            && ver.starts_with('v')
            && !digits.is_empty()
            && digits.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        {
            return format!("/{tail}");
        }
    }
    joined
}

/// Percent-decode a query component (docker encodes e.g. `%2F` in fromImage).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extract the query string of a URI with any `#fragment` stripped first.
fn query_string(uri: &str) -> Option<&str> {
    let (_, q) = uri.split_once('?')?;
    Some(q.split('#').next().unwrap_or(""))
}

/// The id/name segment of `/containers/{id}/...` paths, if any.
fn container_target(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/containers/")?;
    rest.split('/').next().filter(|s| !s.is_empty())
}

/// Exact 3-segment lifecycle operation only: `/containers/{id}/{op}` (MED-09).
fn is_lifecycle_op(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/containers/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let id = parts.next().unwrap_or("");
    let op = parts.next().unwrap_or("");
    parts.next().is_none()
        && !id.is_empty()
        && matches!(op, "start" | "attach" | "wait" | "stop" | "kill")
}

/// Scanner names are `firecrow-scan-<lowercase-uuid>`: hex digits and dashes
/// only, 36 chars. Anything else (slashes, dots, empty) is not a scanner
/// name and must not widen lifecycle scope.
fn is_scanner_name(name: &str) -> bool {
    let suffix = match name.strip_prefix(SCAN_NAME_PREFIX) {
        Some(s) => s,
        None => return false,
    };
    if suffix.len() != 36 {
        return false;
    }
    let mut dash = [false; 36];
    for (i, b) in suffix.bytes().enumerate() {
        match b {
            b'0'..=b'9' | b'a'..=b'f' => {}
            b'-' if i == 8 || i == 13 || i == 18 || i == 23 => dash[i] = true,
            _ => return false,
        }
    }
    dash[8] && dash[13] && dash[18] && dash[23]
}

/// Lexically canonicalize an absolute host path (`.`, `..`, duplicate
/// slashes) without touching the filesystem. `..` past the root stays at the
/// root. This does not resolve symlinks: symlinks are contained by
/// read-only mounts + no-new-privileges + dropped capabilities instead.
fn canonical_host_path(host_path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for component in host_path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Backend-compatible sensitive-host check (gap 2): absolute canonical paths
/// only; deny the root, the Docker socket, and every sensitive prefix on a
/// boundary-aware comparison (`/etc` itself is denied, not just `/etc/...`).
fn host_source_denied(host_path: &str) -> bool {
    if !host_path.starts_with('/') {
        return true;
    }
    let cleaned = canonical_host_path(host_path);
    if DENIED_HOST_EXACT.contains(&cleaned.as_str()) {
        return true;
    }
    for prefix in DENIED_HOST_PREFIXES {
        if cleaned == prefix.trim_end_matches('/') || cleaned.starts_with(*prefix) {
            return true;
        }
    }
    false
}

struct ContainerRegistry {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl ContainerRegistry {
    fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if self.set.contains(&id) {
            return;
        }
        while self.set.len() >= MAX_REGISTRY_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(id.clone());
        self.set.insert(id);
    }

    fn remove(&mut self, id: &str) -> bool {
        if self.set.remove(id) {
            if let Some(pos) = self.order.iter().position(|x| x == id) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.set.iter().cloned().collect()
    }
}

/// The authorization plugin: identity allowlist, create-response ID registry
/// (M6), and the decision log. Local state only — no outbound network, no
/// secrets (design §5/§10 D-4).
pub struct Plugin {
    allowed_cns: HashSet<String>,
    registry: Mutex<ContainerRegistry>,
    logger: Mutex<std::fs::File>,
}

impl Plugin {
    pub fn new(allowed_cns: HashSet<String>, log_path: &str) -> Self {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("open decision log");
        Plugin {
            allowed_cns,
            registry: Mutex::new(ContainerRegistry::new()),
            logger: Mutex::new(file),
        }
    }

    /// The whole policy. Every path not explicitly allowed is denied.
    /// Gap 9: no implicit allow for identity-less requests — a missing or
    /// mistyped identity is denied on this channel. A separately documented
    /// local-admin socket exception, if ever accepted, must live outside this
    /// strict engine behind its own explicit gate and tests; it is not here.
    pub fn decide(&self, req: &AuthzRequest) -> Decision {
        // Identity gate: bind to the verified mTLS identity only. Header-borne
        // identity claims are ignored by construction (never parsed).
        let identity = match (req.user_authn.as_deref(), req.user.as_deref()) {
            (Some("TLS"), Some(cn)) if !cn.is_empty() => cn,
            _ => {
                return Decision::deny(
                    "identity-required",
                    "TLS client identity required on this channel",
                    None,
                )
            }
        };
        if !self.allowed_cns.contains(identity) {
            return Decision::deny(
                "identity-not-allowed",
                format!("identity '{identity}' is not on the allowlist"),
                None,
            );
        }

        let path = normalize_path(&req.uri);
        let target = container_target(&path).map(str::to_string);
        let target_ref = target.as_deref();

        match (req.method.as_str(), path.as_str()) {
            ("HEAD" | "GET", "/_ping") | ("GET", "/version") => {
                Decision::allow("negotiation", target)
            }
            ("POST", "/containers/create") => self.create_policy(req),
            ("POST", "/images/create") => self.pull_policy(req),
            // O-3 door: gRPC is denied at the plugin; the deny blocks the h2c
            // upgrade before any protocol switch (verified t1b §D/§E).
            ("POST", "/grpc") => {
                Decision::deny("grpc-door", "gRPC denied on this channel (O-3)", target)
            }
            ("POST", p) if target_ref.is_some() && is_lifecycle_op(p) => {
                self.target_policy(target_ref.unwrap())
            }
            // Gap 1: DELETE is scoped to force-removal of channel-owned
            // containers only. DELETE /containers/{id}/archive (export path)
            // is NOT a lifecycle removal and stays denied via endpoint-denied.
            ("DELETE", p) if target_ref.is_some() && Self::is_container_delete(p) => {
                self.target_policy(target_ref.unwrap())
            }
            // Default deny: covers every other endpoint/method, including all
            // deny-by-endpoint rows of the frozen matrix (R-e, R-f).
            _ => Decision::deny(
                "endpoint-denied",
                format!("{} {} is not permitted on this channel", req.method, path),
                target,
            ),
        }
    }

    /// `POST /images/create`: pull only approved scanner refs.
    /// Gap 7: Docker may split the reference as `fromImage=name&tag=tag`.
    /// Semantics: `fromImage` alone must be an exact approved ref; if `tag`
    /// is present it must recombine (`name:tag`) to an exact approved ref and
    /// must equal any tag already embedded in `fromImage`. Missing,
    /// duplicated, conflicting, or unapproved references are denied.
    fn pull_policy(&self, req: &AuthzRequest) -> Decision {
        let query = query_string(&req.uri).unwrap_or("");
        let mut from_images: Vec<String> = Vec::new();
        let mut tags: Vec<String> = Vec::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                return Decision::deny(
                    "pull-image",
                    "malformed query parameter in pull request",
                    None,
                );
            };
            let decoded_key = percent_decode(k);
            if decoded_key == "fromImage" {
                from_images.push(percent_decode(v));
            } else if decoded_key == "tag" {
                tags.push(percent_decode(v));
            } else {
                // MED-09: reject unknown pull query parameters such as fromSrc.
                return Decision::deny(
                    "pull-image",
                    format!("query parameter '{decoded_key}' is not permitted on pull"),
                    None,
                );
            }
        }
        if from_images.len() != 1 {
            return Decision::deny(
                "pull-image",
                "image ref must carry exactly one fromImage",
                None,
            );
        }
        let from = from_images.pop().unwrap();
        if from.is_empty() {
            return Decision::deny("pull-image", "image ref is missing", None);
        }
        let candidate = if tags.is_empty() {
            from.clone()
        } else {
            if tags.len() != 1 || tags[0].is_empty() {
                return Decision::deny(
                    "pull-image",
                    "image tag must be a single non-empty value",
                    None,
                );
            }
            let tag = &tags[0];
            if from.contains('@') {
                // Digest refs cannot take a separate tag.
                return Decision::deny(
                    "pull-image",
                    "digest image ref must not carry a tag parameter",
                    None,
                );
            }
            match from.rsplit_once(':') {
                Some((_, embedded)) if embedded != tag => {
                    return Decision::deny(
                        "pull-image",
                        "image fromImage/tag conflict is denied",
                        None,
                    )
                }
                Some(_) => from.clone(),
                None => format!("{from}:{tag}"),
            }
        };
        if APPROVED_IMAGES.contains(&candidate.as_str()) {
            Decision::allow("pull-allowed", None)
        } else {
            Decision::deny(
                "pull-image",
                format!("image ref '{candidate}' is not approved"),
                None,
            )
        }
    }

    /// Exact container-removal shape only: `/containers/{id}` with no extra
    /// suffix. Anything deeper (e.g. `/archive`, `/checkpoints`) is not a
    /// removal and must not reach `target_policy`.
    fn is_container_delete(path: &str) -> bool {
        let Some(rest) = path.strip_prefix("/containers/") else {
            return false;
        };
        !rest.is_empty() && !rest.contains('/')
    }

    /// Lifecycle ops: allowed only against a container this plugin channel
    /// created (registry) or a `firecrow-scan-*` name (R-d).
    fn target_policy(&self, target: &str) -> Decision {
        let registered = match self.registry.lock() {
            Ok(guard) => guard.contains(target),
            Err(_) => {
                return Decision::deny(
                    "target-registry-poisoned",
                    "container registry lock poisoned",
                    Some(target.to_string()),
                );
            }
        };
        if registered {
            return Decision::allow("target-registered", Some(target.to_string()));
        }
        if is_scanner_name(target) {
            return Decision::allow("target-name", Some(target.to_string()));
        }
        Decision::deny(
            "target-unknown",
            format!("container '{target}' is not owned by this channel"),
            Some(target.to_string()),
        )
    }

    /// `POST /containers/create`: allow iff the full spec passes. The field
    /// list below is the implementation spec (plan §3 matrix).
    fn create_policy(&self, req: &AuthzRequest) -> Decision {
        let body = match req.body.as_deref() {
            // R-a: a body the plugin cannot see is a deny, never a silent
            // allow (this is what the content-type matrix proved necessary).
            Some(b) if b.len() <= MAX_BODY_BYTES => b,
            Some(_) => return Decision::deny("body-too-large", "create body exceeds cap", None),
            None => {
                return Decision::deny(
                    "create-body-required",
                    "create spec body is required and must be visible",
                    None,
                )
            }
        };
        let spec: Value = match parse_json_strict(body) {
            Ok(v) => v,
            Err("duplicate-json-key") => {
                return Decision::deny(
                    "create-duplicate-key",
                    "create body contains duplicate or case-folded duplicate JSON keys",
                    None,
                )
            }
            Err(_) => {
                return Decision::deny(
                    "create-body-unparseable",
                    "create body is not valid JSON",
                    None,
                )
            }
        };
        let obj = match spec.as_object() {
            Some(o) => o,
            None => {
                return Decision::deny(
                    "create-body-unparseable",
                    "create body is not an object",
                    None,
                )
            }
        };
        // Reject unknown query parameters on create (only `name` is allowed)
        // and reject duplicate `name` parameters.
        let mut name = String::new();
        let mut seen_name = false;
        if let Some(query) = query_string(&req.uri) {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let Some((k, v)) = pair.split_once('=') else {
                    return Decision::deny(
                        "create-query-param",
                        "malformed query parameter in create request",
                        None,
                    );
                };
                let decoded_key = percent_decode(k);
                if decoded_key != "name" {
                    return Decision::deny(
                        "create-query-param",
                        format!("query parameter '{decoded_key}' is not permitted on create"),
                        None,
                    );
                }
                if seen_name {
                    return Decision::deny(
                        "create-name",
                        "duplicate container name parameter is denied",
                        None,
                    );
                }
                seen_name = true;
                name = percent_decode(v);
            }
        }
        if !is_scanner_name(&name) {
            return Decision::deny(
                "create-name",
                "container name must be firecrow-scan-<uuid>",
                None,
            );
        }
        let image = match obj.get("Image") {
            Some(Value::String(s)) => s.as_str(),
            _ => {
                return Decision::deny(
                    "create-image",
                    "container Image must be an approved string",
                    None,
                )
            }
        };
        if !APPROVED_IMAGES.contains(&image) {
            return Decision::deny(
                "create-image",
                format!("image '{image}' is not approved"),
                None,
            );
        }
        let hc = match obj.get("HostConfig") {
            None => None,
            Some(Value::Object(o)) => Some(o),
            Some(_) => {
                return Decision::deny(
                    "create-hostconfig",
                    "HostConfig must be a JSON object",
                    None,
                )
            }
        };
        let deny = |rule: &'static str, msg: String| Decision::deny(rule, msg, None);

        // Gap 4: mistyped security fields are denied, never treated as
        // "absent, therefore unrestricted". Presence with the wrong JSON type
        // means the daemon would apply its own default, which this channel
        // must not silently accept.
        if let Some(v) = hc.and_then(|h| h.get("Privileged")) {
            if v.as_bool() != Some(false) {
                return deny(
                    "create-privileged",
                    "Privileged must be explicitly false".into(),
                );
            }
        }
        // Docker's canonical encoding of "no additions" is JSON null (real CLI
        // wire capture: `"CapAdd":null`), identical to an empty array. Null and
        // [] pass; any non-empty array or any mistyped non-null value (string,
        // bool, object, number) is denied — a mistyped field is never read as
        // "absent, therefore unrestricted" (gap 4).
        if let Some(v) = hc.and_then(|h| h.get("CapAdd")) {
            if !v.is_null() {
                match v.as_array() {
                    Some(caps) if caps.is_empty() => {}
                    _ => return deny("create-capadd", "capability additions are denied".into()),
                }
            }
        }
        if hc.and_then(|h| h.get("CapDrop")).and_then(|v| v.as_array())
            != Some(&vec![Value::String("ALL".to_string())])
        {
            return deny("create-capdrop", "CapDrop must be exactly [ALL]".into());
        }
        // Top-level anonymous Volumes would bypass ReadonlyRootfs: true with
        // writable storage. Reject any non-empty Volumes map.
        if let Some(v) = obj.get("Volumes") {
            if !v.is_null() {
                match v.as_object() {
                    Some(m) if m.is_empty() => {}
                    _ => {
                        return deny(
                            "create-volumes",
                            "top-level container Volumes are denied".into(),
                        )
                    }
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("Binds")) {
            if !v.is_null() {
                let binds = match v.as_array() {
                    Some(a) => a,
                    None => return deny("create-binds", "Binds must be an array".into()),
                };
                for b in binds {
                    let s = match b.as_str() {
                        Some(s) => s,
                        None => return deny("create-binds", "bind entries must be strings".into()),
                    };
                    let mut parts = s.split(':');
                    let host = parts.next().unwrap_or("");
                    let container = parts.next().unwrap_or("");
                    let opts = parts.next().unwrap_or("");
                    if parts.next().is_some() || host.is_empty() || container.is_empty() {
                        return deny(
                            "create-binds",
                            format!("bind '{s}' has an unsupported shape"),
                        );
                    }
                    if host_source_denied(host) {
                        return deny(
                            "create-binds",
                            format!("bind host source '{host}' is not permitted"),
                        );
                    }
                    let bind_opts: Vec<&str> = opts.split(',').collect();
                    let valid_opts = !bind_opts.is_empty()
                        && bind_opts.contains(&"ro")
                        && bind_opts
                            .iter()
                            .all(|o| matches!(*o, "ro" | "nosuid" | "nodev" | "noexec"));
                    if !ALLOWED_BIND_TARGETS.contains(&container) || !valid_opts {
                        return deny(
                            "create-binds",
                            format!("bind '{s}' is not one of the read-only staging mounts"),
                        );
                    }
                }
            }
        }
        // Gap 3: the structured mount API is an alternate representation of
        // the same host access. Any `Mounts` entry (bind or otherwise) and
        // any `VolumesFrom` entry widens the boundary and is denied: the
        // frozen scanner-launch contract uses string `Binds` only. Null/[]
        // mean "none present" (real CLI wire capture: both null) and pass;
        // mistyped non-null values are denied.
        if let Some(v) = hc.and_then(|h| h.get("Mounts")) {
            if !v.is_null() {
                let deny_mounts = || deny("create-mounts", "structured Mounts are denied".into());
                match v.as_array() {
                    Some(m) if m.is_empty() => {}
                    _ => return deny_mounts(),
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("VolumesFrom")) {
            if !v.is_null() {
                let deny_vf = || deny("create-volumesfrom", "VolumesFrom is denied".into());
                match v.as_array() {
                    Some(a) if a.is_empty() => {}
                    _ => return deny_vf(),
                }
            }
        }
        let net = match hc.and_then(|h| h.get("NetworkMode")) {
            Some(Value::String(s)) => s.as_str(),
            _ => {
                return deny(
                    "create-network",
                    "NetworkMode must be an explicit permitted string".into(),
                )
            }
        };
        if !ALLOWED_NETWORKS.contains(&net) {
            return deny(
                "create-network",
                format!("network mode '{net}' is not permitted"),
            );
        }
        // Bind image to its approved network mode: only osv-scanner may attach
        // to scanners-internal; gitleaks and semgrep must stay on `none`.
        let img = obj.get("Image").and_then(|v| v.as_str()).unwrap_or("");
        let is_osv = img.contains("osv-scanner");
        if is_osv && net != "scanners-internal" {
            return deny(
                "create-network",
                format!("image '{img}' must use scanners-internal, got '{net}'"),
            );
        }
        if !is_osv && net != "none" {
            return deny(
                "create-network",
                format!("image '{img}' must use network mode 'none', got '{net}'"),
            );
        }
        for key in ["PidMode", "IpcMode", "UTSMode", "UsernsMode"] {
            match hc.and_then(|h| h.get(key)) {
                None => {}
                Some(Value::String(s)) if s.is_empty() => {}
                _ => {
                    return deny(
                        "create-namespace",
                        format!("{key} must be absent or empty (host {key} is denied)"),
                    )
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("Devices")) {
            if !v.is_null() {
                match v.as_array() {
                    Some(d) if d.is_empty() => {}
                    _ => return deny("create-devices", "device passthrough is denied".into()),
                }
            }
        }
        // Gap 10 boundary: the frozen scanner-launch contract pins an
        // overridden entrypoint to `sh` only (sandbox.rs:755-761). A create
        // body carrying any other Entrypoint override is denied; absent
        // entrypoint keeps the image default.
        if let Some(v) = obj.get("Entrypoint") {
            let ok = match v {
                Value::Null => true,
                Value::String(s) => s == "sh",
                Value::Array(a) => a.len() == 1 && a[0] == Value::String("sh".to_string()),
                _ => false,
            };
            if !ok {
                return deny(
                    "create-entrypoint",
                    "Entrypoint override must be absent or exactly sh".into(),
                );
            }
        }
        if let Some(v) = obj.get("Cmd") {
            match v {
                Value::Array(a)
                    if !a.is_empty() && a.iter().all(|e| matches!(e, Value::String(_))) => {}
                _ => return deny("create-cmd", "Cmd must be a non-empty string array".into()),
            }
        }
        if obj.get("User").and_then(|v| v.as_str()) != Some(SANDBOX_USER) {
            return deny(
                "create-user",
                format!("container User must be {SANDBOX_USER}"),
            );
        }
        // ReadonlyRootfs is a HostConfig field (real CLI wire capture places
        // it there). A top-level `ReadonlyRootfs` is ignored by the daemon,
        // so accepting it would authorize a container that is NOT read-only;
        // require the canonical HostConfig location to be explicitly true.
        if hc
            .and_then(|h| h.get("ReadonlyRootfs"))
            .and_then(|v| v.as_bool())
            != Some(true)
        {
            return deny(
                "create-readonly",
                "HostConfig.ReadonlyRootfs must be true".into(),
            );
        }
        // Real CLI wire capture for `--security-opt=no-new-privileges`
        // (sandbox.rs:824) sends the bare spelling ["no-new-privileges"];
        // `:true`/`=true` are equivalent enabled spellings. Every entry must
        // be a string and must be one of those enabled spellings — any other
        // security option (including the disabled `=false` form and mistyped
        // non-string entries) is denied (gap 4: mistyped never means absent).
        let secopts: Option<Vec<&str>> = hc.and_then(|h| h.get("SecurityOpt")).and_then(|v| {
            v.as_array()
                .and_then(|a| a.iter().map(|e| e.as_str()).collect::<Option<Vec<_>>>())
        });
        let secopts = match secopts {
            Some(s) if !s.is_empty() => s,
            _ => {
                return deny(
                    "create-securityopt",
                    "SecurityOpt must be a non-empty string list enabling no-new-privileges".into(),
                )
            }
        };
        for opt in &secopts {
            match *opt {
                "no-new-privileges" | "no-new-privileges=true" | "no-new-privileges:true" => {}
                _ => {
                    return deny(
                        "create-securityopt",
                        format!("security option '{opt}' is not permitted on this channel"),
                    )
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("Tmpfs")) {
            let tmpfs = match v.as_object() {
                Some(o) => o,
                None => return deny("create-tmpfs", "Tmpfs must be an object".into()),
            };
            if tmpfs.len() > 4 {
                return deny("create-tmpfs", "Tmpfs entry count exceeds limit (4)".into());
            }
            for (dest, opts) in tmpfs.iter() {
                if !valid_tmpfs_dest(dest) {
                    return deny(
                        "create-tmpfs",
                        format!("tmpfs destination '{dest}' is not a safe path under /work"),
                    );
                }
                let Some(o) = opts.as_str() else {
                    return deny(
                        "create-tmpfs",
                        format!("tmpfs options for '{dest}' must be a string"),
                    );
                };
                let mut seen = std::collections::HashSet::new();
                for flag in o.split(',') {
                    let (key, val) = match flag.split_once('=') {
                        Some((k, v)) => (k, Some(v)),
                        None => (flag, None),
                    };
                    if !matches!(key, "rw" | "noexec" | "nosuid" | "nodev" | "size") {
                        return deny(
                            "create-tmpfs",
                            format!("tmpfs option '{flag}' is not permitted"),
                        );
                    }
                    if key == "size" {
                        let ok = val.is_some_and(valid_tmpfs_size);
                        if !ok {
                            return deny(
                                "create-tmpfs",
                                format!("tmpfs size option '{flag}' is invalid or exceeds 128m"),
                            );
                        }
                    } else if val.is_some() {
                        return deny(
                            "create-tmpfs",
                            format!("tmpfs flag '{flag}' must not carry a value"),
                        );
                    }
                    if !seen.insert(key) {
                        return deny("create-tmpfs", format!("duplicate tmpfs option in '{o}'"));
                    }
                }
                if !(seen.contains("noexec") && seen.contains("nosuid") && seen.contains("nodev")) {
                    return deny(
                        "create-tmpfs",
                        "tmpfs must carry noexec,nosuid,nodev".into(),
                    );
                }
            }
        }
        // CRIT-02: NetworkingConfig must be absent, null, or carry an empty
        // EndpointsConfig map — attaching to any extra network is denied.
        if let Some(v) = obj.get("NetworkingConfig") {
            if !v.is_null() {
                let nc = match v.as_object() {
                    Some(o) => o,
                    None => {
                        return deny(
                            "create-networking",
                            "NetworkingConfig must be an object or null".into(),
                        )
                    }
                };
                for k in nc.keys() {
                    if k != "EndpointsConfig" {
                        return deny(
                            "create-networking",
                            format!("NetworkingConfig key '{k}' is not permitted"),
                        );
                    }
                }
                if let Some(ep) = nc.get("EndpointsConfig") {
                    if !ep.is_null() {
                        match ep.as_object() {
                            Some(m) if m.is_empty() => {}
                            _ => {
                                return deny(
                                    "create-networking",
                                    "NetworkingConfig.EndpointsConfig must be empty".into(),
                                )
                            }
                        }
                    }
                }
            }
        }
        // CRIT-02: cgroup namespace/parent/path confinement.
        if let Some(v) = hc.and_then(|h| h.get("CgroupnsMode")) {
            if !v.is_null() {
                match v.as_str() {
                    Some("" | "private") => {}
                    _ => {
                        return deny(
                            "create-cgroup",
                            "CgroupnsMode must be absent, empty, or 'private'".into(),
                        )
                    }
                }
            }
        }
        for key in ["CgroupParent", "Cgroup"] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_str() {
                        Some("") => {}
                        _ => {
                            return deny("create-cgroup", format!("{key} must be absent or empty"))
                        }
                    }
                }
            }
        }
        // CRIT-02: MaskedPaths / ReadonlyPaths must not be overridden or cleared.
        for key in ["MaskedPaths", "ReadonlyPaths"] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    return deny(
                        "create-masked-paths",
                        format!("{key} must be absent or null"),
                    );
                }
            }
        }
        // CRIT-02: DeviceRequests / DeviceCgroupRules must be absent, null, or [].
        for key in ["DeviceRequests", "DeviceCgroupRules"] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_array() {
                        Some(a) if a.is_empty() => {}
                        _ => {
                            return deny(
                                "create-devices",
                                format!("{key} must be absent, null, or empty"),
                            )
                        }
                    }
                }
            }
        }
        // Constrain Env to an explicit allowlist of safe keys/prefixes so
        // loader/runtime hijack variables (LD_PRELOAD, LD_LIBRARY_PATH,
        // PYTHONPATH, etc.) cannot be injected into scanner containers.
        if let Some(v) = obj.get("Env") {
            if !v.is_null() {
                let entries = match v.as_array() {
                    Some(a) => a,
                    None => return deny("create-env", "Env must be an array or null".into()),
                };
                for entry in entries {
                    let Some(s) = entry.as_str() else {
                        return deny("create-env", "Env entries must be strings".into());
                    };
                    let Some((key, _)) = s.split_once('=') else {
                        return deny(
                            "create-env",
                            format!("Env entry '{s}' must be in KEY=VALUE form"),
                        );
                    };
                    if !is_allowed_env_key(key) {
                        return deny("create-env", format!("Env key '{key}' is not permitted"));
                    }
                }
            }
        }
        // Reject ContainerIDFile, Isolation, CpusetCpus, CpusetMems overrides.
        for (key, rule) in [
            ("ContainerIDFile", "create-container-id-file"),
            ("Isolation", "create-isolation"),
            ("CpusetCpus", "create-cpuset"),
            ("CpusetMems", "create-cpuset"),
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_str() {
                        Some("") => {}
                        _ => {
                            return deny(rule, format!("{key} must be absent, null, or empty"));
                        }
                    }
                }
            }
        }
        // Reject Dns, DnsOptions, DnsSearch overrides.
        for key in ["Dns", "DnsOptions", "DnsSearch"] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_array() {
                        Some(a) if a.is_empty() => {}
                        _ => {
                            return deny(
                                "create-dns",
                                format!("{key} must be absent, null, or empty"),
                            )
                        }
                    }
                }
            }
        }
        // CRIT-02: Sysctls must be absent, null, or {}.
        if let Some(v) = hc.and_then(|h| h.get("Sysctls")) {
            if !v.is_null() {
                match v.as_object() {
                    Some(m) if m.is_empty() => {}
                    _ => return deny("create-sysctls", "Sysctls are denied".into()),
                }
            }
        }
        // CRIT-02: ExtraHosts / Links / GroupAdd must be absent, null, or [].
        for (key, rule) in [
            ("ExtraHosts", "create-extra-hosts"),
            ("Links", "create-links"),
            ("GroupAdd", "create-groupadd"),
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_array() {
                        Some(a) if a.is_empty() => {}
                        _ => return deny(rule, format!("{key} is denied")),
                    }
                }
            }
        }
        // CRIT-02: Runtime / VolumeDriver overrides denied.
        for (key, rule) in [
            ("Runtime", "create-runtime"),
            ("VolumeDriver", "create-volume-driver"),
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_str() {
                        Some("") => {}
                        _ => return deny(rule, format!("{key} override is denied")),
                    }
                }
            }
        }
        // CRIT-02: OomKillDisable / PublishAllPorts must be absent, null, or false.
        for (key, rule) in [
            ("OomKillDisable", "create-oom"),
            ("PublishAllPorts", "create-ports"),
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() && v.as_bool() != Some(false) {
                    return deny(rule, format!("{key} must be false"));
                }
            }
        }
        // CRIT-02: PortBindings must be absent, null, or {}.
        if let Some(v) = hc.and_then(|h| h.get("PortBindings")) {
            if !v.is_null() {
                match v.as_object() {
                    Some(m) if m.is_empty() => {}
                    _ => return deny("create-ports", "PortBindings are denied".into()),
                }
            }
        }
        // CRIT-02: Healthcheck and Shell overrides denied.
        if let Some(v) = obj.get("Healthcheck") {
            if !v.is_null() {
                return deny(
                    "create-healthcheck",
                    "Healthcheck override is denied".into(),
                );
            }
        }
        if let Some(v) = obj.get("Shell") {
            if !v.is_null() {
                match v.as_array() {
                    Some(a) if a.is_empty() => {}
                    _ => return deny("create-shell", "Shell override is denied".into()),
                }
            }
        }
        // CRIT-02: Resource limits — Docker CLI sends 0 when unset; reject
        // negative values (e.g. -1 unlimited) and excessive limits.
        let mut memory_limit: i64 = 0;
        if let Some(v) = hc.and_then(|h| h.get("Memory")) {
            if !v.is_null() {
                let Some(m) = v.as_i64() else {
                    return deny("create-resources", "Memory must be an integer".into());
                };
                if !(0..=MAX_MEMORY_BYTES).contains(&m) {
                    return deny(
                        "create-resources",
                        format!("Memory {m} is out of allowed bounds"),
                    );
                }
                memory_limit = m;
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("MemorySwap")) {
            if !v.is_null() {
                let Some(ms) = v.as_i64() else {
                    return deny("create-resources", "MemorySwap must be an integer".into());
                };
                let ok = ms == 0 || (memory_limit > 0 && ms == memory_limit);
                if !ok {
                    return deny(
                        "create-resources",
                        format!("MemorySwap {ms} must be 0 or equal to Memory ({memory_limit})"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("NanoCpus")) {
            if !v.is_null() {
                let Some(nc) = v.as_i64() else {
                    return deny("create-resources", "NanoCpus must be an integer".into());
                };
                if !(0..=MAX_NANO_CPUS).contains(&nc) {
                    return deny(
                        "create-resources",
                        format!("NanoCpus {nc} is out of allowed bounds"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("PidsLimit")) {
            if !v.is_null() {
                let Some(pl) = v.as_i64() else {
                    return deny("create-resources", "PidsLimit must be an integer".into());
                };
                if !(0..=MAX_PIDS_LIMIT).contains(&pl) {
                    return deny(
                        "create-resources",
                        format!("PidsLimit {pl} is out of allowed bounds"),
                    );
                }
            }
        }
        // Strict bounds on additional resource, scheduling, OOM, and ulimit fields.
        if let Some(v) = hc.and_then(|h| h.get("ShmSize")) {
            if !v.is_null() {
                let Some(s) = v.as_i64() else {
                    return deny("create-resources", "ShmSize must be an integer".into());
                };
                if !(0..=67_108_864).contains(&s) {
                    return deny(
                        "create-resources",
                        format!("ShmSize {s} exceeds 64 MiB limit"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("OomScoreAdj")) {
            if !v.is_null() {
                let Some(o) = v.as_i64() else {
                    return deny("create-oom", "OomScoreAdj must be an integer".into());
                };
                if !(0..=1000).contains(&o) {
                    return deny(
                        "create-oom",
                        format!("OomScoreAdj {o} must be within 0..=1000"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("MemoryReservation")) {
            if !v.is_null() {
                let Some(mr) = v.as_i64() else {
                    return deny(
                        "create-resources",
                        "MemoryReservation must be an integer".into(),
                    );
                };
                let upper = if memory_limit > 0 {
                    memory_limit
                } else {
                    MAX_MEMORY_BYTES
                };
                if !(0..=upper).contains(&mr) {
                    return deny(
                        "create-resources",
                        format!("MemoryReservation {mr} is out of allowed bounds"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("MemorySwappiness")) {
            if !v.is_null() {
                let Some(sw) = v.as_i64() else {
                    return deny(
                        "create-resources",
                        "MemorySwappiness must be an integer".into(),
                    );
                };
                // Docker CLI 29.1.3 emits -1 by default (create_cli_sandbox_shape.json).
                if !matches!(sw, -1 | 0) {
                    return deny(
                        "create-resources",
                        format!("MemorySwappiness {sw} must be -1 or 0"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("CpuShares")) {
            if !v.is_null() {
                let Some(cs) = v.as_i64() else {
                    return deny("create-resources", "CpuShares must be an integer".into());
                };
                if !(0..=4096).contains(&cs) {
                    return deny(
                        "create-resources",
                        format!("CpuShares {cs} is out of allowed bounds"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("CpuPeriod")) {
            if !v.is_null() {
                let Some(cp) = v.as_i64() else {
                    return deny("create-resources", "CpuPeriod must be an integer".into());
                };
                if !(cp == 0 || (1000..=1_000_000).contains(&cp)) {
                    return deny(
                        "create-resources",
                        format!("CpuPeriod {cp} is out of allowed bounds"),
                    );
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("CpuQuota")) {
            if !v.is_null() {
                let Some(cq) = v.as_i64() else {
                    return deny("create-resources", "CpuQuota must be an integer".into());
                };
                if !(0..=4_000_000).contains(&cq) {
                    return deny(
                        "create-resources",
                        format!("CpuQuota {cq} is out of allowed bounds"),
                    );
                }
            }
        }
        for key in ["CpuRealtimePeriod", "CpuRealtimeRuntime"] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() && v.as_i64() != Some(0) {
                    return deny("create-resources", format!("{key} must be 0 or null"));
                }
            }
        }
        for (key, max) in [
            ("CpuCount", 4i64),
            ("CpuPercent", 100i64),
            ("IOMaximumBandwidth", 104_857_600i64),
            ("IOMaximumIOps", 10_000i64),
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    let Some(val) = v.as_i64() else {
                        return deny("create-resources", format!("{key} must be an integer"));
                    };
                    if !(0..=max).contains(&val) {
                        return deny(
                            "create-resources",
                            format!("{key} {val} is out of allowed bounds"),
                        );
                    }
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("BlkioWeight")) {
            if !v.is_null() {
                let Some(bw) = v.as_i64() else {
                    return deny("create-resources", "BlkioWeight must be an integer".into());
                };
                if !(bw == 0 || (10..=1000).contains(&bw)) {
                    return deny(
                        "create-resources",
                        format!("BlkioWeight {bw} is out of allowed bounds"),
                    );
                }
            }
        }
        for key in [
            "BlkioWeightDevice",
            "BlkioDeviceReadBps",
            "BlkioDeviceWriteBps",
            "BlkioDeviceReadIOps",
            "BlkioDeviceWriteIOps",
        ] {
            if let Some(v) = hc.and_then(|h| h.get(key)) {
                if !v.is_null() {
                    match v.as_array() {
                        Some(a) if a.is_empty() => {}
                        _ => {
                            return deny(
                                "create-resources",
                                format!("{key} must be absent, null, or empty"),
                            )
                        }
                    }
                }
            }
        }
        if let Some(v) = hc.and_then(|h| h.get("Ulimits")) {
            if !v.is_null() {
                let Some(list) = v.as_array() else {
                    return deny("create-ulimits", "Ulimits must be an array or null".into());
                };
                if list.len() > 4 {
                    return deny(
                        "create-ulimits",
                        "Ulimits entry count exceeds limit (4)".into(),
                    );
                }
                for entry in list {
                    let Some(obj) = entry.as_object() else {
                        return deny("create-ulimits", "Ulimits entry must be an object".into());
                    };
                    if obj.len() != 3
                        || !obj.contains_key("Name")
                        || !obj.contains_key("Soft")
                        || !obj.contains_key("Hard")
                    {
                        return deny(
                            "create-ulimits",
                            "Ulimits entry must contain exact keys Name, Soft, Hard".into(),
                        );
                    }
                    let Some(name) = obj.get("Name").and_then(|x| x.as_str()) else {
                        return deny("create-ulimits", "Ulimits.Name must be a string".into());
                    };
                    if name != "nofile" {
                        return deny(
                            "create-ulimits",
                            format!("Ulimits entry '{name}' is not permitted"),
                        );
                    }
                    let (Some(soft), Some(hard)) = (
                        obj.get("Soft").and_then(|x| x.as_i64()),
                        obj.get("Hard").and_then(|x| x.as_i64()),
                    ) else {
                        return deny(
                            "create-ulimits",
                            "Ulimits Soft and Hard must be integers".into(),
                        );
                    };
                    if !(1..=1024).contains(&soft) || !(soft..=1024).contains(&hard) {
                        return deny(
                            "create-ulimits",
                            format!("Ulimits nofile {soft}:{hard} exceeds allowed range 1..=1024"),
                        );
                    }
                }
            }
        }
        // Validate LogConfig if present so arbitrary log drivers cannot be set.
        if let Some(v) = hc.and_then(|h| h.get("LogConfig")) {
            if !v.is_null() {
                let lc = match v.as_object() {
                    Some(o) => o,
                    None => return deny("create-logconfig", "LogConfig must be an object".into()),
                };
                for k in lc.keys() {
                    if !matches!(k.as_str(), "Type" | "Config") {
                        return deny(
                            "create-logconfig",
                            format!("LogConfig key '{k}' is not permitted"),
                        );
                    }
                }
                if let Some(t) = lc.get("Type") {
                    if !t.is_null()
                        && !matches!(t.as_str(), Some("" | "none" | "json-file" | "local"))
                    {
                        return deny("create-logconfig", "LogConfig.Type is not permitted".into());
                    }
                }
                if let Some(c) = lc.get("Config") {
                    if !c.is_null() {
                        match c.as_object() {
                            Some(m) if m.is_empty() => {}
                            _ => {
                                return deny(
                                    "create-logconfig",
                                    "LogConfig.Config must be empty".into(),
                                )
                            }
                        }
                    }
                }
            }
        }
        // Only the empty/disabled restart contract is permitted: absent, `{}`,
        // or an explicit none shape with exact-case keys. Any live restart
        // policy would resurrect scanner containers and is denied.
        if let Some(v) = hc.and_then(|h| h.get("RestartPolicy")) {
            let ok = match v {
                Value::Null => true,
                Value::Object(o) if o.is_empty() => true,
                Value::Object(o) => {
                    let keys_ok = o
                        .keys()
                        .all(|k| matches!(k.as_str(), "Name" | "MaximumRetryCount"));
                    let name_ok = match o.get("Name") {
                        None | Some(Value::Null) => true,
                        Some(Value::String(s)) => s.is_empty() || s == "none" || s == "no",
                        _ => false,
                    };
                    let count_ok = match o.get("MaximumRetryCount") {
                        None | Some(Value::Null) => true,
                        Some(c) => c.as_u64() == Some(0),
                    };
                    keys_ok && name_ok && count_ok
                }
                _ => false,
            };
            if !ok {
                return deny("create-restartpolicy", "RestartPolicy is denied".into());
            }
        }
        // CRIT-01: Enforce exact-case strict key allowlists for both top-level
        // container spec and HostConfig so unknown or miscased fields (which Go
        // encoding/json would silently accept or case-fold) always fail closed.
        for key in obj.keys() {
            if !ALLOWED_TOP_LEVEL_KEYS.contains(&key.as_str()) {
                return deny(
                    "create-unknown-field",
                    format!("top-level field '{key}' is not permitted"),
                );
            }
        }
        if let Some(h) = hc {
            for key in h.keys() {
                if !ALLOWED_HOST_CONFIG_KEYS.contains(&key.as_str()) {
                    return deny(
                        "create-unknown-field",
                        format!("HostConfig field '{key}' is not permitted"),
                    );
                }
            }
        }
        Decision::allow("create-allowed", None)
    }

    /// `POST /AuthZPlugin.AuthZRes`: register container IDs seen in allowed
    /// create responses (M6). Gap 5: the daemon sends `ResponseBody` as
    /// base64 (M3/wire evidence); decode it strictly, require a JSON object
    /// with a non-empty string `Id`, and fail closed (register nothing) on
    /// any malformed or unexpected shape.
    pub fn observe(&self, res: &Value) -> bool {
        let body = match res.get("ResponseBody").and_then(|v| v.as_str()) {
            Some(b) => b,
            None => return false,
        };
        let raw = match b64_decode(body) {
            Some(r) => r,
            None => return false,
        };
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(_) => return false,
        };
        let obj = match parse_json_strict(&text) {
            Ok(Value::Object(o)) => o,
            _ => return false,
        };
        match obj.get("Id").and_then(|v| v.as_str()) {
            Some(id)
                if (12..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                if let Ok(mut guard) = self.registry.lock() {
                    guard.insert(id.to_string());
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// Append one JSONL decision record. Never logs request bodies.
    /// Gap 6: callers must pass the actual parsed Docker request
    /// (method/uri/identity), never a synthetic plugin-protocol envelope.
    /// Bodies, peer certificates, and header values are never logged.
    pub fn log_decision(
        &self,
        decision: &Decision,
        req: &AuthzRequest,
        elapsed: std::time::Duration,
    ) {
        let rec = serde_json::json!({
            "ts": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "decision": if decision.allow { "allow" } else { "deny" },
            "rule": decision.rule,
            "msg": decision.msg,
            "method": req.method,
            "uri": req.uri,
            "user": req.user,
            "user_authn": req.user_authn,
            "target": decision.target,
            "duration_ms": elapsed.as_millis(),
        });
        if let Ok(mut f) = self.logger.lock() {
            let _ = writeln!(f, "{}", rec);
        }
    }

    /// Handle an `AuthZPlugin.AuthZRes` envelope, failing closed whenever
    /// `RequestMethod`, `RequestUri`/`RequestURI`, or `ResponseStatusCode` is
    /// missing or malformed. Registers container IDs for 2xx
    /// `POST /containers/create` responses and evicts registered IDs on 2xx
    /// `DELETE /containers/{id}` responses.
    pub fn handle_authz_res(&self, res: &Value) -> bool {
        let Some(method) = res.get("RequestMethod").and_then(|x| x.as_str()) else {
            return false;
        };
        let Some(uri) = res
            .get("RequestUri")
            .or_else(|| res.get("RequestURI"))
            .and_then(|x| x.as_str())
        else {
            return false;
        };
        let Some(status) = res.get("ResponseStatusCode").and_then(|x| x.as_u64()) else {
            return false;
        };
        if !(200..=299).contains(&status) {
            return false;
        }
        let path = normalize_path(uri);
        if method.eq_ignore_ascii_case("POST") && path == "/containers/create" {
            self.observe(res)
        } else if method.eq_ignore_ascii_case("DELETE") && Self::is_container_delete(&path) {
            if let Some(target) = container_target(&path) {
                self.evict(target)
            } else {
                false
            }
        } else {
            false
        }
    }

    /// Remove a container ID from the registry (e.g. after a successful DELETE).
    pub fn evict(&self, id: &str) -> bool {
        self.registry
            .lock()
            .map(|mut guard| guard.remove(id))
            .unwrap_or(false)
    }

    /// Test/inspection helper: current registry contents.
    pub fn registered(&self) -> Vec<String> {
        self.registry
            .lock()
            .map(|g| g.snapshot())
            .unwrap_or_default()
    }
}

/// Ensure a tmpfs destination is `/work` or a normalized descendant under
/// `/work/` with no traversal, dot segments, duplicate slashes, trailing slash,
/// backslashes, or control characters.
fn valid_tmpfs_dest(dest: &str) -> bool {
    if dest == "/work" {
        return true;
    }
    let Some(rest) = dest.strip_prefix("/work/") else {
        return false;
    };
    if rest.is_empty()
        || rest.ends_with('/')
        || dest.contains('\\')
        || dest.chars().any(|c| c.is_control())
    {
        return false;
    }
    rest.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Cap tmpfs sizes to at most 128 MiB so an attacker cannot exhaust host RAM.
fn valid_tmpfs_size(raw: &str) -> bool {
    const MAX_BYTES: u64 = 128 * 1024 * 1024;
    if raw.is_empty() {
        return false;
    }
    let (digits, mult) = match raw.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024u64 * 1024),
        Some(b'g' | b'G') => (&raw[..raw.len() - 1], 1024u64 * 1024 * 1024),
        _ => (raw, 1u64),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(n) = digits.parse::<u64>() else {
        return false;
    };
    let Some(bytes) = n.checked_mul(mult) else {
        return false;
    };
    bytes > 0 && bytes <= MAX_BYTES
}

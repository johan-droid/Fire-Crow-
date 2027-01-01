//! Hardened sandbox — the execution boundary for every scanner.
//!
//! ```text
//!   host snapshot ──:ro──▶ /scan     (read-only, deterministic path)
//!   tmpfs               ──rw──▶ /work     (scratch, never touches the host)
//! ```
//!
//! # What the boundary guarantees
//!
//! [`docker_argv`] is the single place isolation is defined, so it can be
//! asserted exhaustively without Docker. Every run gets:
//!
//! * `--network=none` — no egress, so a scanner cannot exfiltrate a finding or
//!   a secret it just read.
//! * `--read-only` — the container root filesystem cannot be modified.
//! * `--cap-drop=ALL` + `--security-opt=no-new-privileges` — no capability
//!   acquisition, and no setuid-style escalation.
//! * `--user=65534:65534` — never root.
//! * `--cpus` / `-m` / `--pids-limit` — bounded CPU, memory, and process count,
//!   so a runaway scanner degrades instead of taking the VPS with it.
//! * `--init` — tini is PID 1 and reaps orphans; a scanner that forks cannot
//!   accumulate zombies or escape termination.
//! * `--rm` plus an explicit `docker rm -f` on timeout/cancel — no container
//!   outlives its run.
//!
//! The repository is mounted read-only at a fixed path, and the writable
//! [`WORK_DIR`] is a `tmpfs`: it is not a bind mount, so nothing a scanner
//! writes there ever reaches the host filesystem, and it is discarded with the
//! container.
//!
//! # Output and cleanup boundaries
//!
//! stdout and stderr are read with hard caps ([`MAX_STDOUT_BYTES`],
//! [`MAX_STDERR_BYTES`]) while streaming, never buffered whole, so a scanner
//! cannot exhaust worker memory by printing. Exceeding a cap is
//! [`AppError::OutputLimitExceeded`] — reported as `FAILED`, never as a result.
//!
//! On timeout or cancellation the child is killed, reaped, and the container
//! force-removed.

use crate::error::{AppError, Result};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// The unprivileged uid:gid the sandboxed process runs as.
///
/// `65534` is `nobody`/`nogroup` on essentially every Linux image, so an escaped
/// or compromised scanner still owns nothing. Never `0`/root.
pub const SANDBOX_USER: &str = "65534:65534";

/// Where the repository snapshot is mounted inside the container.
///
/// Read-only and deterministic: a scanner must never have to discover where its
/// input is, and a report path can never be confused with a writable path.
pub const SCAN_MOUNT: &str = "/scan";

/// Writable scratch for a scanner that needs temporary files.
///
/// A `tmpfs`, not a bind mount: writes never reach the host and the contents
/// die with the container. The root filesystem stays read-only.
pub const WORK_DIR: &str = "/work";

/// Size ceiling on the writable scratch area.
pub const WORK_TMPFS_SIZE: &str = "64m";

/// Size ceiling on each extra scratch path (`/tmp`, writable `HOME`, …).
///
/// Smaller than [`WORK_TMPFS_SIZE`]: these exist so a tool's runtime can
/// start, not so it can stage large artifacts. `noexec,nosuid,nodev` are all
/// enforced unconditionally in `docker_argv`.
pub const EXTRA_TMPFS_SIZE: &str = "32m";

/// Hard cap on captured stdout. A scanner's JSON report is orders of magnitude
/// smaller than this; beyond it the report is treated as unusable.
pub const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard cap on captured stderr. stderr is diagnostic only and is redacted
/// before it is persisted, so it gets a much smaller budget than stdout.
pub const MAX_STDERR_BYTES: usize = 1024 * 1024;

/// Read granularity for the bounded stream readers.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// How often the cancellation callback is consulted while a process runs.
const CANCEL_POLL_MS: u64 = 200;

/// How long a terminating process gets to exit before it is killed outright.
const KILL_GRACE: Duration = Duration::from_secs(5);

/// A read-only (or read-write) bind mount into the sandbox.
#[derive(Debug, Clone)]
pub struct SandboxMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

impl SandboxMount {
    /// The `host:container[:ro]` argument Docker expects.
    pub fn as_docker_spec(&self) -> String {
        let mut spec = format!("{}:{}", self.host_path, self.container_path);
        if self.read_only {
            spec.push_str(":ro");
        }
        spec
    }
}

/// Result of a sandboxed process.
#[derive(Debug, Clone)]
pub struct SandboxOutput {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// CPU/memory/pid ceilings applied to a sandboxed process.
///
/// Per-scanner, not global: a memory-hungry scanner gets its own ceiling
/// instead of being allowed to exhaust the host or forcing every scanner down
/// to the worst case. `clone` is required to hand a copy to the executor.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceLimits {
    pub cpus: f64,
    pub memory: String,
    pub pids_limit: u32,
}

/// The limits every scanner uses unless it declares its own.
impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpus: 1.0,
            memory: "512m".to_string(),
            pids_limit: 256,
        }
    }
}

impl ResourceLimits {
    /// Docker flags for these limits, in the order [`docker_argv`] applies them.
    pub fn as_docker_args(&self) -> Vec<String> {
        vec![
            format!("--cpus={}", self.cpus),
            format!("-m={}", self.memory),
            // Pin swap to the same ceiling so `-m` cannot be evaded via swap.
            format!("--memory-swap={}", self.memory),
            format!("--pids-limit={}", self.pids_limit),
        ]
    }

    fn validate(&self) -> Result<()> {
        if !(self.cpus.is_finite() && self.cpus > 0.0 && self.cpus <= 8.0) {
            return Err(AppError::BadRequest(format!(
                "sandbox cpus must be in (0, 8], got {}",
                self.cpus
            )));
        }
        if !valid_memory(&self.memory) {
            return Err(AppError::BadRequest(format!(
                "sandbox memory {:?} must look like \"512m\" or \"2g\"",
                self.memory
            )));
        }
        if self.pids_limit == 0 || self.pids_limit > 2048 {
            return Err(AppError::BadRequest(format!(
                "sandbox pids_limit must be in 1..=2048, got {}",
                self.pids_limit
            )));
        }
        Ok(())
    }
}

/// `512m`, `2g`, `1024k` — a positive integer plus a unit. Anything else is
/// rejected rather than passed to Docker.
fn valid_memory(memory: &str) -> bool {
    let (num, unit) = match memory.strip_suffix(['m', 'M', 'g', 'G', 'k', 'K']) {
        Some(n) => (n, true),
        None => (memory, false),
    };
    if !unit {
        return false;
    }
    matches!(num.parse::<u64>(), Ok(n) if n > 0)
}

/// Timeout ceiling for one sandboxed run, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 3600;

/// Network access granted to a sandboxed run.
///
/// # Deny-by-default
///
/// The contract is: **no scanner gets network access unless it explicitly
/// declares an exception here.** [`NetworkMode::None`] is the default on
/// [`SandboxSpec`], and every scanner but one asks for nothing.
///
/// | Mode | Docker flag | Who |
/// |------|-------------|-----|
/// | `None` | `--network=none` | every scanner (default) |
/// | `Bridge` | `--network=bridge` | nothing (retired by G1; kept only so recorded history still parses) |
/// | `Filtered` | `--network=scanners-internal` | OSV only: the internal network has no external route, so the filtering-proxy sidecar (the sole straddler) is the only path out |
///
/// `Bridge` used to be OSV's exception for the live vulnerability database.
/// G1 (FC-ZT-SEC-001 §4) proved that exception unenforceable — a container on
/// the default bridge has a full external route and the proxy env vars are
/// honor-based — so OSV moved to `Filtered`: attachment ONLY to the
/// `internal: true` `scanners-internal` network, where no direct socket can
/// leave and the sidecar is the only egress. `none` scanners never move up
/// to `Filtered`: `--network=none` remains the stronger boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkMode {
    /// `--network=none`. The default, and the only mode most scanners use.
    #[default]
    None,
    /// `--network=bridge`. RETIRED — do not assign to new scanners. It
    /// remains representable so historical execution records and the
    /// `docker_argv` contract keep parsing; `enforce_execution_policy`
    /// rejects it for every current scanner (see the allowlist below).
    Bridge,
    /// `--network=scanners-internal`. The provisioned internal network
    /// (compose: `internal: true`, fixed name, created before `up`). The
    /// container gets container-to-container DNS and no external route;
    /// egress flows solely through the filtering-proxy sidecar via the
    /// operator's `OSV_EGRESS_PROXY` (`http://egress-proxy:3128` in compose).
    Filtered,
}

impl NetworkMode {
    /// The Docker network argument for this mode.
    pub fn as_docker_arg(self) -> String {
        match self {
            Self::None => "--network=none".into(),
            Self::Bridge => "--network=bridge".into(),
            // Fixed topology-contract name (see the variant docs): the
            // network is provisioned with exactly this name before `up`, so
            // the backend never has to discover a compose-prefixed name.
            Self::Filtered => "--network=scanners-internal".into(),
        }
    }

    /// Stable name for execution records and tests.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bridge => "bridge",
            Self::Filtered => "filtered",
        }
    }

    /// True only for the live filtered exception, so a caller can assert that
    /// a scanner did not quietly gain egress. The retired `Bridge` is
    /// deliberately NOT excepted: it must never execute, so no code path may
    /// treat it as "needs proxy / may have egress".
    pub fn is_excepted(self) -> bool {
        matches!(self, Self::Filtered)
    }
}

/// Everything needed to run one command under the sandbox.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// Pinned image reference. Must pass [`validate_pinned_image`].
    pub image: String,
    /// Optional `--entrypoint` override. `None` keeps the image default.
    ///
    /// When set it must be a bare binary name or absolute path (`sh`,
    /// `/bin/sh`): never a flag, never a shell string. The gitleaks scanner
    /// sets `sh` so its JSON report can be written to the tmpfs scratch area
    /// and then streamed to stdout with `cat`; that shell text is fixed
    /// scanner-owned text over constant paths, never scanner output.
    pub entrypoint: Option<String>,
    /// Network access for this run. Deny-by-default: [`NetworkMode::None`]
    /// renders `--network=none`, leaving no exfiltration path for whatever the
    /// scanner reads. Only a scanner that *declares* an exception gets
    /// [`NetworkMode::Filtered`] (internal network + proxy sidecar).
    pub network: NetworkMode,
    /// Argument vector. Never a shell string: an argument containing `;`, `|`,
    /// or `$(...)` is passed through as that literal argument. The one
    /// exception is a scanner-owned `sh -c` wrapper built from constants (see
    /// `entrypoint`); untrusted bytes never flow into it.
    pub command: Vec<String>,
    /// Host directories to expose. Repository mounts must be read-only.
    pub mounts: Vec<SandboxMount>,
    /// Extra writable scratch paths, as in-memory filesystems.
    ///
    /// [`WORK_DIR`] always exists. A tool that also needs a conventional
    /// temporary directory (`/tmp`) or a writable `HOME` asks for it here
    /// rather than the sandbox growing a writable root: the root filesystem
    /// stays read-only and every writable path is still a tmpfs that dies with
    /// the container. Paths are validated to be absolute and free of option
    /// metacharacters.
    pub extra_tmpfs: Vec<String>,
    /// Environment variables to set, e.g. `HOME=/work`.
    ///
    /// Names must be shell-safe identifiers and values free of newlines and
    /// NULs, so nothing can smuggle a second argument into the container.
    pub env: Vec<(String, String)>,
    pub timeout_secs: u64,
    pub limits: ResourceLimits,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl SandboxSpec {
    /// A spec with the standard output caps.
    pub fn new(
        image: impl Into<String>,
        command: Vec<String>,
        mounts: Vec<SandboxMount>,
        timeout_secs: u64,
        limits: ResourceLimits,
    ) -> Self {
        Self {
            image: image.into(),
            command,
            entrypoint: None,
            network: NetworkMode::default(),
            mounts,
            extra_tmpfs: Vec::new(),
            env: Vec::new(),
            timeout_secs,
            limits,
            max_stdout_bytes: MAX_STDOUT_BYTES,
            max_stderr_bytes: MAX_STDERR_BYTES,
        }
    }

    /// Add writable in-memory scratch paths, e.g. `/tmp`.
    ///
    /// Duplicates and the default scratch area are ignored, so a repeated path
    /// cannot produce two conflicting `--tmpfs` flags.
    pub fn with_extra_tmpfs<S: AsRef<str>>(mut self, paths: &[S]) -> Self {
        for path in paths {
            let path = path.as_ref().to_string();
            if path != WORK_DIR && !self.extra_tmpfs.contains(&path) {
                self.extra_tmpfs.push(path);
            }
        }
        self
    }

    /// Set environment variables for the run, e.g. `HOME=/work`.
    pub fn with_env<K: AsRef<str>, V: AsRef<str>>(mut self, vars: &[(K, V)]) -> Self {
        for (name, value) in vars {
            let (name, value) = (name.as_ref().to_string(), value.as_ref().to_string());
            if !self.env.iter().any(|(n, _)| *n == name) {
                self.env.push((name, value));
            }
        }
        self
    }

    /// Override the container entrypoint (validates in [`SandboxManager::run`]).
    pub fn with_entrypoint(mut self, entrypoint: Option<&str>) -> Self {
        self.entrypoint = entrypoint.map(|s| s.to_string());
        self
    }

    /// Declare this run's network access. Defaults to [`NetworkMode::None`];
    /// a scanner must ask for an exception to get one.
    pub fn with_network(mut self, network: NetworkMode) -> Self {
        self.network = network;
        self
    }

    /// Override the output caps, for tests and unusually chatty scanners.
    pub fn with_output_caps(mut self, stdout: usize, stderr: usize) -> Self {
        self.max_stdout_bytes = stdout;
        self.max_stderr_bytes = stderr;
        self
    }
}

/// Where pinned scanner configuration is mounted read-only.
///
/// Scanner *rules* are part of the scanner contract: a registry-fetched ruleset
/// would make a finding unreproducible, so rules travel as a pinned local file.
/// This is the only host path a scanner may observe besides the snapshot, and
/// it is still read-only.
pub const CONFIG_MOUNT: &str = "/config";

/// The host paths a scanner may observe: the repository snapshot, and pinned
/// scanner configuration. Nothing else — not `/`, not the Docker socket, not a
/// writable bind.
const ALLOWED_CONTAINER_PATHS: [&str; 2] = [SCAN_MOUNT, CONFIG_MOUNT];

/// Reject any mount that is not read-only, and not one of the two paths a
/// scanner is allowed to observe.
///
/// A writable bind would let a compromised scanner persist on the host or
/// corrupt the tree for the next scanner. Any other path would expose host
/// files or shadow `/work`. `:`/newline in the host path would escape the
/// `host:container:ro` spec itself.
fn validate_mount(mount: &SandboxMount) -> Result<()> {
    if mount.host_path.trim().is_empty() || mount.container_path.trim().is_empty() {
        return Err(AppError::BadRequest(
            "sandbox mount needs a host and a container path".into(),
        ));
    }
    if !mount.container_path.starts_with('/') {
        return Err(AppError::BadRequest(format!(
            "sandbox container path {} must be absolute",
            mount.container_path
        )));
    }
    if !ALLOWED_CONTAINER_PATHS.contains(&mount.container_path.as_str()) {
        return Err(AppError::BadRequest(format!(
            "sandbox container path must be one of {ALLOWED_CONTAINER_PATHS:?}, got {}",
            mount.container_path
        )));
    }
    if !mount.read_only {
        return Err(AppError::BadRequest(format!(
            "sandbox mount at {} must be read-only",
            mount.container_path
        )));
    }
    if mount
        .host_path
        .chars()
        .any(|c| c == ':' || c == '\n' || c == '\r' || c == '\0')
    {
        return Err(AppError::BadRequest(
            "sandbox host path contains an invalid character".into(),
        ));
    }
    Ok(())
}

/// Check a spec without running it: image pin, limits, timeout, command,
/// entrypoint, and mounts. [`SandboxManager::run`] applies this first, so a
/// bad spec fails before Docker is touched.
pub fn validate_spec(spec: &SandboxSpec) -> Result<()> {
    validate_pinned_image(&spec.image)?;
    spec.limits.validate()?;
    if spec.timeout_secs == 0 || spec.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(AppError::BadRequest(format!(
            "sandbox timeout must be in 1..={MAX_TIMEOUT_SECS}s, got {}",
            spec.timeout_secs
        )));
    }
    if spec.command.is_empty() {
        return Err(AppError::BadRequest(
            "sandbox command must not be empty".into(),
        ));
    }
    if let Some(entrypoint) = spec.entrypoint.as_deref() {
        // Positioned among the `docker run` options: a leading `-` would be
        // parsed as another option, whitespace would smuggle extra argv.
        if entrypoint.trim().is_empty()
            || entrypoint.starts_with('-')
            || entrypoint
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AppError::BadRequest(format!(
                "sandbox entrypoint {entrypoint:?} is not a valid binary"
            )));
        }
    }
    for mount in &spec.mounts {
        validate_mount(mount)?;
    }
    for path in &spec.extra_tmpfs {
        validate_tmpfs_path(path)?;
    }
    for (name, value) in &spec.env {
        validate_env(name, value)?;
    }
    Ok(())
}

/// An extra scratch path must be absolute and free of anything Docker could
/// read as an option or a second mount spec.
fn validate_tmpfs_path(path: &str) -> Result<()> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(AppError::BadRequest(format!(
            "sandbox scratch path {path:?} must be an absolute path"
        )));
    }
    if path
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | ',' | '=' | '\0'))
    {
        return Err(AppError::BadRequest(format!(
            "sandbox scratch path {path:?} contains an invalid character"
        )));
    }
    // The snapshot and ruleset mounts are read-only; scratch must never shadow them.
    if path == SCAN_MOUNT
        || path.starts_with(&format!("{SCAN_MOUNT}/"))
        || path == CONFIG_MOUNT
        || path.starts_with(&format!("{CONFIG_MOUNT}/"))
    {
        return Err(AppError::BadRequest(format!(
            "sandbox scratch path {path:?} must not shadow read-only mounts"
        )));
    }
    Ok(())
}

/// An environment name is a plain identifier and a value has no newlines or
/// NULs, so neither can inject an extra argv entry.
fn validate_env(name: &str, value: &str) -> Result<()> {
    let valid_name = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !valid_name {
        return Err(AppError::BadRequest(format!(
            "sandbox env name {name:?} is not a valid identifier"
        )));
    }
    if value.contains(['\n', '\r', '\0']) {
        return Err(AppError::BadRequest(format!(
            "sandbox env value for {name:?} contains a control character"
        )));
    }
    Ok(())
}

/// A unique container name, so a timed-out or cancelled run can be force-removed
/// by name even if the client process was already killed.
pub fn container_name() -> String {
    format!("firecrow-scan-{}", uuid::Uuid::new_v4())
}

/// Split an image reference into its name and its tag or digest.
///
/// Handles registries with ports, so `localhost:5000/foo` is not read as
/// name `localhost` with tag `5000/foo`.
pub fn split_image_ref(image: &str) -> (&str, Option<&str>) {
    if let Some(idx) = image.rfind('@') {
        return (&image[..idx], Some(&image[idx + 1..]));
    }
    let name_start = image.rfind('/').map(|i| i + 1).unwrap_or(0);
    match image[name_start..].rfind(':') {
        Some(i) => (&image[..name_start + i], Some(&image[name_start + i + 1..])),
        None => (image, None),
    }
}

/// Reject an unpinned image reference.
///
/// Scanner behaviour changing underneath Fire Crow makes an audit result
/// impossible to reproduce, so a floating reference is refused outright:
///
/// * `gitleaks` — no tag at all; resolves to whatever is newest.
/// * `:latest` — explicitly floating.
/// * `@sha256:<64 hex>` — accepted, and the strongest form.
/// * `:v8.18.4` — accepted.
pub fn validate_pinned_image(image: &str) -> Result<()> {
    let img = image.trim();
    if img.is_empty() {
        return Err(AppError::BadRequest(
            "scanner image must be explicitly configured".into(),
        ));
    }
    // Positioned after `docker run [flags]`: a leading `-` would be parsed as
    // a Docker flag, not an image. Whitespace/control would split or smuggle
    // extra argv. Both are refused outright.
    if img.starts_with('-') || img.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::BadRequest(format!(
            "scanner image {img:?} is not a valid pinned reference"
        )));
    }
    let (name, reference) = split_image_ref(img);
    if name.is_empty() {
        return Err(AppError::BadRequest(format!(
            "scanner image {img:?} has no image name"
        )));
    }
    match reference {
        None => Err(AppError::BadRequest(format!(
            "scanner image {img:?} is not pinned: name it with an explicit version tag or digest"
        ))),
        Some(digest) if digest.starts_with("sha256:") => {
            let hex = &digest["sha256:".len()..];
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(AppError::BadRequest(format!(
                    "scanner image {img:?} has a malformed digest"
                )))
            }
        }
        Some("") => Err(AppError::BadRequest(format!(
            "scanner image {img:?} has an empty version tag"
        ))),
        Some("latest") => Err(AppError::BadRequest(format!(
            "scanner image {img:?} must not use :latest — pin an explicit version or digest so results stay reproducible"
        ))),
        Some(_) => Ok(()),
    }
}

/// Execution allowlist — Phase A (F1) host boundary.
///
/// The backend reaches Docker through a least-privilege socket proxy, and the
/// proxy filters API *categories* but cannot inspect request *bodies*: a
/// `Privileged: true` create or a host bind would pass the proxy unchallenged.
/// This table is the content-level gate: [`SandboxManager::run`] rejects every
/// spec that is not exactly one of these scanner runs — including well-pinned
/// but unapproved images (e.g. `alpine:3.19`), a scanner asking for a network
/// it was not granted, or any non-`sh` entrypoint.
///
/// The pairs mirror the scanner descriptors (`Scanner::gitleaks/osv/semgrep`);
/// `docker_host_boundary` tests assert they cannot drift apart. OSV is the
/// sole networked workload, and since G1 (FC-ZT-SEC-001 §4) it rides the
/// `Filtered` internal network behind the mandatory filtering-proxy sidecar:
/// `run_dependency_scan` refuses to execute without a validated
/// `OSV_EGRESS_PROXY`, so an unproxied container never exists, and a
/// `Bridge` container never exists either — `bridge` is retired for every
/// current scanner (a full external route the proxy env vars cannot revoke).
/// Nothing else gets egress because nothing stronger is representable.
/// `none` scanners stay `none`: the internal network would be a widening.
pub const APPROVED_SCANNER_EXECUTIONS: [(&str, NetworkMode); 3] = [
    ("ghcr.io/gitleaks/gitleaks:v8.18.4", NetworkMode::None),
    ("ghcr.io/google/osv-scanner:v2.2.4", NetworkMode::Filtered),
    ("semgrep/semgrep:1.96.0", NetworkMode::None),
];

/// Host paths a scanner bind may never aim at, even read-only.
///
/// [`validate_mount`] already restricts binds to `/scan` + `/config`; this
/// additionally rejects sensitive host sources outright, so a future caller
/// cannot aim a read-only bind at host secrets or the Docker socket itself.
/// Snapshot staging directories (server tempdirs) and the pinned ruleset
/// directory are the only legitimate sources.
/// Lexically normalize an absolute path (`.`, `..`, duplicate slashes)
/// without touching the filesystem, so the denylist below judges what the
/// path resolves to rather than how it is spelled. `..` past the root stays
/// at the root. This does not resolve symlinks: a pre-existing symlink inside
/// an allowed tree pointing at a sensitive target is out of scope for a
/// string check and is contained instead by read-only mounts, `--user`,
/// `--cap-drop=ALL`, and `no-new-privileges` on the container itself.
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

fn reject_sensitive_host_path(host_path: &str) -> Result<()> {
    if !host_path.starts_with('/') {
        return Err(AppError::BadRequest(
            "sandbox host path must be absolute".into(),
        ));
    }
    let cleaned = canonical_host_path(host_path);
    const DENIED_EXACT: [&str; 2] = ["/", "/var/run/docker.sock"];
    const DENIED_PREFIXES: [&str; 7] = [
        "/proc/",
        "/sys/",
        "/dev/",
        "/etc/",
        "/root/",
        "/var/run/",
        "/run/",
    ];
    // Boundary-aware: `/etc` itself is denied, not just `/etc/...`, and the
    // comparison runs on the canonicalized path so `/tmp/../etc/shadow` and
    // `//etc/passwd` are judged as what they resolve to.
    let denied = DENIED_EXACT.contains(&cleaned.as_str())
        || DENIED_PREFIXES
            .iter()
            .any(|p| cleaned.starts_with(p) || cleaned == p.trim_end_matches('/'));
    if denied {
        return Err(AppError::BadRequest(format!(
            "sandbox host path {host_path:?} is not an observable scanner input"
        )));
    }
    Ok(())
}

/// Assert the built argv carries the hardening contract and none of the
/// Docker capabilities Phase A removes.
///
/// [`docker_argv`] never emits these; this re-asserts the invariant at the
/// point of execution so a future builder change fails closed instead of
/// silently widening the boundary.
fn assert_hardened_argv(argv: &[String], network: NetworkMode) -> Result<()> {
    const REQUIRED: [&str; 7] = [
        "run",
        "--rm",
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
    ];
    for flag in REQUIRED {
        if !argv.iter().any(|a| a == flag) {
            return Err(AppError::Internal(format!(
                "sandbox argv lost required flag {flag}"
            )));
        }
    }
    let expected_net = network.as_docker_arg();
    if !argv.contains(&expected_net) {
        return Err(AppError::Internal(
            "sandbox argv lost its declared network mode".into(),
        ));
    }
    if argv.first().map(|s| s.as_str()) != Some("run") {
        return Err(AppError::Internal(
            "sandbox argv must be a `run` invocation".into(),
        ));
    }
    for a in argv {
        // `--pids-limit=` is required hardening, not `--pid=`: the prefix
        // check below deliberately requires the `=` right after `--pid`.
        let forbidden = a == "--privileged"
            || a.starts_with("--pid=")
            || a == "--network=host"
            || a.starts_with("--uts=")
            || a.starts_with("--ipc=")
            || a.starts_with("--cap-add")
            || a == "--device"
            || a.starts_with("--device=")
            || a == "--volumes-from"
            || a.starts_with("--volumes-from=")
            || a == "exec"
            || a.contains("docker.sock");
        if forbidden {
            return Err(AppError::Internal(format!(
                "sandbox argv contains a forbidden Docker capability: {a:?}"
            )));
        }
    }
    Ok(())
}

/// Enforce the Phase A execution policy on a spec, before Docker is touched.
///
/// Additive to [`validate_spec`]: pin *format*, limits, timeout, entrypoint
/// shape, and mount shape are checked there; here the spec must additionally
/// be an approved scanner run on approved host paths, and the argv it renders
/// must carry the hardening contract with no forbidden capability.
pub fn enforce_execution_policy(spec: &SandboxSpec) -> Result<()> {
    if !APPROVED_SCANNER_EXECUTIONS.contains(&(spec.image.as_str(), spec.network)) {
        return Err(AppError::BadRequest(format!(
            "sandbox execution is not an approved scanner run: {:?} ({})",
            spec.image,
            spec.network.as_str(),
        )));
    }
    // The only entrypoint scanners use is `sh`, for the constant-owned
    // report-streaming wrapper. Anything else is rejected here even though
    // `validate_spec` already constrains its shape.
    if let Some(entrypoint) = spec.entrypoint.as_deref() {
        if entrypoint != "sh" {
            return Err(AppError::BadRequest(format!(
                "sandbox entrypoint {entrypoint:?} is not an approved scanner entrypoint"
            )));
        }
    }
    for mount in &spec.mounts {
        reject_sensitive_host_path(&mount.host_path)?;
    }
    assert_hardened_argv(&docker_argv(spec, "firecrow-policy-check"), spec.network)?;
    Ok(())
}

/// Restore the single allowlisted ambient variable the docker client needs.
///
/// [`SandboxManager::run`] clears the ambient environment so host configuration
/// cannot change how Docker is invoked. The one exception is `DOCKER_HOST`:
/// without it the client would always dial the default unix socket — exactly
/// the unrestricted access Phase A removed. The value is operator
/// configuration (compose sets `tcp://docker-socket-proxy:2375`), never
/// repository or user input, and only `tcp://host:port` form is restored —
/// never a unix socket path, credentials, or extra components. Anything else
/// fails closed: the client errors and the run reports FAILED, never clean.
pub fn validated_docker_host(raw: &std::ffi::OsStr) -> Option<String> {
    let value = raw.to_str()?;
    let rest = value.strip_prefix("tcp://")?;
    let (host, port) = rest.rsplit_once(':')?;
    if host.is_empty()
        || host.starts_with(['.', '-'])
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(format!("tcp://{host}:{port}"))
}

/// Parse the `X.Y.Z` version out of `docker --version` output.
///
/// Real output shapes (all observed):
///   `Docker version 29.1.3, build 29.1.3-0ubuntu3~24.04.2`   (Ubuntu package)
///   `Docker version 29.1.3, build f52814d`                   (static binary)
///   `Docker version 20.10.24, build 20.10.24`                (bookworm package)
///
/// The version token carries a trailing comma, so a naive `split('.')` leaves
/// `"3,"` unparseable and the whole preflight fails on a *supported* CLI —
/// the exact defect this function exists to prevent. Each numeric component is
/// therefore truncated at the first non-digit rather than parsed wholesale.
/// Returns None when no `major.minor.patch` triple can be found.
fn parse_docker_cli_version(stdout: &str) -> Option<(u32, u32, u32)> {
    // The first whitespace-separated token that *starts* with a digit is the
    // version (the leading words are "Docker version").
    let token = stdout
        .split_whitespace()
        .find(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))?;

    let mut nums = Vec::with_capacity(3);
    for part in token.split('.') {
        // Take the leading digit run; stop at ',', '-', '+' or any suffix.
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        nums.push(digits.parse::<u32>().ok()?);
        if nums.len() == 3 {
            break;
        }
    }
    match nums.as_slice() {
        [a, b, c] => Some((*a, *b, *c)),
        _ => None,
    }
}

/// F-G2-05 compatibility preflight: verifies the docker CLI version is new
/// enough to speak to the daemon's minimum API version (1.44 on this host).
/// A client older than the daemon's MinAPIVersion gets "client version too
/// old" and every scanner run fails. Fail fast with a clear message instead
/// of a cryptic daemon error.
///
/// Debian bookworm's `docker.io` pins to 20.10.24 (API 1.41), which is below
/// the minimum required (24.0.0 → API 1.44). This check catches that before
/// any scan is attempted.
async fn validate_docker_cli_version() -> Result<()> {
    // Minimum docker CLI version that supports API 1.44 (daemon MinAPIVersion).
    const MIN_DOCKER_VERSION: (u32, u32, u32) = (24, 0, 0);

    let output = tokio::process::Command::new("docker")
        .arg("--version")
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("docker CLI not found: {e}")))?;

    if !output.status.success() {
        return Err(AppError::Internal(
            "docker --version exited non-zero".into(),
        ));
    }

    let version_str = String::from_utf8_lossy(&output.stdout);
    let version = parse_docker_cli_version(&version_str)
        .ok_or_else(|| AppError::Internal("could not parse docker version".into()))?;

    if version < MIN_DOCKER_VERSION {
        return Err(AppError::Internal(format!(
            "docker CLI version {}.{}.{} is too old; minimum required is {}.{}.{} for daemon API compatibility (F-G2-05)",
            version.0, version.1, version.2,
            MIN_DOCKER_VERSION.0, MIN_DOCKER_VERSION.1, MIN_DOCKER_VERSION.2,
        )));
    }

    Ok(())
}

/// Build the exact `docker` argument vector for a run.
///
/// Pure, so the whole isolation contract is verifiable without Docker. Every
/// flag that defines the boundary lives here and nowhere else.
pub fn docker_argv(spec: &SandboxSpec, name: &str) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "run".into(),
        // Removed on normal exit; force-removed on timeout/cancel.
        "--rm".into(),
        // Unique name so an abandoned container is addressable.
        "--name".into(),
        name.into(),
        // tini as PID 1: reaps orphaned grandchildren, forwards signals.
        "--init".into(),
    ];
    // Deny-by-default. A scanner cannot reach the network unless its
    // descriptor declared a `NetworkMode` exception (see `NetworkMode`).
    argv.push(spec.network.as_docker_arg());
    argv.extend([
        // Root filesystem immutable; only the tmpfs below is writable.
        "--read-only".into(),
        // Isolate cgroup namespace from host hierarchy.
        "--cgroupns=private".into(),
        // Bound open file descriptors per container.
        "--ulimit=nofile=1024:1024".into(),
        // No capabilities, and no way to acquire any.
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges".into(),
        // Never root.
        format!("--user={SANDBOX_USER}"),
    ]);
    // Optional entrypoint override, before the image. Validated in `run`, so
    // a flag-shaped value can never reach Docker here.
    if let Some(entrypoint) = spec.entrypoint.as_deref() {
        argv.push(format!("--entrypoint={entrypoint}"));
    }
    argv.extend(spec.limits.as_docker_args());
    // Writable scratch, not on the host and not executable. Extra paths are
    // in-memory too: a tool needing `/tmp` or a writable HOME gets a tmpfs,
    // never a writable root or a host bind.
    argv.push("--tmpfs".into());
    argv.push(format!(
        "{WORK_DIR}:rw,noexec,nosuid,nodev,size={WORK_TMPFS_SIZE}"
    ));
    for path in &spec.extra_tmpfs {
        argv.push("--tmpfs".into());
        argv.push(format!(
            "{path}:rw,noexec,nosuid,nodev,size={EXTRA_TMPFS_SIZE}"
        ));
    }
    for mount in &spec.mounts {
        argv.push("-v".into());
        argv.push(mount.as_docker_spec());
    }
    // Declared container environment. The client process itself gets nothing
    // ambient (see `run`), so every one of these `-e` flags is an explicit,
    // validated decision rather than a host variable leaking through.
    for (name, value) in &spec.env {
        argv.push("-e".into());
        argv.push(format!("{name}={value}"));
    }
    argv.push(spec.image.clone());
    // Appended verbatim: the image's entrypoint receives these as argv. No
    // shell is involved, so metacharacters carry no meaning.
    argv.extend(spec.command.iter().cloned());
    argv
}

/// Read at most `cap` bytes from `reader`, failing the moment the cap is passed.
///
/// Streaming with an incremental cap check, so a flood is stopped at the cap
/// rather than being buffered first.
pub(crate) async fn read_capped<R>(
    mut reader: R,
    cap: usize,
    stream: &'static str,
) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut out: Vec<u8> = Vec::with_capacity(READ_CHUNK_BYTES.min(cap));
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| AppError::Internal(format!("failed to read sandbox {stream}: {e}")))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > cap {
            return Err(AppError::OutputLimitExceeded {
                stream: stream.to_string(),
                cap_bytes: cap,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Why a run stopped.
enum Stop {
    /// Both pipes hit EOF and the process was reaped.
    Finished(std::process::ExitStatus),
    /// A stream hit its cap.
    OutputExceeded(AppError),
    Timeout,
    Cancelled,
}

/// Runs sandboxed commands. Holds no configuration: the hardened flag set is
/// not caller-selectable, so no caller can weaken it.
///
/// Carries the [`ExecutionMode`] decided at startup so a single instance drives
/// either backend. `new()` resolves the mode from `SCANNER_EXECUTION_MODE`
/// (defaulting to the strongest boundary, `Container`); `with_mode` lets tests
/// pin a mode explicitly.
#[derive(Debug)]
pub struct SandboxManager {
    mode: ExecutionMode,
}

/// How scanners are executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionMode {
    /// Pinned containers reached through the Docker daemon (full isolation).
    #[default]
    Container,
    /// Direct subprocesses (reduced isolation; opt-in only). See
    /// [`crate::services::native_exec`] for the exact, honest boundary.
    Native,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Native => "native",
        }
    }

    /// Resolve the mode from `SCANNER_EXECUTION_MODE`.
    ///
    /// Unset or anything other than the exact string `native` selects
    /// [`ExecutionMode::Container`]. That default is deliberate and fail-safe:
    /// the container is the *strongest* boundary, so a typo or a missing value
    /// can never silently downgrade isolation. `Settings::validate` rejects an
    /// unrecognized value at startup, so by the time a scan runs the value is
    /// known-good; this resolver only ever upgrades to `native` on an explicit,
    /// exact opt-in.
    pub fn resolve() -> Self {
        match std::env::var("SCANNER_EXECUTION_MODE") {
            Ok(v) if v.trim() == "native" => Self::Native,
            _ => Self::Container,
        }
    }
}

impl SandboxManager {
    pub fn new() -> Self {
        Self {
            mode: ExecutionMode::resolve(),
        }
    }

    /// Pin the execution mode explicitly (tests, or an operator path that has
    /// already resolved and validated it).
    pub fn with_mode(mode: ExecutionMode) -> Self {
        Self { mode }
    }

    /// The execution backend this instance drives.
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }

    /// Run `spec` under the hardened sandbox, aborting if `cancel()` goes true.
    ///
    /// Never returns success for a run that hit an output cap, timed out, or
    /// was cancelled: each surfaces as its own error so the caller can report
    /// it as `FAILED`/`TIMEOUT`/`CANCELLED` rather than as zero findings.
    pub async fn run(
        &self,
        spec: &SandboxSpec,
        cancel: &(dyn Fn() -> bool + Sync),
    ) -> Result<SandboxOutput> {
        validate_spec(spec)?;
        // Phase A (F1): content-level gate. The socket proxy filters API
        // categories, not request bodies — this rejects non-scanner images,
        // ungranted networks, sensitive host binds, and forbidden Docker
        // capabilities before Docker is touched.
        enforce_execution_policy(spec)?;

        let name = container_name();
        let argv = docker_argv(spec, &name);
        tracing::info!(
            image = %spec.image,
            %name,
            timeout_secs = spec.timeout_secs,
            cpus = spec.limits.cpus,
            memory = %spec.limits.memory,
            pids_limit = spec.limits.pids_limit,
            "Sandbox execution starting"
        );

        let mut cmd = tokio::process::Command::new("docker");
        cmd.args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Belt and braces: the child dies even if this task unwinds
            // unexpectedly, so a panic cannot leave a container running.
            .kill_on_drop(true);
        // The ambient environment is cleared on the *client*: a host variable
        // (a proxy, a token) cannot influence how the `docker` invocation
        // itself behaves — except DOCKER_HOST, which names the least-privilege
        // socket proxy and is restored below in validated `tcp://host:port`
        // form only. Values listed in `spec.env` travel into the container as
        // validated `-e` flags, which `docker_argv` renders.
        //
        // T1 (mTLS): the backend's only daemon route is the TLS channel. The
        // certificate path and TLS verification flag are fixed constants —
        // not env passthrough — preserving the anti-tamper intent (FC-SAND-03).
        cmd.env_clear();
        cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");
        let raw_docker_host = std::env::var_os("DOCKER_HOST").ok_or_else(|| {
            AppError::Internal(
                "DOCKER_HOST is not set; refusing to fall back to the default local Docker socket"
                    .into(),
            )
        })?;
        let Some(host) = validated_docker_host(&raw_docker_host) else {
            // Phase 2: fail closed immediately — never spawn `docker` with
            // DOCKER_HOST unset, which could fall back to a local socket.
            return Err(AppError::Internal(
                "malformed DOCKER_HOST; refusing to invoke docker".into(),
            ));
        };
        cmd.env("DOCKER_HOST", host);
        cmd.env("DOCKER_TLS_VERIFY", "1");
        cmd.env("DOCKER_CERT_PATH", "/etc/firecrow/docker-tls");

        // F-G2-05 compatibility preflight: the docker CLI must speak a daemon
        // API version >= the daemon's MinAPIVersion (1.44 on this host). A
        // client that is too old gets "client version too old" and every scan
        // fails. Fail fast with a clear message instead of a cryptic daemon
        // error. Debian bookworm's docker.io pins to 20.10.24 (API 1.41),
        // which is below the minimum; this check catches that before any scan
        // is attempted.
        validate_docker_cli_version().await?;

        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to execute sandbox: {e}")))?;
        let mut container_guard = ContainerGuard::new(name.clone());

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let (Some(stdout_pipe), Some(stderr_pipe)) = (stdout_pipe, stderr_pipe) else {
            terminate(&mut child, &name).await;
            container_guard.disarm();
            return Err(AppError::Internal(
                "Failed to capture sandbox output pipes".into(),
            ));
        };

        // Each stream is bounded by its own cap and observed concurrently, so
        // the first breach ends the run instead of waiting on the other pipe.
        let mut out_task = tokio::spawn(read_capped(stdout_pipe, spec.max_stdout_bytes, "stdout"));
        let mut err_task = tokio::spawn(read_capped(stderr_pipe, spec.max_stderr_bytes, "stderr"));

        let mut status: Option<std::process::ExitStatus> = None;
        let mut out_val: Option<Vec<u8>> = None;
        let mut out_err: Option<AppError> = None;
        let mut err_val: Option<Vec<u8>> = None;
        let mut err_err: Option<AppError> = None;
        let mut poll = tokio::time::interval(Duration::from_millis(CANCEL_POLL_MS));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));

        let stop = loop {
            let out_settled = out_val.is_some() || out_err.is_some();
            let err_settled = err_val.is_some() || err_err.is_some();
            if let (Some(status), true) = (status, out_settled && err_settled) {
                break Stop::Finished(status);
            }
            // An output cap is a verdict: stop immediately rather than waiting
            // for the process to finish emitting.
            if let Some(e) = out_err.take().or_else(|| err_err.take()) {
                break Stop::OutputExceeded(e);
            }
            tokio::select! {
                s = child.wait(), if status.is_none() => {
                    status = Some(s.map_err(|e| AppError::Internal(format!("Failed waiting on sandbox: {e}")))?);
                }
                r = &mut out_task, if !out_settled => match r {
                    Ok(Ok(v)) => out_val = Some(v),
                    Ok(Err(e)) => out_err = Some(e),
                    Err(join) => out_err = Some(AppError::Internal(format!("stdout reader failed: {join}"))),
                },
                r = &mut err_task, if !err_settled => match r {
                    Ok(Ok(v)) => err_val = Some(v),
                    Ok(Err(e)) => err_err = Some(e),
                    Err(join) => err_err = Some(AppError::Internal(format!("stderr reader failed: {join}"))),
                },
                _ = tokio::time::sleep_until(deadline) => break Stop::Timeout,
                _ = poll.tick(), if cancel() => break Stop::Cancelled,
            }
        };

        out_task.abort();
        err_task.abort();

        let (status, stdout, stderr) = match stop {
            Stop::Finished(status) => {
                container_guard.disarm();
                let stdout = out_val.unwrap_or_default();
                let stderr = err_val.unwrap_or_default();
                (status, stdout, stderr)
            }
            other => {
                // Terminate before returning: kill the client, reap it, and
                // force-remove the container so nothing survives this call.
                terminate(&mut child, &name).await;
                container_guard.disarm();
                return Err(match other {
                    Stop::OutputExceeded(e) => e,
                    Stop::Timeout => AppError::Timeout(format!(
                        "Sandbox execution timed out after {}s",
                        spec.timeout_secs
                    )),
                    Stop::Cancelled => AppError::Cancelled("scan cancelled by operator".into()),
                    Stop::Finished(_) => unreachable!("Finished is handled above"),
                });
            }
        };

        let stdout = String::from_utf8_lossy(&stdout).to_string();
        let stderr = String::from_utf8_lossy(&stderr).to_string();
        if !status.success() {
            // Phase 20: stderr comes from the untrusted repository (scanner
            // output echoes repository content, including secrets). It is
            // redacted and bounded before it reaches the log, like every
            // other scanner-controlled string.
            tracing::warn!(
                "Sandbox process failed: {}",
                crate::services::redaction::redact_text(&stderr, 500)
            );
        }
        Ok(SandboxOutput {
            stdout,
            stderr,
            success: status.success(),
        })
    }

    /// Convenience wrapper for a mount-free run.
    pub async fn run_in_sandbox(
        &self,
        image: &str,
        command: &[&str],
        timeout_secs: u64,
    ) -> Result<(String, String)> {
        let spec = SandboxSpec::new(
            image,
            command.iter().map(|s| s.to_string()).collect(),
            vec![],
            timeout_secs,
            ResourceLimits::default(),
        );
        let out = self.run(&spec, &|| false).await?;
        Ok((out.stdout, out.stderr))
    }
}

/// Terminate a run and make sure nothing survives it.
///
/// Order matters: kill the client so it stops blocking, give it a grace period
/// to exit cleanly, reap it so it is not a zombie, then force-remove the
/// container by name — which is what actually kills scanner processes still
/// running inside it.
async fn terminate(child: &mut tokio::process::Child, name: &str) {
    // SIGTERM the docker client.
    let _ = child.start_kill();
    // Reap it, but never wait forever for a wedged client.
    let _ = tokio::time::timeout(KILL_GRACE, child.wait()).await;
    // The container, and every process inside it, goes now. `--rm` covers the
    // normal exit; this covers the abnormal one.
    // FC-SAND-03 fix: env_clear() prevents inheriting a tampered DOCKER_HOST
    // or DOCKER_TLS_VERIFY from the environment; only the canonical DOCKER_HOST
    // from our own process env is re-injected (if present). T1: fixed TLS
    // constants for the mTLS channel.
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["rm", "-f", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    let Some(raw) = std::env::var_os("DOCKER_HOST") else {
        tracing::error!(
            %name,
            "DOCKER_HOST is unset during sandbox termination; refusing to invoke docker rm"
        );
        return;
    };
    let Some(host) = validated_docker_host(&raw) else {
        tracing::error!(
            %name,
            "malformed DOCKER_HOST during sandbox termination; refusing to invoke docker rm"
        );
        return;
    };
    cmd.env("DOCKER_HOST", host);
    cmd.env("DOCKER_TLS_VERIFY", "1");
    cmd.env("DOCKER_CERT_PATH", "/etc/firecrow/docker-tls");
    let _ = tokio::time::timeout(KILL_GRACE, cmd.status()).await;
    tracing::debug!(%name, "Sandbox terminated and container removed");
}

/// Drop guard that triggers a detached `docker rm -f <name>` if
/// `SandboxManager::run` is dropped/aborted before normal completion or
/// explicit termination.
struct ContainerGuard {
    name: String,
    armed: bool,
}

impl ContainerGuard {
    fn new(name: String) -> Self {
        Self { name, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let name = std::mem::take(&mut self.name);
        let docker_host = match std::env::var_os("DOCKER_HOST") {
            Some(raw) => match validated_docker_host(&raw) {
                Some(host) => host,
                None => {
                    tracing::error!(
                        %name,
                        "malformed DOCKER_HOST during container drop cleanup; refusing to invoke docker rm"
                    );
                    return;
                }
            },
            None => {
                tracing::error!(
                    %name,
                    "DOCKER_HOST is unset during container drop cleanup; refusing to invoke docker rm"
                );
                return;
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut cmd = tokio::process::Command::new("docker");
                cmd.args(["rm", "-f", &name])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env_clear()
                    .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                    .env("DOCKER_HOST", docker_host)
                    .env("DOCKER_TLS_VERIFY", "1")
                    .env("DOCKER_CERT_PATH", "/etc/firecrow/docker-tls");
                let _ = tokio::time::timeout(KILL_GRACE, cmd.status()).await;
            });
        } else {
            let _ = std::thread::Builder::new()
                .name("firecrow-container-reap".into())
                .spawn(move || {
                    let mut cmd = std::process::Command::new("docker");
                    cmd.args(["rm", "-f", &name])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .env_clear()
                        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                        .env("DOCKER_HOST", docker_host)
                        .env("DOCKER_TLS_VERIFY", "1")
                        .env("DOCKER_CERT_PATH", "/etc/firecrow/docker-tls");
                    let _ = cmd.status();
                });
        }
    }
}

#[cfg(test)]
mod cli_version_tests {
    use super::parse_docker_cli_version;

    /// The exact output that broke the preflight: the version token carries a
    /// trailing comma. A naive `split('.').parse()` leaves `"3,"` unparseable
    /// and rejects a *supported* CLI, which is the F-G2-05 regression.
    #[test]
    fn trailing_comma_on_the_version_token_is_parsed() {
        assert_eq!(
            parse_docker_cli_version("Docker version 29.1.3, build 29.1.3-0ubuntu3~24.04.2\n"),
            Some((29, 1, 3))
        );
    }

    #[test]
    fn static_binary_build_string_is_parsed() {
        assert_eq!(
            parse_docker_cli_version("Docker version 29.1.3, build f52814d\n"),
            Some((29, 1, 3))
        );
    }

    #[test]
    fn two_component_version_is_parsed() {
        assert_eq!(
            parse_docker_cli_version("Docker version 20.10.24, build 20.10.24\n"),
            Some((20, 10, 24))
        );
    }

    #[test]
    fn suffix_after_patch_is_ignored() {
        assert_eq!(
            parse_docker_cli_version("Docker version 24.0.0-rc1, build abc\n"),
            Some((24, 0, 0))
        );
    }

    #[test]
    fn supported_versions_are_accepted_and_old_ones_rejected() {
        const MIN: (u32, u32, u32) = (24, 0, 0);
        // Supported (>= MIN).
        for ok in [
            "Docker version 29.1.3, build x",
            "Docker version 24.0.0, build x",
        ] {
            let v = parse_docker_cli_version(ok).expect("must parse");
            assert!(v >= MIN, "{ok} must be accepted");
        }
        // Below MIN: the exact bookworm package that motivated F-G2-05.
        for old in [
            "Docker version 20.10.24, build x",
            "Docker version 19.03.15, build x",
        ] {
            let v = parse_docker_cli_version(old).expect("must parse");
            assert!(v < MIN, "{old} must be rejected as too old");
        }
    }

    #[test]
    fn malformed_output_is_rejected_not_defaulted() {
        for bad in [
            "",
            "Docker version\n",
            "not a version at all",
            "Docker version ., build x",
        ] {
            assert_eq!(
                parse_docker_cli_version(bad),
                None,
                "{bad:?} must fail closed, never default to a version"
            );
        }
    }

    #[test]
    fn assert_hardened_argv_rejects_volumes_from_forms() {
        let spec = super::SandboxSpec::new(
            "ghcr.io/gitleaks/gitleaks:v8.18.4",
            vec!["detect".into()],
            vec![],
            30,
            super::ResourceLimits::default(),
        );
        let base = super::docker_argv(&spec, "firecrow-scan-test");
        assert!(base.iter().any(|a| a == "--cgroupns=private"));
        assert!(base.iter().any(|a| a == "--ulimit=nofile=1024:1024"));
        super::assert_hardened_argv(&base, super::NetworkMode::None).unwrap();

        for bad_flag in ["--volumes-from", "--volumes-from=other"] {
            let mut argv = base.clone();
            argv.push(bad_flag.into());
            assert!(
                super::assert_hardened_argv(&argv, super::NetworkMode::None).is_err(),
                "must reject {bad_flag}"
            );
        }
    }
}

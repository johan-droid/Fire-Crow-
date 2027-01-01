//! Native (docker-free) scanner execution — an opt-in alternative to the
//! container sandbox.
//!
//! # Why this exists
//!
//! Render's free tier has no Docker daemon and no Docker-in-Docker, so the
//! container boundary in [`crate::services::sandbox`] cannot be used there.
//! This module runs the *same pinned scanner binaries* directly as subprocesses
//! so a deployment without a daemon can still scan.
//!
//! # The honest security boundary
//!
//! The three scanners (gitleaks, osv-scanner, semgrep) **never execute
//! repository code** — they parse files, parse lockfiles, and parse ASTs. The
//! container's job is to bound the blast radius *around the scanner process*
//! (a parser memory-safety bug, a file crafted against the parser) and to
//! enforce network isolation. Native mode keeps most of the *process-level*
//! hardening but is **not** equivalent to a container or VM boundary:
//!
//! What native mode still enforces:
//! * argument arrays only — never a shell, so untrusted bytes cannot become
//!   syntax ([`native_argv`]);
//! * a cleared environment — no ambient secret, token, or proxy reaches a
//!   scanner unless it is explicitly declared ([`native_env`]);
//! * wall-clock timeout with reliable child termination ([`run_native`]);
//! * bounded stderr, and a bounded report file;
//! * per-process resource ceilings via `setrlimit` (address space, CPU, file
//!   size, process count) and `PR_SET_NO_NEW_PRIVS` ([`apply_resource_limits`]);
//! * a dedicated scratch directory that is removed on every exit path;
//! * the already-unprivileged container uid (the backend runs as `10001`).
//!
//! What it does **not** enforce (residual risk, documented rather than hidden):
//! * no per-process filesystem namespace — a scanner subprocess can read any
//!   file the backend user can (the backend holds no secrets on disk beyond its
//!   own config, and scanner stderr is redacted before logging);
//! * no kernel-enforced network isolation — gitleaks and semgrep are invoked
//!   with flags that make no network calls, and osv-scanner's egress is routed
//!   through the validated filtering proxy, but the OS does not block a
//!   determined process the way `--network=none` does.
//!
//! Because of that gap, native mode is **opt-in** (see
//! [`ExecutionMode::resolve`]) and the readiness/capability endpoints report
//! the *actual* isolation level so the frontend can warn before a scan. It must
//! never be described as a container substitute.

use crate::agents::scanner::{ScanInput, Scanner, GITLEAKS_PARSER, OSV_PARSER, SEMGREP_PARSER};
use crate::error::{AppError, Result};
use crate::services::sandbox::{SandboxOutput, MAX_STDERR_BYTES, MAX_STDOUT_BYTES};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// How scanners are executed. Defined alongside the container sandbox so the
/// two execution backends share one vocabulary; re-exported here for callers.
pub use crate::services::sandbox::ExecutionMode;

/// The env var that names each native scanner binary, and its default command
/// name searched on `PATH` when the var is unset.
///
/// Keeping the binary location operator-configurable means the pinned version
/// can be installed anywhere (image build, a package, a toolchain dir) without a
/// code change; an explicitly configured but non-executable path fails closed
/// (returns unavailable) rather than silently falling back to a different binary
/// on `PATH`.
fn binary_spec(scanner_name: &str) -> Option<(&'static str, &'static str)> {
    match scanner_name {
        "gitleaks" => Some(("GITLEAKS_BIN", "gitleaks")),
        "osv" => Some(("OSV_SCANNER_BIN", "osv-scanner")),
        "semgrep" => Some(("SEMGREP_BIN", "semgrep")),
        "trivy" => Some(("TRIVY_BIN", "trivy")),
        _ => None,
    }
}

/// Hard limits for `scanner_version()` probes.
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const VERSION_PROBE_MAX_BYTES: usize = 4096;

/// Probe the real installed version string of a native scanner binary.
/// Returns `None` if unavailable or if the probe fails/times out.
pub fn scanner_version(scanner_name: &str) -> Option<String> {
    let bin = resolve_binary(scanner_name)?;
    let arg = match scanner_name {
        "gitleaks" => "version",
        _ => "--version",
    };
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    let stdout = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::with_capacity(VERSION_PROBE_MAX_BYTES.min(512));
        let _ = stdout
            .take(VERSION_PROBE_MAX_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });

    let deadline = std::time::Instant::now() + VERSION_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };

    let Some(status) = status else {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader_handle.join();
        return None;
    };

    let bytes = reader_handle.join().ok()?;
    if !status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let first = text.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.chars().take(120).collect())
    }
}

/// Report availability for all external scanners, keyed by scanner name.
pub fn availability() -> Vec<(&'static str, bool)> {
    vec![
        ("gitleaks", scanner_available("gitleaks")),
        ("osv", scanner_available("osv")),
        ("semgrep", scanner_available("semgrep")),
        ("trivy", scanner_available("trivy")),
    ]
}

/// Locate the native binary for `scanner_name`.
///
/// An explicit env path that is not a runnable file returns `None` (fail closed
/// — never silently PATH-search for a substitute). Otherwise the default
/// command name is looked up on `PATH`.
fn resolve_binary(scanner_name: &str) -> Option<PathBuf> {
    let (env_key, default_name) = binary_spec(scanner_name)?;
    if let Ok(raw) = std::env::var(env_key) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            return if is_executable_file(&candidate) {
                Some(candidate)
            } else {
                None
            };
        }
    }
    which(default_name)
}

/// Minimal `which`: find `name` on `PATH` and return it only if it is an
/// executable file. Deliberately small rather than a new dependency.
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Report artifact filename written by a scanner, per parser.
fn report_file_name(scanner: &Scanner) -> &'static str {
    match scanner.parser {
        GITLEAKS_PARSER => "gitleaks.json",
        OSV_PARSER => "osv.json",
        SEMGREP_PARSER => "semgrep.json",
        _ => "report.json",
    }
}

/// Build the native argument vector for `scanner` over `input`.
///
/// Mirrors the container command in [`Scanner`] but as a direct binary
/// invocation (no `sh -c`, no `/scan` mount path, no `cat`): the report is
/// written to `report_path` and read back by [`run_native`]. Every element is a
/// fixed constant or a validated filesystem path — never shell syntax.
fn native_argv(
    scanner: &Scanner,
    input: &ScanInput,
    bin: &Path,
    report_path: &Path,
) -> Vec<String> {
    let src = input.source_dir.to_string_lossy().to_string();
    let report = report_path.to_string_lossy().to_string();
    match scanner.parser {
        GITLEAKS_PARSER => vec![
            "detect".into(),
            "--no-git".into(),
            format!("--source={src}"),
            "--report-format=json".into(),
            format!("--report-path={report}"),
            "--no-banner".into(),
            "--no-color".into(),
            "--redact=100".into(),
            "--max-target-megabytes=2".into(),
            format!("--timeout={}", scanner.timeout_secs.max(1)),
            "--exit-code=1".into(),
            "--log-level=error".into(),
        ],
        OSV_PARSER => vec![
            "scan".into(),
            "source".into(),
            "--recursive".into(),
            "--allow-no-lockfiles".into(),
            "--format=json".into(),
            format!("--output-file={report}"),
            "--verbosity=error".into(),
            src,
        ],
        SEMGREP_PARSER => {
            let ruleset =
                crate::agents::scanner::semgrep_ruleset_host_dir().join("firecrow-sast.yml");
            let max_mem =
                crate::services::admission::ScanProfile::from_env().semgrep_max_memory_mb();
            vec![
                "scan".into(),
                format!("--config={}", ruleset.to_string_lossy()),
                format!("--json-output={report}"),
                // Bound worker processes and OCaml heap so semgrep stays inside budget.
                "-j".into(),
                "1".into(),
                "--max-memory".into(),
                max_mem.to_string(),
                "--timeout".into(),
                scanner.timeout_secs.clamp(1, 60).to_string(),
                "--quiet".into(),
                "--no-git-ignore".into(),
                "--disable-version-check".into(),
                "--metrics=off".into(),
                src,
            ]
        }
        // Unknown parsers are refused; the container path is the only place a
        // generic command shape exists.
        _ => Vec::new(),
    }
}

/// Environment for a native scanner run.
///
/// The ambient environment is cleared by the caller; only these declared values
/// are set. `bin` is unused but kept for symmetry/future absolute-path needs.
fn native_env(scanner: &Scanner, scratch: &Path) -> Vec<(String, String)> {
    let s = scratch.to_string_lossy().to_string();
    let mut env = vec![
        ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
        ("HOME".into(), s.clone()),
        ("TMPDIR".into(), s),
        ("LC_ALL".into(), "C.UTF-8".into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ];
    if scanner.parser == OSV_PARSER {
        // osv-scanner: pass through the operator-validated filtering-proxy
        // variables already attached to the descriptor (never repository-
        // controlled). `NO_PROXY` is deliberately absent, matching the
        // container path so every destination goes through the proxy.
        env.extend(scanner.env.clone());
    }
    env
}

/// Per-process resource ceilings applied between fork and exec.
///
/// These are defense-in-depth bounds, not a sandbox: they cap how much address
/// space, CPU time, file size, and how many processes a scanner may create, so a
/// runaway or hostile input cannot exhaust the host before the wall-clock
/// timeout fires. Address-space and CPU ceilings are best-effort on Linux (the
/// OOM killer remains the hard memory backstop, and a process killed by the OOM
/// killer exits non-zero — which [`crate::agents::scanner::classify`] reports as
/// `Failed`, never as clean).
fn apply_resource_limits() -> std::io::Result<()> {
    // Place the scanner in its own session/process group so timeout/cancel can
    // terminate forked grandchildren via killpg, not only the immediate child.
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // No setuid-style privilege escalation from here on.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // 300s CPU time ceiling (matches documented contract).
    set_rlimit(libc::RLIMIT_CPU, 300)?;
    // 6 GiB virtual address space. Gitleaks 8.30 embeds a WebAssembly regex
    // engine (wazero/go-re2) that reserves a 4 GiB virtual arena at startup;
    // a 2 GiB RLIMIT_AS made the real binary abort before scanning. The
    // reservation is virtual only (real RSS is ~65 MiB on a small fixture), so
    // this keeps runaway allocation bounded while letting the real tool run.
    // Physical memory is still bounded by the host/container memory limit.
    set_rlimit(libc::RLIMIT_AS, 6 * 1024 * 1024 * 1024)?;
    // 1 GiB file size: a scanner must not write an unbounded file to disk.
    set_rlimit(libc::RLIMIT_FSIZE, 1024 * 1024 * 1024)?;
    // 4096 processes/threads: blocks fork bombs. RLIMIT_NPROC is a per-UID
    // total on Linux, so it must leave headroom above the backend/worker's own
    // threads (a 1024 cap made the real Go-based gitleaks binary fail to spawn
    // its runtime threads on a busy host — observed in the real-tool test).
    set_rlimit(libc::RLIMIT_NPROC, 4096)?;
    // 1024 open file descriptors: bounds descriptor exhaustion while matching
    // the container sandbox ulimit.
    set_rlimit(libc::RLIMIT_NOFILE, 1024)?;
    Ok(())
}

fn set_rlimit(resource: libc::__rlimit_resource_t, limit: libc::rlim_t) -> std::io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    // SAFETY: `lim` is a valid stack value; setrlimit reads it and writes no
    // pointer. Failure is propagated as an io error, aborting the spawn so a
    // scanner never runs without its ceilings.
    let rc = unsafe { libc::setrlimit(resource, &lim) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Scratch directory for one native run; removed on drop (success, error, and
/// unwind alike) so report artifacts never outlive the scan.
struct ReportScratch {
    path: PathBuf,
}

impl ReportScratch {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("firecrow-native-{}", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&path)
                .map_err(|e| {
                    AppError::Internal(format!("failed to create native scratch dir: {e}"))
                })?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&path).map_err(|e| {
                AppError::Internal(format!("failed to create native scratch dir: {e}"))
            })?;
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

/// Ensures the scanner subprocess group is killed even if the awaiting future is
/// dropped externally (e.g., outer timeout or Tokio task abort).
struct ProcessGroupGuard {
    pid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid }
    }
    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
}

/// True when the named scanner has a runnable native binary.
pub fn scanner_available(scanner_name: &str) -> bool {
    resolve_binary(scanner_name).is_some()
}

impl Drop for ReportScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Read a report file, bounded and symlink-safe so an oversized artifact, FIFO,
/// or symlink swap cannot exhaust memory or leak host files.
fn read_report_bounded(path: &Path, cap: usize) -> Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        // A missing report is empty stdout; `classify` treats empty-on-failure
        // as `Failed` (unknown coverage), never clean.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => {
            return Err(AppError::Internal(format!(
                "refusing to read native scanner report: {e}"
            )));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| AppError::Internal(format!("failed to stat native scanner report: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::Internal(
            "native scanner report path is not a regular file".into(),
        ));
    }
    if meta.len() as usize > cap {
        return Err(AppError::OutputLimitExceeded {
            stream: "report".into(),
            cap_bytes: cap,
        });
    }
    let mut bytes = Vec::new();
    file.take((cap as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::Internal(format!("failed to read native scanner report: {e}")))?;
    if bytes.len() > cap {
        return Err(AppError::OutputLimitExceeded {
            stream: "report".into(),
            cap_bytes: cap,
        });
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Run one scanner natively over `input`, returning the same [`SandboxOutput`]
/// shape the container path produces so [`crate::agents::scanner::classify`]
/// (and therefore the entire Canonical Audit contract) is unchanged.
///
/// Never returns success for a run that timed out, was cancelled, or flooded
/// stderr: each surfaces as its own error, exactly like the container path, so
/// a failure can never be read as zero findings.
pub async fn run_native(
    scanner: &Scanner,
    input: &ScanInput,
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<SandboxOutput> {
    let bin = resolve_binary(scanner.name).ok_or_else(|| {
        AppError::Internal(format!(
            "native scanner binary for {} is not available",
            scanner.name
        ))
    })?;

    let scratch = ReportScratch::new()?;
    let report_path = scratch.path().join(report_file_name(scanner));
    let argv = native_argv(scanner, input, &bin, &report_path);
    if argv.is_empty() {
        return Err(AppError::Internal(format!(
            "no native invocation for scanner parser {:?}",
            scanner.parser
        )));
    }

    tracing::info!(
        scanner = scanner.name,
        binary = %bin.display(),
        timeout_secs = scanner.timeout_secs,
        "Native scanner execution starting"
    );

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(&argv)
        .stdin(Stdio::null())
        // The report is read back from the file, not stdout; discarding stdout
        // avoids a full-pipe stall with no memory cost.
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    for (k, v) in native_env(scanner, scratch.path()) {
        cmd.env(k, v);
    }
    // Apply resource ceilings between fork and exec. A failure here aborts the
    // spawn (propagated as an io error) so no scanner runs unbounded.
    unsafe {
        cmd.pre_exec(apply_resource_limits);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("failed to spawn native scanner: {e}")))?;
    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(child_pid);

    let stderr_pipe = child.stderr.take();
    let Some(stderr_pipe) = stderr_pipe else {
        if let Some(pid) = child_pid {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        pg_guard.disarm();
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(AppError::Internal(
            "failed to capture native scanner stderr".into(),
        ));
    };

    let mut err_task = tokio::spawn(crate::services::sandbox::read_capped(
        stderr_pipe,
        MAX_STDERR_BYTES,
        "stderr",
    ));

    const STDERR_DRAIN_GRACE: Duration = Duration::from_secs(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(scanner.timeout_secs.max(1));
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut err_val: Option<Vec<u8>> = None;
    let mut err_err: Option<AppError> = None;
    let mut status: Option<std::process::ExitStatus> = None;
    let mut poll = tokio::time::interval(Duration::from_millis(200));

    enum Stop {
        Finished,
        OutputExceeded(AppError),
        Timeout,
        Cancelled,
    }

    let stop = loop {
        if let (Some(_), true) = (status, err_val.is_some() || err_err.is_some()) {
            break Stop::Finished;
        }
        if let Some(e) = err_err.take() {
            break Stop::OutputExceeded(e);
        }
        if let Some(drain_until) = drain_deadline {
            tokio::select! {
                r = &mut err_task, if err_val.is_none() && err_err.is_none() => match r {
                    Ok(Ok(v)) => err_val = Some(v),
                    Ok(Err(e)) => err_err = Some(e),
                    Err(join) => err_err = Some(AppError::Internal(format!("stderr reader failed: {join}"))),
                },
                _ = tokio::time::sleep_until(drain_until) => {
                    if let Some(pid) = child_pid {
                        unsafe {
                            libc::kill(-(pid as i32), libc::SIGKILL);
                        }
                    }
                    break Stop::Finished;
                }
                _ = poll.tick(), if cancel() => break Stop::Cancelled,
            }
        } else {
            tokio::select! {
                s = child.wait(), if status.is_none() => {
                    status = Some(s.map_err(|e| AppError::Internal(format!("failed waiting on native scanner: {e}")))?);
                    drain_deadline = Some(tokio::time::Instant::now() + STDERR_DRAIN_GRACE);
                }
                r = &mut err_task, if err_val.is_none() && err_err.is_none() => match r {
                    Ok(Ok(v)) => err_val = Some(v),
                    Ok(Err(e)) => err_err = Some(e),
                    Err(join) => err_err = Some(AppError::Internal(format!("stderr reader failed: {join}"))),
                },
                _ = tokio::time::sleep_until(deadline) => break Stop::Timeout,
                _ = poll.tick(), if cancel() => break Stop::Cancelled,
            }
        }
    };

    err_task.abort();

    let status = match stop {
        Stop::Finished => {
            pg_guard.disarm();
            // `status` is Some here because the loop only breaks Finished when
            // both are settled; unwrap safely.
            status.expect("Finished implies a reaped status")
        }
        other => {
            // Terminate the entire process group (child spawned in its own
            // session via setsid) so forked grandchildren cannot survive.
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            pg_guard.disarm();
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(match other {
                Stop::OutputExceeded(e) => e,
                Stop::Timeout => AppError::Timeout(format!(
                    "native scanner {} timed out after {}s",
                    scanner.name, scanner.timeout_secs
                )),
                Stop::Cancelled => AppError::Cancelled("scan cancelled by operator".into()),
                Stop::Finished => unreachable!("Finished is handled above"),
            });
        }
    };

    // Bounded read of the report artifact the scanner wrote.
    let report = read_report_bounded(&report_path, MAX_STDOUT_BYTES)?;

    let stderr = String::from_utf8_lossy(&err_val.unwrap_or_default()).to_string();
    if !status.success() {
        // stderr echoes untrusted repository content; redact and bound it
        // before it reaches the log, exactly like the container path.
        tracing::warn!(
            "Native scanner process failed: {}",
            crate::services::redaction::redact_text(&stderr, 500)
        );
    }

    Ok(SandboxOutput {
        stdout: report,
        stderr,
        success: status.success(),
    })
}

/// Run Trivy in Docker-free filesystem-only mode (`trivy fs`), never image mode.
pub async fn run_trivy_native(
    scanner: &Scanner,
    input: &ScanInput,
    mode: crate::scanners::trivy::TrivyMode,
    cache_dir: &Path,
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<SandboxOutput> {
    let bin = resolve_binary("trivy").ok_or_else(|| {
        AppError::Internal("native scanner binary for trivy is not available".into())
    })?;
    let scratch = ReportScratch::new()?;
    let report_path = scratch.path().join("trivy.json");
    let src = input.source_dir.to_string_lossy().to_string();
    let report = report_path.to_string_lossy().to_string();
    let cache = cache_dir.to_string_lossy().to_string();
    let timeout_str = format!("{}s", scanner.timeout_secs.max(1));

    let mut argv: Vec<String> = vec!["fs".into()];
    match mode {
        crate::scanners::trivy::TrivyMode::Sbom => {
            argv.push("--format".into());
            argv.push("cyclonedx".into());
        }
        _ => {
            argv.push("--scanners".into());
            argv.push(mode.scanners_flag().into());
            argv.push("--format".into());
            argv.push("json".into());
        }
    }
    argv.extend([
        "--skip-db-update".into(),
        "--skip-java-db-update".into(),
        "--skip-check-update".into(),
        "--offline-scan".into(),
        "--no-progress".into(),
        "--quiet".into(),
        "--cache-dir".into(),
        cache,
        "--timeout".into(),
        timeout_str,
        "--output".into(),
        report,
        src,
    ]);

    tracing::info!(
        scanner = "trivy",
        mode = mode.scanners_flag(),
        timeout_secs = scanner.timeout_secs,
        "Native Trivy filesystem scan starting"
    );

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    for (k, v) in native_env(scanner, scratch.path()) {
        cmd.env(k, v);
    }
    cmd.env("TRIVY_DISABLE_VEX_NOTICE", "true");
    cmd.env("TRIVY_NO_PROGRESS", "true");
    unsafe {
        cmd.pre_exec(apply_resource_limits);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("failed to spawn trivy: {e}")))?;
    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(child_pid);

    let Some(stderr_pipe) = child.stderr.take() else {
        if let Some(pid) = child_pid {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        pg_guard.disarm();
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(AppError::Internal("failed to capture trivy stderr".into()));
    };
    let mut err_task = tokio::spawn(crate::services::sandbox::read_capped(
        stderr_pipe,
        MAX_STDERR_BYTES,
        "stderr",
    ));

    const STDERR_DRAIN_GRACE: Duration = Duration::from_secs(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(scanner.timeout_secs.max(1));
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut err_val: Option<Vec<u8>> = None;
    let mut err_err: Option<AppError> = None;
    let mut status: Option<std::process::ExitStatus> = None;
    let mut poll = tokio::time::interval(Duration::from_millis(200));

    enum Stop {
        Finished,
        OutputExceeded(AppError),
        Timeout,
        Cancelled,
    }
    let stop = loop {
        if let (Some(_), true) = (status, err_val.is_some() || err_err.is_some()) {
            break Stop::Finished;
        }
        if let Some(e) = err_err.take() {
            break Stop::OutputExceeded(e);
        }
        if let Some(drain_until) = drain_deadline {
            tokio::select! {
                r = &mut err_task, if err_val.is_none() && err_err.is_none() => match r {
                    Ok(Ok(v)) => err_val = Some(v),
                    Ok(Err(e)) => err_err = Some(e),
                    Err(join) => err_err = Some(AppError::Internal(format!("trivy stderr reader failed: {join}"))),
                },
                _ = tokio::time::sleep_until(drain_until) => {
                    if let Some(pid) = child_pid {
                        unsafe {
                            libc::kill(-(pid as i32), libc::SIGKILL);
                        }
                    }
                    break Stop::Finished;
                }
                _ = poll.tick(), if cancel() => break Stop::Cancelled,
            }
        } else {
            tokio::select! {
                s = child.wait(), if status.is_none() => {
                    status = Some(s.map_err(|e| AppError::Internal(format!("failed waiting on trivy: {e}")))?);
                    drain_deadline = Some(tokio::time::Instant::now() + STDERR_DRAIN_GRACE);
                }
                r = &mut err_task, if err_val.is_none() && err_err.is_none() => match r {
                    Ok(Ok(v)) => err_val = Some(v),
                    Ok(Err(e)) => err_err = Some(e),
                    Err(join) => err_err = Some(AppError::Internal(format!("trivy stderr reader failed: {join}"))),
                },
                _ = tokio::time::sleep_until(deadline) => break Stop::Timeout,
                _ = poll.tick(), if cancel() => break Stop::Cancelled,
            }
        }
    };
    err_task.abort();

    let status = match stop {
        Stop::Finished => {
            pg_guard.disarm();
            status.expect("Finished implies reaped status")
        }
        other => {
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            pg_guard.disarm();
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(match other {
                Stop::OutputExceeded(e) => e,
                Stop::Timeout => AppError::Timeout(format!(
                    "native scanner trivy timed out after {}s",
                    scanner.timeout_secs
                )),
                Stop::Cancelled => AppError::Cancelled("scan cancelled by operator".into()),
                Stop::Finished => unreachable!(),
            });
        }
    };

    let report_body = read_report_bounded(&report_path, MAX_STDOUT_BYTES)?;
    let stderr = String::from_utf8_lossy(&err_val.unwrap_or_default()).to_string();
    if !status.success() {
        tracing::warn!(
            "Native trivy failed: {}",
            crate::services::redaction::redact_text(&stderr, 500)
        );
    }
    Ok(SandboxOutput {
        stdout: report_body,
        stderr,
        success: status.success(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::scanner::{ScanInput, Scanner};
    use std::path::PathBuf;
    use std::sync::Mutex;

    // Serialize tests that touch process-global env vars; env mutation races
    // across parallel tests (same pattern as routes_health's probe tests).
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn argv_for(scanner: Scanner) -> Vec<String> {
        let input = ScanInput::from_dir(std::path::Path::new("/tmp/repo-under-test"));
        let bin = PathBuf::from("/usr/bin/fake");
        let report = PathBuf::from("/tmp/scratch/report.json");
        native_argv(&scanner, &input, &bin, &report)
    }

    #[test]
    fn gitleaks_argv_is_an_arg_array_with_no_shell_syntax() {
        let argv = argv_for(Scanner::gitleaks());
        let joined = argv.join(" ");
        assert!(argv.iter().any(|a| a == "detect"), "{argv:?}");
        assert!(joined.contains("--no-git"), "{joined}");
        assert!(joined.contains("--source=/tmp/repo-under-test"), "{joined}");
        assert!(
            joined.contains("--report-path=/tmp/scratch/report.json"),
            "{joined}"
        );
        for bad in ["; ", "|", "$(", "`", "&&"] {
            assert!(
                !joined.contains(bad),
                "argv must not contain {bad:?}: {joined}"
            );
        }
    }

    #[test]
    fn osv_argv_targets_the_source_dir_and_report() {
        let argv = argv_for(Scanner::osv());
        let joined = argv.join(" ");
        assert!(argv.iter().any(|a| a == "scan"), "{argv:?}");
        assert!(
            joined.contains("--output-file=/tmp/scratch/report.json"),
            "{joined}"
        );
        assert!(joined.contains("/tmp/repo-under-test"), "{joined}");
    }

    #[test]
    fn semgrep_argv_uses_the_pinned_local_ruleset_and_no_network() {
        let argv = argv_for(Scanner::semgrep());
        let joined = argv.join(" ");
        assert!(joined.contains("--config="), "{joined}");
        assert!(joined.contains("firecrow-sast.yml"), "{joined}");
        assert!(joined.contains("--metrics=off"), "{joined}");
        assert!(
            joined.contains("--json-output=/tmp/scratch/report.json"),
            "{joined}"
        );
        assert!(
            !joined.contains("--config=https"),
            "must not fetch a remote ruleset: {joined}"
        );
    }

    #[test]
    fn mode_defaults_to_container_and_requires_exact_opt_in() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("SCANNER_EXECUTION_MODE");
        assert_eq!(ExecutionMode::resolve(), ExecutionMode::Container);

        std::env::set_var("SCANNER_EXECUTION_MODE", "native");
        assert_eq!(ExecutionMode::resolve(), ExecutionMode::Native);

        // A typo or near-miss must never silently select the weaker boundary.
        std::env::set_var("SCANNER_EXECUTION_MODE", "Native ");
        assert_eq!(ExecutionMode::resolve(), ExecutionMode::Container);
        std::env::set_var("SCANNER_EXECUTION_MODE", "docker");
        assert_eq!(ExecutionMode::resolve(), ExecutionMode::Container);
        std::env::remove_var("SCANNER_EXECUTION_MODE");
    }

    #[test]
    fn an_explicit_but_missing_binary_path_fails_closed() {
        let _g = ENV_LOCK.lock().unwrap();
        // Point gitleaks at a path that does not exist: availability must be
        // false, never silently PATH-searched for a different binary.
        std::env::set_var("GITLEAKS_BIN", "/nonexistent/gitleaks-binary");
        assert!(!scanner_available("gitleaks"));
        std::env::remove_var("GITLEAKS_BIN");
    }

    #[test]
    fn native_env_sets_strict_safe_allowlist() {
        let scanner = Scanner::gitleaks();
        let scratch = PathBuf::from("/tmp/firecrow-test-scratch");
        let env = native_env(&scanner, &scratch);
        assert!(env.iter().any(|(k, v)| k == "PATH" && !v.is_empty()));
        assert!(env
            .iter()
            .any(|(k, v)| k == "HOME" && v == "/tmp/firecrow-test-scratch"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "TMPDIR" && v == "/tmp/firecrow-test-scratch"));
        assert!(env.iter().any(|(k, v)| k == "LC_ALL" && v == "C.UTF-8"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "GIT_TERMINAL_PROMPT" && v == "0"));
        assert!(!env
            .iter()
            .any(|(k, _)| k == "DATABASE_URL" || k == "SECRET_KEY"));
    }
}

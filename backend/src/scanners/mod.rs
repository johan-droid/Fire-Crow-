//! Scanner runtime — the `scan` phase.
//!
//! One execution interface for every real security tool:
//!
//! ```text
//! Scanner
//! ├── name          (name, version, mode)
//! ├── command       (argv, never a shell string)
//! ├── timeout       (wall-clock ceiling)
//! ├── resource limits (cpus, memory, pids)
//! ├── input snapshot  (ScanInput: the tree to scan + what it contains)
//! └── parser        (raw stdout -> findings)
//! ```
//!
//! # The rule this module exists to enforce
//!
//! Scanner failure is **not** zero findings. A scanner that crashes, times
//! out, is cancelled, or emits an unparseable report is *unknown coverage* —
//! never "clean". Only [`ScannerOutcome::Success`] may report a finding count,
//! and only an empty *successful* report means zero findings.
//!
//! [`ScannerResult::usable`] and [`ScannerResult::analyzed`] encode that
//! invariant for callers: `analyzed` is true only when a scanner actually
//! reported, so scoring can never silently rest on a failed scan.

use crate::error::{AppError, Result};
use crate::models::Severity;
use crate::schemas::audit_state::Finding;
use crate::services::redaction::redact_text;
use crate::services::sandbox::{
    ExecutionMode, NetworkMode, ResourceLimits, SandboxManager, SandboxMount, SandboxOutput,
    SandboxSpec, MAX_STDERR_BYTES, MAX_STDOUT_BYTES, SCAN_MOUNT,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The pinned gitleaks image.
///
/// Pinned to a specific tag, never `latest`: a scanner that changes underneath
/// Fire Crow makes an audit result impossible to reproduce.
pub const GITLEAKS_IMAGE: &str = "ghcr.io/gitleaks/gitleaks:v8.18.4";
/// Container path the repository is mounted at (read-only). Re-exported from
/// the sandbox so the mount contract has one definition.
pub use crate::services::sandbox::SCAN_MOUNT as SOURCE_MOUNT;
/// Container path of the structured JSON artifact gitleaks writes. The report
/// is a file on the tmpfs scratch area — not log-mixed stdout — and is
/// streamed back with `cat`; stdout is only the pipe, never the report itself.
pub const GITLEAKS_REPORT_PATH: &str = "/work/gitleaks.json";
/// Parser that reads the artifact above. Recorded on the descriptor and the
/// execution record so a finding stays traceable to its reader.
pub const GITLEAKS_PARSER: &str = "gitleaks-json-v1";
/// The pinned OSV-Scanner image: dependency vulnerabilities, never `latest`.
pub const OSV_IMAGE: &str = "ghcr.io/google/osv-scanner:v2.2.4";
/// Container path of the OSV JSON artifact, same file-handshake as gitleaks.
pub const OSV_REPORT_PATH: &str = "/work/osv.json";
/// Parser for the OSV artifact.
pub const OSV_PARSER: &str = "osv-json-v1";
/// Scanner name recorded on every dependency finding.
pub const OSV_SCANNER_NAME: &str = "osv";
/// Scanner mode recorded on every dependency finding.
pub const OSV_SCANNER_MODE: &str = "dependency";
/// Wall-clock ceiling for a dependency scan.
pub const OSV_TIMEOUT_SECS: u64 = 300;
/// The pinned Semgrep image. Static analysis needs no network and no database.
pub const SEMGREP_IMAGE: &str = "semgrep/semgrep:1.96.0";
/// Container path of the Semgrep JSON artifact.
pub const SEMGREP_REPORT_PATH: &str = "/work/semgrep.json";
/// Parser for the Semgrep artifact.
pub const SEMGREP_PARSER: &str = "semgrep-json-v1";
/// Scanner name recorded on every source-code finding.
pub const SEMGREP_SCANNER_NAME: &str = "semgrep";
/// Scanner mode recorded on every source-code finding.
pub const SEMGREP_SCANNER_MODE: &str = "sast";
/// Wall-clock ceiling for a SAST pass. Semgrep parses whole files, so this is
/// the longest of the three scanners by design.
pub const SEMGREP_TIMEOUT_SECS: u64 = 600;
/// Container path of the pinned ruleset directory.
pub const SEMGREP_RULES_DIR: &str = "/config";
/// The pinned ruleset file inside [`SEMGREP_RULES_DIR`].
pub const SEMGREP_RULESET_PATH: &str = "/config/firecrow-sast.yml";
/// Host directory holding [`SEMGREP_RULESET_PATH`].
///
/// Resolved at run time so the ruleset lives in the repository (auditable,
/// version-controlled) rather than baked into an image. It is exposed to the
/// container read-only and is the only non-repository path a scanner sees.
pub fn semgrep_ruleset_host_dir() -> std::path::PathBuf {
    // CARGO_MANIFEST_DIR is `<backend>/`, and the ruleset sits beside `src/`.
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scanners/semgrep")
}
/// Effective per-scanner wall-clock timeout: honors `SCANNER_TIMEOUT_SECS` if set,
/// and caps at 60s on Render Free unless explicitly overridden.
pub fn effective_scanner_timeout(default_secs: u64) -> u64 {
    if let Ok(raw) = std::env::var("SCANNER_TIMEOUT_SECS") {
        if let Ok(parsed) = raw.trim().parse::<u64>() {
            if parsed > 0 {
                return parsed.min(default_secs);
            }
        }
    }
    if std::env::var("RENDER").is_ok() {
        default_secs.min(60)
    } else {
        default_secs
    }
}

/// Wall-clock ceiling for a scan.
pub const SCAN_TIMEOUT_SECS: u64 = 300;
/// Scanner name recorded on every finding.
pub const SCANNER_NAME: &str = "gitleaks";
/// Scanner mode recorded on every finding.
pub const SCANNER_MODE: &str = "secret";
/// Maximum characters retained from an evidence snippet.
pub const SNIPPET_MAX_CHARS: usize = 400;
/// Maximum characters retained from a scanner's stderr in an execution record.
pub const STDERR_MAX_CHARS: usize = 1000;

/// How a scanner execution ended.
///
/// These four cases are exhaustive and deliberately distinct. In particular
/// there is no "failed but returning an empty list" case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerOutcome {
    /// The scanner ran to completion and its report parsed. `finding_count` is
    /// the scanner's own count, which may legitimately be 0.
    Success { finding_count: usize },
    /// The scanner did not produce a trustworthy result: non-zero exit, spawn
    /// failure, or an unparseable report. Coverage is **unknown**.
    Failed { reason: String },
    /// The scanner exceeded its wall-clock ceiling. Coverage is **unknown**.
    Timeout { limit_secs: u64 },
    /// The scan was cancelled by the operator before or during execution.
    /// Coverage is **unknown**, and not a failure.
    Cancelled,
    /// The scanner is not applicable to this repository (for example, OSV on a
    /// tree with no supported dependency manifests). It did not run, is not a
    /// failure, and is excluded from the coverage denominator.
    Skipped,
}

impl ScannerOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success { .. } => "success",
            Self::Failed { .. } => "failed",
            Self::Timeout { .. } => "timeout",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
        }
    }

    /// True only when a scanner actually reported. Every other outcome means
    /// the scan's coverage is unknown.
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success { .. })
    }
}

/// The tree a scanner is asked to analyze.
///
/// Carrying the snapshot alongside the directory means an execution record can
/// always state exactly what was scanned, so a later finding is traceable to a
/// concrete tree rather than a bare path.
#[derive(Debug, Clone)]
pub struct ScanInput {
    /// Local directory holding the extracted repository.
    pub source_dir: PathBuf,
    /// Branch head the tree came from, when known.
    pub commit_sha: Option<String>,
    /// Files in the tree.
    pub file_count: usize,
    /// Total bytes in the tree.
    pub total_size: u64,
}

impl ScanInput {
    /// Build an input from a directory alone, for callers with no snapshot.
    pub fn from_dir(source_dir: &Path) -> Self {
        Self {
            source_dir: source_dir.to_path_buf(),
            commit_sha: None,
            file_count: 0,
            total_size: 0,
        }
    }

    /// The read-only mount for this input, at the container path scanners
    /// expect. The repository is the only host path exposed.
    pub fn mounts(&self) -> Vec<SandboxMount> {
        vec![SandboxMount {
            host_path: self.source_dir.to_string_lossy().to_string(),
            container_path: SCAN_MOUNT.to_string(),
            // Scanners observe the tree; they never modify it.
            read_only: true,
        }]
    }

    /// The sandbox invocation this input implies: the scanner's own image,
    /// command, timeout, and limits, with the repository mounted read-only.
    pub fn sandbox_spec(&self, scanner: &Scanner) -> SandboxSpec {
        let mut mounts = self.mounts();
        mounts.extend(scanner.extra_mounts.iter().cloned());
        SandboxSpec::new(
            scanner.image,
            scanner.command.clone(),
            mounts,
            scanner.timeout_secs,
            scanner.resource_limits.clone(),
        )
        .with_entrypoint(scanner.entrypoint)
        .with_network(scanner.network)
        .with_output_caps(MAX_STDOUT_BYTES, MAX_STDERR_BYTES)
        .with_extra_tmpfs(&scanner.extra_tmpfs)
        .with_env(&scanner.env)
    }
}

/// Identity, execution parameters, and output parser for one scanner.
#[derive(Debug, Clone)]
pub struct Scanner {
    /// Recorded on every finding, e.g. `gitleaks`.
    pub name: &'static str,
    /// Pinned tool version, so a finding's provenance stays reproducible.
    pub version: &'static str,
    /// Detection category, e.g. `secret`.
    pub mode: &'static str,
    /// Container image the tool runs from.
    pub image: &'static str,
    /// Optional entrypoint override (`sh` for gitleaks, to emit the report
    /// file). `None` keeps the image default.
    pub entrypoint: Option<&'static str>,
    /// Argument vector. Never a shell string, so tool output cannot become
    /// shell syntax — except the scanner-owned `sh -c` wrapper built from
    /// constants (see [`Scanner::gitleaks`]), which carries no untrusted bytes.
    pub command: Vec<String>,
    /// Which parser reads the report artifact, e.g. [`GITLEAKS_PARSER`].
    pub parser: &'static str,
    /// Network access this scanner requires. Deny-by-default: the secret and
    /// source scanners ask for [`NetworkMode::None`], and only the dependency
    /// scanner declares the live-database exception (`Scanner::osv`, filtered
    /// through the internal network + proxy sidecar).
    pub network: NetworkMode,
    pub timeout_secs: u64,
    pub resource_limits: ResourceLimits,
    /// Extra in-memory scratch paths this tool needs to start (e.g. `/tmp`).
    /// Empty for tools that run against a read-only root with no runtime
    /// state.
    pub extra_tmpfs: Vec<String>,
    /// Environment this tool needs (e.g. `HOME`). The sandbox clears the
    /// ambient environment, so anything not listed here is absent by design.
    pub env: Vec<(String, String)>,
    /// Additional read-only host directories to expose, beyond the snapshot.
    /// Used for pinned scanner configuration such as a local ruleset: the
    /// snapshot is the only *repository* path, but a scanner's own rules are
    /// part of its contract and must be reproducible.
    pub extra_mounts: Vec<SandboxMount>,
}

impl Scanner {
    /// A secret scanner built on gitleaks, the one this build runs.
    ///
    /// The report is written to [`GITLEAKS_REPORT_PATH`] and streamed back
    /// with `cat`; that shell text is fixed and built from constants only, so
    /// repository content can never become shell syntax. `--exit-code=1` keeps
    /// gitleaks' own signal (0 clean, 1 leaks-or-error); the parser, not the
    /// exit code, decides success (see [`classify`]).
    pub fn gitleaks() -> Self {
        Self {
            name: SCANNER_NAME,
            version: "8.18.4",
            mode: SCANNER_MODE,
            image: GITLEAKS_IMAGE,
            entrypoint: Some("sh"),
            command: vec![
                "-c".into(),
                format!(
                    "gitleaks detect --no-git --source={SOURCE_MOUNT} \
                     --report-format=json --report-path={GITLEAKS_REPORT_PATH} \
                     --exit-code=1 --log-level=error; \
                     code=$?; cat {GITLEAKS_REPORT_PATH} 2>/dev/null; exit $code"
                ),
            ],
            parser: GITLEAKS_PARSER,
            network: NetworkMode::None,
            timeout_secs: effective_scanner_timeout(SCAN_TIMEOUT_SECS),
            resource_limits: ResourceLimits::default(),
            extra_tmpfs: Vec::new(),
            env: Vec::new(),
            extra_mounts: Vec::new(),
        }
    }

    /// A dependency scanner built on OSV-Scanner.
    ///
    /// Same file-artifact handshake as gitleaks (`--output` to
    /// [`OSV_REPORT_PATH`], streamed back with `cat`). Unlike gitleaks it
    /// needs the network: matching runs against the live OSV database over
    /// HTTPS. That egress is declared here, confined to this scanner, and
    /// asserted in tests — the secret scanner stays fully offline.
    ///
    /// V3: bridge egress is only ever used behind the mandatory filtering
    /// proxy. [`Scanner::osv_with_proxy`] (used by the real run path) takes
    /// an already-validated proxy URL; [`run_dependency_scan`] refuses to
    /// execute without one, reporting unknown coverage instead of scanning
    /// with unfettered egress. `NO_PROXY` is deliberately never set, so every
    /// destination — including redirect targets — goes through the proxy, and
    /// repository content cannot influence the proxy address: it comes only
    /// from operator configuration (`OSV_EGRESS_PROXY`), never from the tree.
    pub fn osv() -> Self {
        let proxy = std::env::var("OSV_EGRESS_PROXY")
            .ok()
            .and_then(|raw| crate::services::egress_policy::validate_osv_proxy_url(&raw).ok());
        Self::osv_inner(proxy.as_deref())
    }

    /// OSV descriptor bound to an already-validated filtering-proxy URL.
    /// The run path resolves the proxy with
    /// [`crate::services::egress_policy::resolve_osv_egress_proxy`] (fail
    /// closed) and passes it here, so there is exactly one env read on the
    /// enforced path instead of two racy ones.
    pub fn osv_with_proxy(proxy_url: &str) -> Self {
        Self::osv_inner(Some(proxy_url))
    }

    fn osv_inner(proxy: Option<&str>) -> Self {
        Self {
            name: OSV_SCANNER_NAME,
            version: "2.2.4",
            mode: OSV_SCANNER_MODE,
            image: OSV_IMAGE,
            entrypoint: Some("sh"),
            command: vec![
                "-c".into(),
                // Absolute binary path: the image entrypoint is /osv-scanner
                // but it is not on PATH for `sh -c`. `--allow-no-lockfiles`
                // turns "no package sources" (e.g. a secrets-only repo) into
                // a valid empty report instead of exit 128 with no report;
                // an unsupported manifest still fails closed as missing.
                format!(
                    "/osv-scanner scan source --recursive --allow-no-lockfiles --format=json --output={OSV_REPORT_PATH} \
                     --verbosity=error {SOURCE_MOUNT}; \
                     code=$?; cat {OSV_REPORT_PATH} 2>/dev/null; exit $code"
                ),
            ],
            parser: OSV_PARSER,
            // G1 (FC-ZT-SEC-001 §4): attachment ONLY to the internal
            // `scanners-internal` network — no external route exists there, so
            // the filtering-proxy sidecar is the sole path out. The proxy env
            // below is then addressing, not the boundary.
            network: NetworkMode::Filtered,
            timeout_secs: effective_scanner_timeout(OSV_TIMEOUT_SECS),
            resource_limits: ResourceLimits::default(),
            extra_tmpfs: Vec::new(),
            env: match proxy {
                Some(url) => vec![
                    ("HTTPS_PROXY".into(), url.to_string()),
                    ("HTTP_PROXY".into(), url.to_string()),
                    ("https_proxy".into(), url.to_string()),
                    ("http_proxy".into(), url.to_string()),
                ],
                None => Vec::new(),
            },
            extra_mounts: Vec::new(),
        }
    }

    /// A static-analysis scanner built on Semgrep.
    ///
    /// Fully offline, like the secret scanner: a registry ruleset would be
    /// fetched over the network, so the ruleset is a local pinned file
    /// ([`SEMGREP_RULESET_PATH`]) and the same rules produce the same findings
    /// on every run.
    ///
    /// The wrapper works around three properties of the pinned image, all
    /// established by running it:
    ///
    /// * the binary is not on `PATH` for `sh -c`, so it is called absolutely;
    /// * the root filesystem is read-only, so it gets a `/tmp` scratch tmpfs
    ///   and a writable `HOME` — both in-memory, never a writable root;
    /// * stdout carries a human-readable summary, not the report, so it is
    ///   discarded and the JSON artifact is what gets streamed back.
    ///
    /// `--no-git-ignore` is deliberate: a repository must not be able to ship a
    /// `.gitignore` that hides its own source from the scanner.
    pub fn semgrep() -> Self {
        Self {
            name: SEMGREP_SCANNER_NAME,
            version: "1.96.0",
            mode: SEMGREP_SCANNER_MODE,
            image: SEMGREP_IMAGE,
            entrypoint: Some("sh"),
            command: vec![
                "-c".into(),
                format!(
                    "mkdir -p /work/tmp && semgrep scan --config={SEMGREP_RULESET_PATH} \
                     --json-output={SEMGREP_REPORT_PATH} --quiet --no-git-ignore \
                     --disable-version-check --metrics=off {SOURCE_MOUNT} >/dev/null; \
                     code=$?; cat {SEMGREP_REPORT_PATH} 2>/dev/null; exit $code"
                ),
            ],
            parser: SEMGREP_PARSER,
            // No database, no registry: static analysis needs no network, and
            // SAST reads the whole source tree, so it must not be able to send
            // any of it anywhere.
            network: NetworkMode::None,
            timeout_secs: effective_scanner_timeout(SEMGREP_TIMEOUT_SECS),
            // Semgrep parses whole files and is the heaviest of the three
            // scanners, so it gets more room than the others — still bounded.
            resource_limits: ResourceLimits {
                cpus: 2.0,
                memory: "2g".into(),
                pids_limit: 512,
            },
            // Phase 2 (C-2): stage temp files under /work/tmp instead of /tmp so
            // docker-authz-plugin's /work-only tmpfs policy stays strict.
            extra_tmpfs: Vec::new(),
            env: vec![
                ("HOME".into(), "/work".into()),
                ("TMPDIR".into(), "/work/tmp".into()),
            ],
            // The ruleset directory, mounted read-only next to the snapshot.
            extra_mounts: vec![SandboxMount {
                host_path: semgrep_ruleset_host_dir().to_string_lossy().to_string(),
                container_path: SEMGREP_RULES_DIR.to_string(),
                read_only: true,
            }],
        }
    }

    /// The stable identifier used as the `scanner_execution` map key.
    pub fn execution_key(&self) -> String {
        self.name.to_string()
    }
}

/// The result of one scanner execution.
#[derive(Debug, Clone)]
pub struct ScannerResult {
    /// Name/version/mode that produced this result.
    pub scanner: String,
    pub version: String,
    pub mode: String,
    pub outcome: ScannerOutcome,
    /// Findings from the parser. Populated **only** on
    /// [`ScannerOutcome::Success`] — a failed run carries no findings, so an
    /// empty list can never be read as "clean".
    pub findings: Vec<Finding>,
    /// Persisted verbatim into `AuditState::scanner_execution`.
    pub execution_record: serde_json::Value,
}

impl ScannerResult {
    /// True when a scanner actually reported, so the findings list is
    /// authoritative. False means unknown coverage.
    pub fn analyzed(&self) -> bool {
        self.outcome.is_success()
    }

    /// Whether the pipeline may report a result from this execution.
    ///
    /// Only a successful run qualifies. A `Cancelled` run is not a failure but
    /// is not a result either, so it is excluded.
    pub fn usable(&self) -> bool {
        self.analyzed()
    }
}

/// Execute `scanner` over `input`, returning an explicit outcome.
///
/// Never returns an error for a scanner-side problem: a crash, output flood,
/// timeout, or cancelled run is a [`ScannerOutcome`], not an `Err`, so no caller
/// can accidentally discard the distinction or read a failure as zero findings.
pub async fn execute(
    scanner: &Scanner,
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: &(dyn Fn() -> bool + Sync),
) -> ScannerResult {
    // Checked before any work: a cancelled scan must not start.
    if cancel() {
        return cancelled_result(scanner, input);
    }
    // Dispatch to the configured backend. Both return the same
    // `Result<SandboxOutput>`, so `classify` (and the entire Canonical Audit
    // contract) is identical whether the tool ran in a container or as a
    // hardened native subprocess.
    let run = match sandbox.mode() {
        ExecutionMode::Native => {
            crate::services::native_exec::run_native(scanner, input, cancel).await
        }
        ExecutionMode::Container => sandbox.run(&input.sandbox_spec(scanner), cancel).await,
    };
    // A cancellation that arrived mid-execution wins over whatever the tool
    // managed to emit; partial output is not a result.
    if cancel() {
        return cancelled_result(scanner, input);
    }
    classify(scanner, input, run)
}

/// Map a finished sandbox run onto an outcome and a result.
///
/// Pure, so every outcome is verifiable without Docker. The report artifact is
/// authoritative, not the exit code: gitleaks exits 1 both when it finds a
/// leak and when it errors, so exit 1 with a valid report is `Success` ("I
/// found a secret"), while an unreadable or missing report is `Failed`
/// (unknown coverage) however the process exited. Only timeouts, cancellations
/// (checked by the caller), and output floods map elsewhere.
pub fn classify(scanner: &Scanner, input: &ScanInput, run: Result<SandboxOutput>) -> ScannerResult {
    match run {
        Ok(out) => match scanner.parser {
            GITLEAKS_PARSER => gitleaks::classify_gitleaks(scanner, input, &out),
            OSV_PARSER => osv::classify_osv(scanner, input, &out),
            SEMGREP_PARSER => semgrep::classify_semgrep(scanner, input, &out),
            trivy::TRIVY_PARSER => trivy::classify_trivy(scanner, input, &out),
            unknown => failed_result(
                scanner,
                input,
                format!("unknown scanner parser {unknown:?}"),
                serde_json::json!({ "detail": "unknown_parser" }),
            ),
        },
        // A dedicated timeout variant keeps TIMEOUT from collapsing into
        // FAILED; the two mean different things to the operator.
        Err(AppError::Timeout(_)) => timeout_result(scanner, input),
        // Cancellation is its own outcome, never a failure and never a result.
        Err(AppError::Cancelled(_)) => cancelled_result(scanner, input),
        // A scanner that floods stdout/stderr is FAILED with an explicit
        // reason: its report cannot be trusted, and it must not be allowed to
        // dictate worker memory either way.
        Err(AppError::OutputLimitExceeded { stream, cap_bytes }) => failed_result(
            scanner,
            input,
            format!("output_limit_exceeded: {stream} exceeded {cap_bytes} bytes"),
            serde_json::json!({
                "detail": "output_limit_exceeded",
                "stream": stream,
                "cap_bytes": cap_bytes,
            }),
        ),
        Err(e) => failed_result(
            scanner,
            input,
            e.to_string(),
            serde_json::json!({ "detail": "scanner could not be executed" }),
        ),
    }
}

pub mod agent;
pub mod cicd;
pub mod gitleaks;
pub mod native_engine;
pub mod osv;
pub mod runner;
pub mod semgrep;
pub mod trivy;

pub use agent::*;
pub use cicd::*;
pub use gitleaks::*;
pub use native_engine::*;
pub use osv::*;
pub use runner::*;
pub use semgrep::*;
pub use trivy::*;

/// Capability metadata advertised by a deterministic [`ScannerAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannerCapabilities {
    pub mode: &'static str,
    pub requires_network: bool,
    pub languages: &'static [&'static str],
    pub manifests: &'static [&'static str],
}

/// Trait-based plugin interface for deterministic security scanner adapters.
///
/// Every scanner declares its capabilities, decides applicability from the
/// repository inventory, runs through the hardened sandbox boundary, and parses
/// raw tool output strictly (`failure != clean`).
pub trait ScannerAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn capabilities(&self) -> ScannerCapabilities;
    fn detect_applicability(&self, _snapshot: &crate::agents::fetch::RepoSnapshot) -> bool {
        true
    }
    fn scanner_spec(&self) -> Scanner;
    fn run<'a>(
        &'a self,
        input: &'a ScanInput,
        sandbox: &'a SandboxManager,
        cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScannerResult> + Send + 'a>> {
        Box::pin(async move { execute(&self.scanner_spec(), input, sandbox, cancel).await })
    }
    fn parse_output(&self, input: &ScanInput, out: &SandboxOutput) -> ScannerResult {
        classify(&self.scanner_spec(), input, Ok(out.clone()))
    }
}
pub(crate) fn record_base(scanner: &Scanner, input: &ScanInput) -> serde_json::Value {
    serde_json::json!({
        "scanner": scanner.name,
        "version": scanner.version,
        "mode": scanner.mode,
        "image": scanner.image,
        "parser": scanner.parser,
        "snapshot_commit": input.commit_sha,
        "timeout_secs": scanner.timeout_secs,
        "cpus": scanner.resource_limits.cpus,
        "memory": scanner.resource_limits.memory,
        "pids_limit": scanner.resource_limits.pids_limit,
        "source_file_count": input.file_count,
        "source_total_size": input.total_size,
    })
}

/// Attach the scanner run's provenance to a finding's curated metadata.
///
/// Adapters already record scanner-specific identity and evidence. This adds
/// the run-level facts every downstream consumer needs without changing
/// detection semantics: scanner version/parser/image and the snapshot the
/// scanner actually read. Invalid metadata is left untouched so canonical
/// validation can reject it instead of silently repairing it.
pub(crate) fn with_run_provenance(
    mut finding: Finding,
    scanner: &Scanner,
    input: &ScanInput,
) -> Finding {
    if let Some(raw) = finding.metadata_json.as_deref() {
        if let Ok(serde_json::Value::Object(mut metadata)) = serde_json::from_str(raw) {
            metadata.insert(
                "scanner_version".to_string(),
                serde_json::Value::String(scanner.version.to_string()),
            );
            metadata.insert(
                "parser".to_string(),
                serde_json::Value::String(scanner.parser.to_string()),
            );
            metadata.insert(
                "scanner_image".to_string(),
                serde_json::Value::String(scanner.image.to_string()),
            );
            metadata.insert(
                "snapshot_commit".to_string(),
                match input.commit_sha.as_deref() {
                    Some(commit) => serde_json::Value::String(commit.to_string()),
                    None => serde_json::Value::Null,
                },
            );
            finding.metadata_json = Some(serde_json::Value::Object(metadata).to_string());
        }
    }
    finding
}

pub(crate) fn success_result(
    scanner: &Scanner,
    input: &ScanInput,
    findings: Vec<Finding>,
    extra: serde_json::Value,
) -> ScannerResult {
    let mut record = record_base(scanner, input);
    merge_into(&mut record, extra);
    let findings = findings
        .into_iter()
        .map(|finding| with_run_provenance(finding, scanner, input))
        .collect::<Vec<_>>();
    let finding_count = findings.len();
    ScannerResult {
        scanner: scanner.name.to_string(),
        version: scanner.version.to_string(),
        mode: scanner.mode.to_string(),
        outcome: ScannerOutcome::Success { finding_count },
        findings,
        execution_record: record,
    }
}

pub(crate) fn failed_result(
    scanner: &Scanner,
    input: &ScanInput,
    reason: String,
    extra: serde_json::Value,
) -> ScannerResult {
    let mut record = record_base(scanner, input);
    merge_into(&mut record, extra);
    record["error"] = serde_json::Value::String(reason.clone());
    // Explicit: this run does not support a finding count.
    record["coverage"] = serde_json::Value::String("unknown".into());
    ScannerResult {
        scanner: scanner.name.to_string(),
        version: scanner.version.to_string(),
        mode: scanner.mode.to_string(),
        outcome: ScannerOutcome::Failed { reason },
        findings: Vec::new(),
        execution_record: record,
    }
}

pub(crate) fn timeout_result(scanner: &Scanner, input: &ScanInput) -> ScannerResult {
    let mut record = record_base(scanner, input);
    record["error"] = serde_json::Value::String(format!(
        "scanner exceeded its {}s timeout",
        scanner.timeout_secs
    ));
    record["coverage"] = serde_json::Value::String("unknown".into());
    ScannerResult {
        scanner: scanner.name.to_string(),
        version: scanner.version.to_string(),
        mode: scanner.mode.to_string(),
        outcome: ScannerOutcome::Timeout {
            limit_secs: scanner.timeout_secs,
        },
        findings: Vec::new(),
        execution_record: record,
    }
}

pub(crate) fn cancelled_result(scanner: &Scanner, input: &ScanInput) -> ScannerResult {
    let mut record = record_base(scanner, input);
    record["error"] = serde_json::Value::String("scan was cancelled".into());
    record["coverage"] = serde_json::Value::String("unknown".into());
    ScannerResult {
        scanner: scanner.name.to_string(),
        version: scanner.version.to_string(),
        mode: scanner.mode.to_string(),
        outcome: ScannerOutcome::Cancelled,
        findings: Vec::new(),
        execution_record: record,
    }
}

pub fn skipped_result(scanner: &Scanner, input: &ScanInput, reason: &str) -> ScannerResult {
    let mut record = record_base(scanner, input);
    record["skipped"] = serde_json::Value::Bool(true);
    record["reason"] = serde_json::Value::String(reason.to_string());
    record["coverage"] = serde_json::Value::String("not_applicable".into());
    ScannerResult {
        scanner: scanner.name.to_string(),
        version: scanner.version.to_string(),
        mode: scanner.mode.to_string(),
        outcome: ScannerOutcome::Skipped,
        findings: Vec::new(),
        execution_record: record,
    }
}

pub(crate) fn merge_into(record: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(dst), Some(src)) = (record.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
}

// Run the secret scanner over `input` and return its result.
//
// The scanner's declared name, version, mode, and limits come from
// [`Scanner::gitleaks`]; the parser is gitleaks' report format.

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("... [truncated]");
    }
    out
}

// Run the dependency scanner over `input` and return its result.
//
// V3 enforcement point, G1 topology (FC-ZT-SEC-001 §4): the OSV container is
// attached ONLY to the internal `scanners-internal` network (no external
// route exists there), but it still never runs without a validated
// filtering proxy — the sidecar is the sole path out, and the proxy env is
// its address, not the boundary.
// A missing or malformed `OSV_EGRESS_PROXY` yields `Failed` with zero
// findings — unknown coverage, never "clean" — before Docker is touched.
// The proxy itself must allowlist `api.osv.dev:443`/`osv.dev:443` and deny
// everything else (metadata, loopback, RFC 1918, redirects to elsewhere);
// the machine-readable rule is
// [`crate::services::egress_policy::evaluate_egress_target`]. The Docker
// socket proxy is *not* egress control: it filters Docker API calls, not
// container network traffic.

pub(crate) fn non_empty(value: &str) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.trim().to_string())
}

// Run the static-analysis scanner over `input` and return its result.

pub(crate) fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info | Severity::Unknown => 0,
    }
}

// First `database_specific.cwe_ids` entry when the advisory carries one
// (preserved, never invented).

/// The scanner reports the path it saw (`/scan/aws.env`); the product should record
/// `aws.env`, not an internal container path. Traversal segments (`..`) are dropped
/// so downstream lookups cannot escape the scan directory.
pub(crate) fn normalize_repo_path(path: &str) -> String {
    let with_slash = format!("{SOURCE_MOUNT}/");
    let stripped = path
        .strip_prefix(with_slash.as_str())
        .unwrap_or(path)
        .trim_start_matches('/');
    if stripped.contains('\\')
        || stripped.contains('\0')
        || std::path::Path::new(stripped).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return String::new();
    }
    stripped.to_string()
}

#[cfg(test)]
mod phase2_path_bounds_tests {
    use super::normalize_repo_path;
    use super::osv::{osv_manifest_line, safe_manifest_path};

    #[test]
    fn rejects_parent_traversal_and_absolute_escapes() {
        assert_eq!(normalize_repo_path("/scan/../../etc/passwd"), "");
        assert_eq!(normalize_repo_path("subdir/../../../etc/shadow"), "");
        assert_eq!(normalize_repo_path("foo\\..\\bar"), "");
        assert_eq!(normalize_repo_path("foo\0bar"), "");
        assert_eq!(
            normalize_repo_path("/scan/app/Cargo.toml"),
            "app/Cargo.toml"
        );

        let root = std::env::temp_dir().join(format!("fc-osv-root-{}", uuid::Uuid::new_v4()));
        let outside = std::env::temp_dir().join(format!("fc-osv-out-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "needle 1.0\n").unwrap();
        assert!(safe_manifest_path(&root, "../secret.txt").is_none());
        assert_eq!(
            osv_manifest_line(&root, "../secret.txt", "needle", "1.0"),
            1
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
            assert!(safe_manifest_path(&root, "link.txt").is_none());
        }
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}

//! Trivy filesystem scanner integration (strictly Docker-free, zero image scans).
//!
//! Executes the real `trivy` binary via `native_exec` using `trivy fs`:
//! - Never runs `trivy image`, never touches a Docker socket or daemon.
//! - Supports separate modes (`vuln`, `misconfig`, `secret`, `sbom`).
//! - Manages a configurable cache directory (`TRIVY_CACHE_DIR`) and checks
//!   vulnerability DB freshness explicitly before reporting vuln results:
//!   a missing or stale DB is recorded explicitly in `execution_metadata`,
//!   never silently treated as a clean vulnerability scan!
//! - Single-flight mutex serializes DB updates so concurrent calls cannot
//!   corrupt the cache.

use super::*;
use crate::models::Severity;
use crate::schemas::audit_state::Finding;
use crate::services::redaction::redact_text;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tokio::sync::RwLock;

pub const TRIVY_SCANNER_NAME: &str = "trivy";
pub const TRIVY_SCANNER_MODE: &str = "trivy";
pub const TRIVY_PARSER: &str = "trivy-json-v1";
pub const TRIVY_IMAGE: &str = "native://aquasecurity/trivy";
pub const TRIVY_VERSION: &str = "0.76.1";
pub const TRIVY_TIMEOUT_SECS: u64 = 180;

/// Single-flight read/write lock protecting concurrent Trivy DB cache inspections
/// (read locks) and updates (write lock).
static TRIVY_DB_LOCK: OnceLock<RwLock<()>> = OnceLock::new();

pub fn trivy_db_lock() -> &'static RwLock<()> {
    TRIVY_DB_LOCK.get_or_init(|| RwLock::new(()))
}

/// Configured Trivy cache directory (falls back to `~/.cache/trivy` or `/tmp/trivy-cache`).
pub fn trivy_cache_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("TRIVY_CACHE_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".cache/trivy");
        }
    }
    std::env::temp_dir().join("firecrow-trivy-cache")
}

/// Maximum allowed age (hours) before a Trivy vulnerability DB is considered stale.
pub fn trivy_db_max_age_hours() -> i64 {
    std::env::var("TRIVY_DB_MAX_AGE_HOURS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(24)
}

/// Honest status of the local Trivy vulnerability database cache.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TrivyDbStatus {
    /// One of: `fresh`, `stale`, `missing`, `unreadable`.
    pub status: String,
    pub cache_dir: String,
    pub updated_at: Option<String>,
    pub next_update: Option<String>,
    pub db_version: Option<i64>,
    pub age_hours: Option<i64>,
    pub max_age_hours: i64,
    pub size_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct TrivyDbMetadata {
    #[serde(rename = "Version")]
    version: Option<i64>,
    #[serde(rename = "UpdatedAt")]
    updated_at: Option<String>,
    #[serde(rename = "NextUpdate")]
    next_update: Option<String>,
}

fn open_regular_no_follow(path: &Path) -> Option<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(file)
}

/// Inspect `<cache_dir>/db/metadata.json` without hitting the network.
pub fn inspect_trivy_db_status() -> TrivyDbStatus {
    let dir = trivy_cache_dir();
    let max_age_hours = trivy_db_max_age_hours();
    let meta_path = dir.join("db/metadata.json");
    let db_path = dir.join("db/trivy.db");

    let missing = |size_bytes: Option<u64>| TrivyDbStatus {
        status: "missing".into(),
        cache_dir: dir.display().to_string(),
        updated_at: None,
        next_update: None,
        db_version: None,
        age_hours: None,
        max_age_hours,
        size_bytes,
    };
    let unreadable = |size_bytes: Option<u64>| TrivyDbStatus {
        status: "unreadable".into(),
        cache_dir: dir.display().to_string(),
        updated_at: None,
        next_update: None,
        db_version: None,
        age_hours: None,
        max_age_hours,
        size_bytes,
    };

    let (Some(meta_file), Some(db_file)) = (
        open_regular_no_follow(&meta_path),
        open_regular_no_follow(&db_path),
    ) else {
        return missing(None);
    };

    let size_bytes = db_file.metadata().ok().map(|m| m.len());
    const MAX_META_BYTES: u64 = 64 * 1024;
    let mut raw_bytes = Vec::new();
    {
        use std::io::Read;
        if meta_file
            .take(MAX_META_BYTES + 1)
            .read_to_end(&mut raw_bytes)
            .is_err()
            || raw_bytes.len() as u64 > MAX_META_BYTES
        {
            return unreadable(size_bytes);
        }
    }
    let Ok(raw) = String::from_utf8(raw_bytes) else {
        return unreadable(size_bytes);
    };
    let Ok(meta) = serde_json::from_str::<TrivyDbMetadata>(&raw) else {
        return unreadable(size_bytes);
    };

    let now = chrono::Utc::now();
    let age_hours = meta
        .updated_at
        .as_deref()
        .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
        .map(|dt| (now - dt.with_timezone(&chrono::Utc)).num_hours());

    let next_update_expired = match meta.next_update.as_deref() {
        Some(ts) if !ts.trim().is_empty() => match chrono::DateTime::parse_from_rfc3339(ts) {
            Ok(dt) => Some(now > dt.with_timezone(&chrono::Utc)),
            Err(_) => return unreadable(size_bytes),
        },
        _ => None,
    };

    let status = match age_hours {
        // Reject future UpdatedAt timestamps (negative age) instead of treating as fresh.
        Some(age) if age < 0 => "unreadable",
        Some(_) if next_update_expired == Some(true) => "stale",
        Some(age) if age <= max_age_hours => "fresh",
        Some(_) => "stale",
        None => "unreadable",
    };

    TrivyDbStatus {
        status: status.into(),
        cache_dir: dir.display().to_string(),
        updated_at: meta.updated_at,
        next_update: meta.next_update,
        db_version: meta.version,
        age_hours,
        max_age_hours,
        size_bytes,
    }
}

/// Selected Trivy filesystem execution modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrivyMode {
    Vuln,
    Misconfig,
    Secret,
    /// Combined vuln + misconfig + secret (used by Standard/Deep/Full when DB is present).
    All,
    /// Offline misconfig + secret (used when vulnerability DB is unavailable/stale).
    OfflineMisconfigSecret,
    /// CycloneDX SBOM generation.
    Sbom,
}

impl TrivyMode {
    pub fn scanners_flag(self) -> &'static str {
        match self {
            Self::Vuln => "vuln",
            Self::Misconfig => "misconfig",
            Self::Secret => "secret",
            Self::All => "vuln,misconfig,secret",
            Self::OfflineMisconfigSecret => "misconfig,secret",
            Self::Sbom => "",
        }
    }
}

/// Descriptor for the Docker-free Trivy filesystem scanner.
pub fn trivy_scanner() -> Scanner {
    Scanner {
        name: TRIVY_SCANNER_NAME,
        version: TRIVY_VERSION,
        mode: TRIVY_SCANNER_MODE,
        image: TRIVY_IMAGE,
        entrypoint: None,
        command: Vec::new(),
        parser: TRIVY_PARSER,
        network: NetworkMode::None,
        timeout_secs: effective_scanner_timeout(TRIVY_TIMEOUT_SECS),
        resource_limits: ResourceLimits {
            cpus: 1.0,
            memory: "256m".into(),
            pids_limit: 128,
        },
        extra_tmpfs: Vec::new(),
        env: Vec::new(),
        extra_mounts: Vec::new(),
    }
}

// --- JSON report types ------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TrivyReport {
    #[serde(rename = "Results", default)]
    pub results: Option<Vec<TrivyResult>>,
}

#[derive(Debug, Deserialize)]
pub struct TrivyResult {
    #[serde(rename = "Target", default)]
    pub target: String,
    #[serde(rename = "Type", default)]
    pub target_type: String,
    #[serde(rename = "Vulnerabilities", default)]
    pub vulnerabilities: Option<Vec<TrivyVuln>>,
    #[serde(rename = "Misconfigurations", default)]
    pub misconfigurations: Option<Vec<TrivyMisconfig>>,
    #[serde(rename = "Secrets", default)]
    pub secrets: Option<Vec<TrivySecret>>,
}

#[derive(Debug, Deserialize)]
pub struct TrivyVuln {
    #[serde(rename = "VulnerabilityID", default)]
    pub vulnerability_id: String,
    #[serde(rename = "PkgName", default)]
    pub pkg_name: String,
    #[serde(rename = "InstalledVersion", default)]
    pub installed_version: String,
    #[serde(rename = "FixedVersion", default)]
    pub fixed_version: Option<String>,
    #[serde(rename = "Title", default)]
    pub title: Option<String>,
    #[serde(rename = "Description", default)]
    pub description: Option<String>,
    #[serde(rename = "Severity", default)]
    pub severity: String,
    #[serde(rename = "CweIDs", default)]
    pub cwe_ids: Option<Vec<String>>,
    #[serde(rename = "References", default)]
    pub references: Option<Vec<String>>,
    #[serde(rename = "PrimaryURL", default)]
    pub primary_url: Option<String>,
    #[serde(rename = "CVSS", default)]
    pub cvss: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
pub struct TrivyMisconfig {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "AVDID", default)]
    pub avd_id: Option<String>,
    #[serde(rename = "Title", default)]
    pub title: String,
    #[serde(rename = "Description", default)]
    pub description: String,
    #[serde(rename = "Message", default)]
    pub message: Option<String>,
    #[serde(rename = "Resolution", default)]
    pub resolution: Option<String>,
    #[serde(rename = "Severity", default)]
    pub severity: String,
    #[serde(rename = "PrimaryURL", default)]
    pub primary_url: Option<String>,
    #[serde(rename = "References", default)]
    pub references: Option<Vec<String>>,
    #[serde(rename = "CauseMetadata", default)]
    pub cause: Option<TrivyCause>,
}

#[derive(Debug, Deserialize)]
pub struct TrivyCause {
    #[serde(rename = "StartLine", default)]
    pub start_line: Option<i64>,
    #[serde(rename = "EndLine", default)]
    pub end_line: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct TrivySecret {
    #[serde(rename = "RuleID", default)]
    pub rule_id: String,
    #[serde(rename = "Category", default)]
    pub category: String,
    #[serde(rename = "Severity", default)]
    pub severity: String,
    #[serde(rename = "Title", default)]
    pub title: String,
    #[serde(rename = "StartLine", default)]
    pub start_line: Option<i64>,
    #[serde(rename = "EndLine", default)]
    pub end_line: Option<i64>,
    #[serde(rename = "Match", default)]
    pub match_text: String,
}

fn map_trivy_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Unknown,
    }
}

fn extract_cvss_score(cvss: &Option<serde_json::Map<String, serde_json::Value>>) -> Option<f64> {
    let map = cvss.as_ref()?;
    for source in ["nvd", "ghsa", "redhat", "bitnami"] {
        if let Some(score) = map
            .get(source)
            .and_then(|v| v.get("V3Score").or_else(|| v.get("V2Score")))
            .and_then(|v| v.as_f64())
        {
            return Some(score);
        }
    }
    map.values().find_map(|v| {
        v.get("V3Score")
            .or_else(|| v.get("V2Score"))
            .and_then(|s| s.as_f64())
    })
}

fn trivy_fingerprint(kind: &str, rule_id: &str, target: &str, line: i32) -> String {
    let mut h = Sha256::new();
    h.update(b"trivy\0");
    h.update(kind.as_bytes());
    h.update(b"\0");
    h.update(rule_id.as_bytes());
    h.update(b"\0");
    h.update(target.as_bytes());
    h.update(b"\0");
    h.update(line.to_string().as_bytes());
    hex::encode(h.finalize())
}

/// Strictly parse Trivy JSON report bytes (never panics on malformed output).
pub fn parse_trivy_report(raw: &str) -> Result<TrivyReport> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Internal("trivy report was empty".into()));
    }
    serde_json::from_str::<TrivyReport>(trimmed)
        .map_err(|e| AppError::Internal(format!("trivy report was not valid JSON: {e}")))
}

/// Normalize a parsed Trivy report into canonical Fire Crow findings.
pub fn findings_from_trivy(report: &TrivyReport, source_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(results) = report.results.as_ref() else {
        return findings;
    };

    for res in results {
        let target = normalize_repo_path(&res.target);
        let safe_target = if target.is_empty() {
            res.target.trim().trim_start_matches('/').to_string()
        } else {
            target
        };

        // --- Vulnerabilities ---
        if let Some(vulns) = res.vulnerabilities.as_ref() {
            for v in vulns {
                if v.vulnerability_id.trim().is_empty() || v.pkg_name.trim().is_empty() {
                    continue;
                }
                let line = crate::scanners::osv::osv_manifest_line(
                    source_dir,
                    &safe_target,
                    &v.pkg_name,
                    &v.installed_version,
                );
                let fp = trivy_fingerprint(
                    "vuln",
                    &format!(
                        "{}:{}@{}",
                        v.vulnerability_id, v.pkg_name, v.installed_version
                    ),
                    &safe_target,
                    line,
                );
                let cvss_score = extract_cvss_score(&v.cvss);
                let cwe_id = v.cwe_ids.as_ref().and_then(|cs| cs.first().cloned());
                let mut refs = v.references.clone().unwrap_or_default();
                if let Some(url) = v.primary_url.as_deref() {
                    if !url.is_empty() && !refs.contains(&url.to_string()) {
                        refs.insert(0, url.to_string());
                    }
                }
                refs.truncate(8);
                let canonical_refs: Vec<serde_json::Value> = refs
                    .into_iter()
                    .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                    .map(|url| serde_json::json!({ "type": "WEB", "url": url }))
                    .collect();

                let remediation = match v.fixed_version.as_deref().filter(|f| !f.trim().is_empty())
                {
                    Some(fixed) => format!(
                        "Upgrade {} from {} to {}",
                        v.pkg_name, v.installed_version, fixed
                    ),
                    None => format!(
                        "No fixed version reported by Trivy for {} {}; monitor vendor advisories.",
                        v.pkg_name, v.installed_version
                    ),
                };

                let meta = serde_json::json!({
                    "rule_id": v.vulnerability_id,
                    "vulnerability_id": v.vulnerability_id,
                    "package": v.pkg_name,
                    "installed_version": v.installed_version,
                    "fixed_versions": v.fixed_version.as_deref().map(|f| vec![f]).unwrap_or_default(),
                    "ecosystem": res.target_type,
                    "manifest": safe_target,
                    "cvss_score": cvss_score,
                    "fingerprint": fp,
                    "references": canonical_refs,
                    "category": "dependency",
                });

                let evidence = format!(
                    "package={} version={} vuln={} target={}",
                    v.pkg_name, v.installed_version, v.vulnerability_id, safe_target
                );

                let raw_title = v
                    .title
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| {
                        format!(
                            "Vulnerable dependency: {} {} ({})",
                            v.pkg_name, v.installed_version, v.vulnerability_id
                        )
                    });
                findings.push(Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    agent_source: TRIVY_SCANNER_NAME.to_string(),
                    title: redact_text(&raw_title, 240),
                    description: redact_text(
                        v.description.as_deref().unwrap_or(&v.vulnerability_id),
                        1000,
                    ),
                    severity: map_trivy_severity(&v.severity),
                    cvss_vector: None,
                    cvss_score,
                    evidence: Some(redact_text(&evidence, SNIPPET_MAX_CHARS)),
                    remediation: Some(redact_text(&remediation, 1000)),
                    cwe_id,
                    owasp_category: Some("A06:2021".to_string()),
                    confidence: Some("high".to_string()),
                    scanner_name: Some(TRIVY_SCANNER_NAME.to_string()),
                    scanner_mode: Some(TRIVY_SCANNER_MODE.to_string()),
                    file_path: Some(safe_target.clone()),
                    line_number: Some(line),
                    route: None,
                    metadata_json: Some(meta.to_string()),
                });
            }
        }

        // --- Misconfigurations ---
        if let Some(misconfigs) = res.misconfigurations.as_ref() {
            for m in misconfigs {
                let rule_id = m
                    .avd_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&m.id);
                let line = m
                    .cause
                    .as_ref()
                    .and_then(|c| c.start_line)
                    .and_then(|l| i32::try_from(l.max(1)).ok())
                    .unwrap_or(1);
                let fp = trivy_fingerprint("misconfig", rule_id, &safe_target, line);
                let mut refs = m.references.clone().unwrap_or_default();
                if let Some(url) = m.primary_url.as_deref() {
                    if !url.is_empty() && !refs.contains(&url.to_string()) {
                        refs.insert(0, url.to_string());
                    }
                }
                refs.truncate(8);
                let canonical_refs: Vec<serde_json::Value> = refs
                    .into_iter()
                    .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                    .map(|url| serde_json::json!({ "type": "WEB", "url": url }))
                    .collect();

                let meta = serde_json::json!({
                    "rule_id": rule_id,
                    "category": "misconfig",
                    "target_type": res.target_type,
                    "fingerprint": fp,
                    "start_line": line,
                    "end_line": m.cause.as_ref().and_then(|c| c.end_line),
                    "references": canonical_refs,
                });

                let evidence = redact_text(
                    m.message
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&m.title),
                    SNIPPET_MAX_CHARS,
                );

                findings.push(Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    agent_source: TRIVY_SCANNER_NAME.to_string(),
                    title: redact_text(&m.title, 240),
                    description: redact_text(&m.description, 1000),
                    severity: map_trivy_severity(&m.severity),
                    cvss_vector: None,
                    cvss_score: None,
                    evidence: Some(evidence),
                    remediation: m
                        .resolution
                        .as_deref()
                        .filter(|r| !r.trim().is_empty())
                        .map(|r| redact_text(r, 1000)),
                    cwe_id: None,
                    owasp_category: Some("A05:2021".to_string()),
                    confidence: Some("high".to_string()),
                    scanner_name: Some(TRIVY_SCANNER_NAME.to_string()),
                    scanner_mode: Some(TRIVY_SCANNER_MODE.to_string()),
                    file_path: Some(safe_target.clone()),
                    line_number: Some(line),
                    route: None,
                    metadata_json: Some(meta.to_string()),
                });
            }
        }

        // --- Secrets (always redacted) ---
        if let Some(secrets) = res.secrets.as_ref() {
            for s in secrets {
                let line = s
                    .start_line
                    .and_then(|l| i32::try_from(l.max(1)).ok())
                    .unwrap_or(1);
                let fp = trivy_fingerprint("secret", &s.rule_id, &safe_target, line);
                let meta = serde_json::json!({
                    "rule_id": s.rule_id,
                    "category": "secret",
                    "secret_category": s.category,
                    "fingerprint": fp,
                    "start_line": line,
                    "end_line": s.end_line,
                });
                // Unconditionally redact secret match text; never persist raw secret bytes.
                let safe_evidence = format!("trivy secret rule {}: [REDACTED]", s.rule_id);
                let raw_title = if s.title.trim().is_empty() {
                    format!("Exposed secret: {}", s.rule_id)
                } else {
                    s.title.clone()
                };
                findings.push(Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    agent_source: TRIVY_SCANNER_NAME.to_string(),
                    title: redact_text(&raw_title, 240),
                    description: redact_text(
                        &format!("Trivy secret detection rule {} ({})", s.rule_id, s.category),
                        1000,
                    ),
                    severity: map_trivy_severity(&s.severity),
                    cvss_vector: None,
                    cvss_score: None,
                    evidence: Some(safe_evidence),
                    remediation: Some("Revoke the exposed credential, remove it from the repository, and load secrets from a secret manager.".into()),
                    cwe_id: Some("CWE-798".to_string()),
                    owasp_category: Some("A07:2021".to_string()),
                    confidence: Some("high".to_string()),
                    scanner_name: Some(TRIVY_SCANNER_NAME.to_string()),
                    scanner_mode: Some(TRIVY_SCANNER_MODE.to_string()),
                    file_path: Some(safe_target.clone()),
                    line_number: Some(line),
                    route: None,
                    metadata_json: Some(meta.to_string()),
                });
            }
        }
    }

    findings
}

/// Classify the raw output of a Trivy filesystem scan (`failure != clean`).
pub fn classify_trivy(scanner: &Scanner, input: &ScanInput, out: &SandboxOutput) -> ScannerResult {
    if !out.success {
        return failed_result(
            scanner,
            input,
            redact_text(&out.stderr, STDERR_MAX_CHARS),
            serde_json::json!({ "detail": "trivy_exit_nonzero" }),
        );
    }
    match parse_trivy_report(&out.stdout) {
        Ok(report) => {
            let findings = findings_from_trivy(&report, &input.source_dir);
            let count = findings.len();
            let db_status = inspect_trivy_db_status();
            success_result(
                scanner,
                input,
                findings,
                serde_json::json!({
                    "finding_count": count,
                    "db_status": db_status.status,
                    "db_updated_at": db_status.updated_at,
                    "db_age_hours": db_status.age_hours,
                }),
            )
        }
        Err(e) => failed_result(
            scanner,
            input,
            e.to_string(),
            serde_json::json!({ "detail": "parse_error" }),
        ),
    }
}

/// Run Trivy in Docker-free filesystem mode with explicit DB freshness reporting.
pub async fn run_trivy_scan(
    input: &ScanInput,
    mode: TrivyMode,
    cancel: &(dyn Fn() -> bool + Sync),
) -> ScannerResult {
    let scanner = trivy_scanner();
    if cancel() {
        return cancelled_result(&scanner, input);
    }
    if !crate::services::native_exec::scanner_available(TRIVY_SCANNER_NAME) {
        return failed_result(
            &scanner,
            input,
            "SKIP_DEPENDENCY_UNAVAILABLE: trivy binary is not installed or not executable".into(),
            serde_json::json!({
                "detail": "scanner_unavailable",
                "decision_code": "SKIP_DEPENDENCY_UNAVAILABLE",
            }),
        );
    }

    // Acquire the DB read lock BEFORE inspecting DB status so status inspection
    // and execution observe a consistent cache snapshot without blocking other readers.
    let _guard = trivy_db_lock().read().await;
    let db_status = inspect_trivy_db_status();
    let effective_mode = match mode {
        TrivyMode::All if db_status.status != "fresh" => {
            // Never silently report a missing/stale vulnerability DB as a clean vuln scan!
            TrivyMode::OfflineMisconfigSecret
        }
        TrivyMode::Vuln if db_status.status != "fresh" => {
            return failed_result(
                &scanner,
                input,
                format!(
                    "trivy vulnerability database is '{}' (age {:?}h, max {}h); refusing to report clean vulnerability coverage",
                    db_status.status, db_status.age_hours, db_status.max_age_hours
                ),
                serde_json::json!({
                    "detail": "db_unavailable_or_stale",
                    "db_status": db_status,
                }),
            );
        }
        other => other,
    };

    let out = crate::services::native_exec::run_trivy_native(
        &scanner,
        input,
        effective_mode,
        &trivy_cache_dir(),
        cancel,
    )
    .await;

    if cancel() {
        return cancelled_result(&scanner, input);
    }

    match out {
        Ok(output) => {
            let mut res = classify_trivy(&scanner, input, &output);
            res.execution_record["trivy_mode"] = serde_json::json!(effective_mode.scanners_flag());
            res.execution_record["db_status"] = serde_json::json!(db_status.status);
            res.execution_record["db_updated_at"] = serde_json::json!(db_status.updated_at);
            res.execution_record["db_age_hours"] = serde_json::json!(db_status.age_hours);
            // If `All` downgraded because vuln DB was missing/stale, surface partial honestly.
            if matches!(mode, TrivyMode::All)
                && matches!(effective_mode, TrivyMode::OfflineMisconfigSecret)
            {
                res.execution_record["vuln_scan_skipped"] = serde_json::json!(true);
                res.execution_record["vuln_skip_reason"] = serde_json::json!(format!(
                    "trivy vulnerability DB status is '{}' — ran offline misconfig+secret only",
                    db_status.status
                ));
                res.execution_record["coverage"] = serde_json::json!("partial");
            }
            res
        }
        Err(AppError::Timeout(_)) => timeout_result(&scanner, input),
        Err(AppError::Cancelled(_)) => cancelled_result(&scanner, input),
        Err(e) => failed_result(
            &scanner,
            input,
            e.to_string(),
            serde_json::json!({ "detail": "trivy_exec_failed", "db_status": db_status.status }),
        ),
    }
}

/// Trait adapter for Docker-free Trivy filesystem scanning.
pub struct TrivyAdapter;

impl ScannerAdapter for TrivyAdapter {
    fn id(&self) -> &'static str {
        TRIVY_SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: TRIVY_SCANNER_MODE,
            requires_network: false,
            languages: &["*"],
            manifests: &[
                "Cargo.lock",
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "poetry.lock",
                "Pipfile.lock",
                "go.sum",
                "composer.lock",
                "Gemfile.lock",
                "pom.xml",
                "Dockerfile",
                "terraform",
            ],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        trivy_scanner()
    }

    fn run<'a>(
        &'a self,
        input: &'a ScanInput,
        _sandbox: &'a SandboxManager,
        cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScannerResult> + Send + 'a>> {
        Box::pin(async move { run_trivy_scan(input, TrivyMode::All, cancel).await })
    }
}

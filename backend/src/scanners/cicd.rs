//! Native CI/CD (GitHub Actions workflow + Dockerfile) scanner adapter.
//!
//! Detection lives in `firecrow_core::cicd::CicdScanner` (deterministic,
//! zero binaries, zero network). This adapter maps core findings into the
//! backend canonical-finding shape with the same run-provenance contract as
//! the sandboxed scanners, so CI/CD findings persist and report identically.

use super::*;
use firecrow_core::cicd::CicdScanner;
use firecrow_core::policy::Policy;
use firecrow_core::scanners::ScannerAdapter as CoreScannerAdapter;

pub const CICD_SCANNER_NAME: &str = "cicd";
pub const CICD_SCANNER_MODE: &str = "cicd";
pub const CICD_PARSER: &str = "cicd-native-v1";
pub const CICD_IMAGE: &str = "native://firecrow-core/cicd";
pub const CICD_SCANNER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Descriptor recorded on every CI/CD finding's run provenance.
pub fn cicd_scanner() -> Scanner {
    Scanner {
        name: CICD_SCANNER_NAME,
        version: CICD_SCANNER_VERSION,
        mode: CICD_SCANNER_MODE,
        image: CICD_IMAGE,
        entrypoint: None,
        command: Vec::new(),
        parser: CICD_PARSER,
        network: NetworkMode::None,
        timeout_secs: 60,
        resource_limits: ResourceLimits::default(),
        extra_tmpfs: Vec::new(),
        env: Vec::new(),
        extra_mounts: Vec::new(),
    }
}

fn map_severity(severity: firecrow_core::Severity) -> Severity {
    match severity {
        firecrow_core::Severity::Critical => Severity::Critical,
        firecrow_core::Severity::High => Severity::High,
        firecrow_core::Severity::Medium => Severity::Medium,
        firecrow_core::Severity::Low => Severity::Low,
        firecrow_core::Severity::Info => Severity::Info,
        firecrow_core::Severity::Unknown => Severity::Unknown,
    }
}

fn convert_finding(finding: firecrow_core::Finding) -> Finding {
    let mut metadata = serde_json::Map::new();
    metadata.insert("rule_id".into(), serde_json::json!(finding.rule_id));
    metadata.insert("fingerprint".into(), serde_json::json!(finding.fingerprint));
    if !finding.references.is_empty() {
        if let Ok(references) = serde_json::to_value(&finding.references) {
            metadata.insert("references".into(), references);
        }
    }
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        agent_source: CICD_SCANNER_NAME.to_string(),
        title: finding.title,
        description: finding.description,
        severity: map_severity(finding.severity),
        cvss_vector: None,
        cvss_score: None,
        evidence: Some(redact_text(&finding.evidence, SNIPPET_MAX_CHARS)),
        remediation: finding.remediation,
        cwe_id: finding.cwe_id,
        owasp_category: finding.owasp_category,
        confidence: Some(finding.confidence.as_str().to_string()),
        scanner_name: Some(CICD_SCANNER_NAME.to_string()),
        scanner_mode: Some(CICD_SCANNER_MODE.to_string()),
        file_path: Some(finding.file_path),
        line_number: Some(finding.line_number.max(1)),
        route: None,
        metadata_json: Some(serde_json::Value::Object(metadata).to_string()),
    }
}

/// Run the native CI/CD scanner over `input`. No sandbox or subprocess is
/// needed: the parser is in-process Rust and reads only the snapshot tree.
pub async fn run_cicd_scan(input: &ScanInput, cancel: &(dyn Fn() -> bool + Sync)) -> ScannerResult {
    let scanner = cicd_scanner();
    if cancel() {
        return cancelled_result(&scanner, input);
    }
    let dir = input.source_dir.clone();
    let res = tokio::task::spawn_blocking(move || CicdScanner.scan(&dir, &Policy::default())).await;
    if cancel() {
        return cancelled_result(&scanner, input);
    }
    let output = match res {
        Ok(out) => out,
        Err(join_err) => {
            return failed_result(
                &scanner,
                input,
                format!("cicd scanner task failed: {join_err}"),
                serde_json::json!({ "detail": "task_panic" }),
            );
        }
    };
    let findings: Vec<Finding> = output.findings.into_iter().map(convert_finding).collect();
    let count = findings.len();
    success_result(
        &scanner,
        input,
        findings,
        serde_json::json!({ "finding_count": count }),
    )
}

/// Trait adapter for native CI/CD workflow and Dockerfile analysis.
pub struct CicdAdapter;

impl ScannerAdapter for CicdAdapter {
    fn id(&self) -> &'static str {
        CICD_SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: CICD_SCANNER_MODE,
            requires_network: false,
            languages: &["yaml", "dockerfile"],
            manifests: &[],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        cicd_scanner()
    }

    fn run<'a>(
        &'a self,
        input: &'a ScanInput,
        _sandbox: &'a SandboxManager,
        cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScannerResult> + Send + 'a>> {
        Box::pin(async move { run_cicd_scan(input, cancel).await })
    }
}

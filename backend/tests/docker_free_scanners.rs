//! Real Docker-free scanner integration tests.
//!
//! Executes the actual installed scanner binaries (gitleaks, osv-scanner,
//! semgrep, trivy) and the native Rust inspection engine against controlled
//! synthetic fixtures — zero Docker, zero mocks for real execution checks,
//! zero real credentials (synthetic tokens are assembled at runtime).

use firecrow_backend::agents::scanner::{ScanInput, Scanner, ScannerOutcome};
use firecrow_backend::models::Severity;
use firecrow_backend::orchestrator::pipeline::deduplicate_cross_scanner_findings;
use firecrow_backend::scanners::native_engine::{inspect_directory, NativeAdapter};
use firecrow_backend::scanners::trivy::{
    classify_trivy, inspect_trivy_db_status, parse_trivy_report, run_trivy_scan, trivy_scanner,
    TrivyMode,
};
use firecrow_backend::scanners::ScannerAdapter;
use firecrow_backend::services::admission::{
    evaluate_admission, AdmissionRequest, MemorySnapshot, ScanProfile,
};
use firecrow_backend::services::native_exec::{run_native, scanner_available, scanner_version};
use firecrow_backend::services::redaction::redact_text;
use firecrow_backend::services::sandbox::{ExecutionMode, SandboxManager, SandboxOutput};
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct TempFixture(PathBuf);

impl TempFixture {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("firecrow-df-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp fixture dir");
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(path, content).expect("write fixture file");
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Assemble a synthetic AWS-shaped key at runtime (never a real credential).
fn synthetic_aws_key() -> String {
    format!("{}{}", "AKIA", "Z9X8C7V6B5N4M3Q2")
}

/// Assemble a synthetic GitHub-shaped token at runtime (never a real credential).
fn synthetic_gh_token() -> String {
    format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
}

#[test]
fn redaction_fixes_bearer_json_url_and_provider_tokens() {
    let bearer = "Authorization: Bearer super_secret_token_value_12345";
    let r_bearer = redact_text(bearer, 200);
    assert!(
        !r_bearer.contains("super_secret_token_value_12345"),
        "bearer token leaked: {r_bearer}"
    );

    let fake_key = ["k_", "1234567890"].concat();
    let json = format!(r#"{{"password": "my-super-password-99", "api_key": "{fake_key}"}}"#);
    let r_json = redact_text(&json, 200);
    assert!(
        !r_json.contains("my-super-password-99"),
        "json pwd leaked: {r_json}"
    );
    assert!(!r_json.contains(&fake_key), "json api_key leaked: {r_json}");

    let db = "postgres://admin:S3cr3tP4ss!@db.example.internal:5432/prod";
    let r_db = redact_text(db, 200);
    assert!(!r_db.contains("S3cr3tP4ss!"), "url creds leaked: {r_db}");

    let google = format!("{}SyDUMMY_FAKE_KEY_0123456789abcdefghijk", "AIza");
    let r_g = redact_text(&google, 200);
    assert!(!r_g.contains("DUMMY_FAKE_KEY"), "AIza key leaked: {r_g}");
}

#[test]
fn native_engine_classifies_languages_and_detects_real_issues_without_leaking_secrets() {
    let fx = TempFixture::new("native");
    let aws = synthetic_aws_key();
    let gh = synthetic_gh_token();

    // Multi-language discovery + frameworks
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\n[dependencies]\naxum = \"0.7\"\ntokio = \"1\"\n",
    );
    fx.write("src/main.rs", "fn main() {}\n");
    fx.write(
        "package.json",
        r#"{"dependencies":{"express":"4.19.0","react":"19.0.0"}}"#,
    );
    fx.write("requirements.txt", "flask==3.0.0\n");
    fx.write(
        "go.mod",
        "module example.com/app\nrequire github.com/gin-gonic/gin v1.10.0\n",
    );
    fx.write("main.go", "package main\nfunc main() {}\n");
    fx.write("app.java", "public class App {}");
    fx.write("index.php", "<?php echo 'hi';");
    fx.write("app.rb", "puts 'hi'");
    fx.write("main.c", "int main() { return 0; }");
    fx.write("util.cpp", "int f() { return 1; }");
    fx.write("Program.cs", "class Program {}");
    fx.write("src/app.ts", "export const x = 1;\n");
    fx.write("Dockerfile", "FROM alpine:3.20\nRUN chmod 777 /app\n");
    fx.write("infra/main.tf", "resource \"aws_s3_bucket\" \"b\" {}\n");
    fx.write(
        "k8s/deploy.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
    );

    // Vulnerable fixtures
    fx.write(
        ".env.prod",
        &format!(
            "AWS_KEY={aws}\nGH_TOK={gh}\nDEBUG=true\nSECRET_KEY=changeme\nDATABASE_URL=postgres://u:s3cr3tPass@db.local/app\n"
        ),
    );
    fx.write(
        "vuln.py",
        "import os, requests, yaml\nrequests.get('https://example.com', verify=False)\nos.system(cmd)\ndata = yaml.load(raw)\nsafe = yaml.load(raw, Loader=yaml.SafeLoader)\n",
    );
    fx.write(
        "cors.js",
        "const headers = { 'Access-Control-Allow-Origin': '*' };\n",
    );

    // Safe control file
    fx.write(
        "safe.py",
        "import sqlite3\ndef get_user(conn, uid):\n    return conn.execute('SELECT id FROM users WHERE id = ?', (uid,))\n",
    );

    let (class, findings, cancelled) = inspect_directory(fx.path(), &|| false);
    assert!(!cancelled);
    for lang in [
        "rust",
        "python",
        "go",
        "java",
        "php",
        "ruby",
        "c",
        "cpp",
        "dotnet",
        "typescript",
    ] {
        assert!(
            class.languages.contains_key(lang),
            "expected language {lang} in {:?}",
            class.languages
        );
    }
    assert!(class.frameworks.contains(&"Axum".to_string()));
    assert!(class.frameworks.contains(&"Express".to_string()));
    assert!(class.frameworks.contains(&"Flask".to_string()));
    assert!(class.frameworks.contains(&"Gin".to_string()));
    assert_eq!(class.dockerfiles.len(), 1);
    assert_eq!(class.terraform_files.len(), 1);
    assert_eq!(class.kubernetes_manifests.len(), 1);

    let ids: Vec<String> = findings
        .iter()
        .filter_map(|f| {
            f.metadata_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                .and_then(|v| v.get("rule_id").and_then(|r| r.as_str()).map(String::from))
        })
        .collect();

    assert!(
        ids.contains(&"native.secret.aws-access-key".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.secret.github-token".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.secret.database-uri-creds".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.config.debug-mode-enabled".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.config.weak-auth-secret".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.config.tls-verify-disabled".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.config.cors-wildcard-credentials".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.config.insecure-permissions".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.sast.command-injection".to_string()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"native.sast.unsafe-deserialization".to_string()),
        "{ids:?}"
    );

    // Ensure SafeLoader line was NOT flagged
    let safe_yaml_flagged = findings
        .iter()
        .any(|f| f.file_path.as_deref() == Some("vuln.py") && f.line_number == Some(5));
    assert!(!safe_yaml_flagged, "SafeLoader line must not be flagged");

    // Safe control must produce zero findings
    let safe_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.file_path.as_deref() == Some("safe.py"))
        .collect();
    assert!(
        safe_findings.is_empty(),
        "safe control flagged: {safe_findings:?}"
    );

    // Verify raw secrets never appear in findings
    for f in &findings {
        let ev = f.evidence.as_deref().unwrap_or("");
        assert!(!ev.contains(&aws), "raw AWS key leaked in evidence: {ev}");
        assert!(!ev.contains(&gh), "raw GH token leaked in evidence: {ev}");
        assert!(
            !ev.contains("s3cr3tPass"),
            "raw DB password leaked in evidence: {ev}"
        );
    }
}

#[tokio::test]
async fn real_native_adapter_runs_via_spawn_blocking() {
    let fx = TempFixture::new("native-adapter");
    fx.write("app.py", "import os\nos.system('echo ' + x)\n");
    let input = ScanInput::from_dir(fx.path());
    let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
    let res = NativeAdapter.run(&input, &sandbox, &|| false).await;
    assert!(matches!(res.outcome, ScannerOutcome::Success { finding_count } if finding_count >= 1));
}

#[tokio::test]
async fn real_gitleaks_binary_detects_synthetic_secret_and_redacts() {
    if !scanner_available("gitleaks") {
        eprintln!("SKIPPED_DEPENDENCY_UNAVAILABLE: gitleaks not installed");
        return;
    }
    let version = scanner_version("gitleaks").expect("gitleaks version");
    eprintln!("gitleaks version: {version}");

    let fx = TempFixture::new("gitleaks");
    let gh = synthetic_gh_token();
    let pem = format!(
        "-----BEGIN {} PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n-----END {} PRIVATE KEY-----\n",
        "RSA", "RSA"
    );
    fx.write("config.env", &format!("GITHUB_TOKEN={gh}\n"));
    fx.write("key.pem", &pem);
    fx.write("clean.txt", "hello world, nothing secret here\n");

    let input = ScanInput::from_dir(fx.path());
    let scanner = Scanner::gitleaks();
    let out = run_native(&scanner, &input, &|| false)
        .await
        .expect("real gitleaks execution");
    let res = firecrow_backend::agents::scanner::classify(&scanner, &input, Ok(out));
    eprintln!(
        "gitleaks outcome: {:?}, findings: {}",
        res.outcome,
        res.findings.len()
    );
    assert!(
        matches!(res.outcome, ScannerOutcome::Success { finding_count } if finding_count >= 1),
        "expected gitleaks to detect synthetic secret, got {:?} / {:?}",
        res.outcome,
        res.execution_record
    );
    for f in &res.findings {
        let ev = f.evidence.as_deref().unwrap_or("");
        assert!(
            !ev.contains(&gh),
            "raw synthetic token leaked by gitleaks: {ev}"
        );
        assert!(f.file_path.as_deref() != Some("clean.txt"));
    }
}

#[tokio::test]
async fn real_semgrep_binary_detects_vuln_and_skips_safe_control() {
    if !scanner_available("semgrep") {
        eprintln!("SKIPPED_DEPENDENCY_UNAVAILABLE: semgrep not installed");
        return;
    }
    let version = scanner_version("semgrep").expect("semgrep version");
    eprintln!("semgrep version: {version}");

    let fx = TempFixture::new("semgrep");
    fx.write(
        "vuln.py",
        "import subprocess\ndef run(user):\n    cursor.execute(\"SELECT * FROM t WHERE id=\" + user)\n    subprocess.run(user, shell=True)\n",
    );
    fx.write(
        "safe.py",
        "import subprocess\ndef run(user):\n    cursor.execute(\"SELECT * FROM t WHERE id = %s\", (user,))\n    subprocess.run([\"echo\", user], shell=False)\n",
    );

    let input = ScanInput::from_dir(fx.path());
    let scanner = Scanner::semgrep();
    let out = run_native(&scanner, &input, &|| false)
        .await
        .expect("real semgrep execution");
    let res = firecrow_backend::agents::scanner::classify(&scanner, &input, Ok(out));
    eprintln!(
        "semgrep outcome: {:?}, findings: {}",
        res.outcome,
        res.findings.len()
    );
    assert!(
        matches!(res.outcome, ScannerOutcome::Success { finding_count } if finding_count >= 2),
        "expected semgrep to detect SQLi + shell=True, got {:?} / {:?}",
        res.outcome,
        res.execution_record
    );
    let safe_hits: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path.as_deref() == Some("safe.py"))
        .collect();
    assert!(
        safe_hits.is_empty(),
        "safe control flagged by semgrep: {safe_hits:?}"
    );
}

#[tokio::test]
async fn real_trivy_binary_detects_misconfig_and_secret_offline_and_reports_db_status() {
    if !scanner_available("trivy") {
        eprintln!("SKIPPED_DEPENDENCY_UNAVAILABLE: trivy not installed");
        return;
    }
    let version = scanner_version("trivy").expect("trivy version");
    eprintln!("trivy version: {version}");

    let fx = TempFixture::new("trivy");
    let gh = synthetic_gh_token();
    fx.write(
        "Dockerfile",
        "FROM alpine:latest\nUSER root\nADD https://example.com/app.tar.gz /tmp/\n",
    );
    fx.write("creds.env", &format!("TOKEN={gh}\n"));

    let input = ScanInput::from_dir(fx.path());
    let res = run_trivy_scan(&input, TrivyMode::OfflineMisconfigSecret, &|| false).await;
    eprintln!(
        "trivy outcome: {:?}, findings: {}",
        res.outcome,
        res.findings.len()
    );
    assert!(
        matches!(res.outcome, ScannerOutcome::Success { finding_count } if finding_count >= 1),
        "expected trivy misconfig/secret findings, got {:?} / {:?}",
        res.outcome,
        res.execution_record
    );
    for f in &res.findings {
        let ev = f.evidence.as_deref().unwrap_or("");
        assert!(!ev.contains(&gh), "raw secret leaked by trivy: {ev}");
    }

    // Verify missing/stale vuln DB refuses silent clean vuln scan.
    let db = inspect_trivy_db_status();
    if db.status != "fresh" {
        let vuln_res = run_trivy_scan(&input, TrivyMode::Vuln, &|| false).await;
        assert!(
            matches!(vuln_res.outcome, ScannerOutcome::Failed { .. }),
            "missing/stale trivy DB must fail closed for Vuln mode, got {:?}",
            vuln_res.outcome
        );
    }
}

#[test]
fn trivy_malformed_json_fails_closed_without_panic() {
    assert!(parse_trivy_report("not json at all {{{").is_err());
    assert!(parse_trivy_report("").is_err());
    let input = ScanInput::from_dir(std::path::Path::new("/tmp"));
    let res = classify_trivy(
        &trivy_scanner(),
        &input,
        &SandboxOutput {
            stdout: "{broken".into(),
            stderr: String::new(),
            success: true,
        },
    );
    assert!(matches!(res.outcome, ScannerOutcome::Failed { .. }));
}

#[tokio::test]
async fn osv_adapter_fails_closed_without_proxy_in_native_mode() {
    let _guard = ENV_LOCK.lock().unwrap();
    let prev = std::env::var("OSV_EGRESS_PROXY").ok();
    std::env::remove_var("OSV_EGRESS_PROXY");

    let fx = TempFixture::new("osv-fail-closed");
    fx.write(
        "package-lock.json",
        r#"{"name":"t","lockfileVersion":2,"packages":{}}"#,
    );
    let input = ScanInput::from_dir(fx.path());
    let sandbox = SandboxManager::with_mode(ExecutionMode::Native);
    let res = firecrow_backend::scanners::OsvAdapter
        .run(&input, &sandbox, &|| false)
        .await;

    if let Some(v) = prev {
        std::env::set_var("OSV_EGRESS_PROXY", v);
    }
    assert!(
        matches!(res.outcome, ScannerOutcome::Failed { .. }),
        "HIGH-14 regression: OsvAdapter must fail closed without OSV_EGRESS_PROXY, got {:?}",
        res.outcome
    );
}

#[test]
fn cross_scanner_deduplication_merges_and_preserves_provenance() {
    use firecrow_backend::schemas::audit_state::Finding;
    let mk = |scanner: &str, mode: &str, cat: &str, file: &str, line: i32, cwe: &str| Finding {
        id: uuid::Uuid::new_v4().to_string(),
        agent_source: scanner.into(),
        title: format!("{scanner} finding"),
        description: "desc".into(),
        severity: Severity::High,
        cvss_vector: None,
        cvss_score: None,
        evidence: Some("redacted".into()),
        remediation: None,
        cwe_id: Some(cwe.into()),
        owasp_category: None,
        confidence: Some("high".into()),
        scanner_name: Some(scanner.into()),
        scanner_mode: Some(mode.into()),
        file_path: Some(file.into()),
        line_number: Some(line),
        route: None,
        metadata_json: Some(
            serde_json::json!({
                "category": cat,
                "rule_id": format!("{scanner}-rule"),
                "package": "lodash",
                "installed_version": "4.17.15",
                "vulnerability_id": "GHSA-p6mc-m468-83gw",
            })
            .to_string(),
        ),
    };

    let input = vec![
        mk("native", "native", "secret", ".env", 3, "CWE-798"),
        mk("gitleaks", "secret", "secret", ".env", 3, "CWE-798"),
        mk("native", "native", "sast", "app.py", 12, "CWE-78"),
        mk("semgrep", "sast", "sast", "app.py", 12, "CWE-78"),
        mk(
            "osv",
            "dependency",
            "dependency",
            "package-lock.json",
            10,
            "CWE-1321",
        ),
        mk(
            "trivy",
            "trivy",
            "dependency",
            "package-lock.json",
            10,
            "CWE-1321",
        ),
    ];
    let (deduped, merged) = deduplicate_cross_scanner_findings(input);
    assert_eq!(
        deduped.len(),
        3,
        "expected 3 merged findings, got {}",
        deduped.len()
    );
    assert_eq!(merged, 3);
    for f in &deduped {
        let meta: serde_json::Value =
            serde_json::from_str(f.metadata_json.as_deref().unwrap()).unwrap();
        let corr = meta["corroborated_by"].as_array().unwrap();
        assert_eq!(corr.len(), 2, "expected 2 corroborating scanners: {corr:?}");
        // Higher-authority tool must win representative slot.
        assert!(matches!(
            f.scanner_name.as_deref(),
            Some("gitleaks" | "semgrep" | "osv")
        ));
    }
}

#[test]
fn admission_controller_decisions_match_render_budget() {
    let low_mem = MemorySnapshot {
        process_rss_mb: Some(90),
        cgroup_limit_mb: Some(512),
        cgroup_used_mb: Some(360),
        host_available_mb: Some(152),
        estimated_available_mb: Some(152),
        source: "cgroup_v2".into(),
    };
    let rec = evaluate_admission(&AdmissionRequest {
        scanner_name: "semgrep",
        profile: ScanProfile::Standard,
        applicable: true,
        binary_available: true,
        repo_total_bytes: 5 * 1024 * 1024,
        repo_file_count: 100,
        remaining_deadline_secs: Some(90),
        memory: &low_mem,
        configured_scanner_budget_mb: Some(200),
        db_status: None,
    });
    assert_eq!(rec.decision_code, "SKIP_RESOURCE_LIMIT");
}

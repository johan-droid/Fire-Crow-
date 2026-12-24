//! Phase 8: Adversarial verification against real binaries, real PostgreSQL 16,
//! real symlinks, real SSRF targets, and zero LLM credentials.

use firecrow_backend::agents::fetch::extract_tarball;
use firecrow_backend::orchestrator::canonical_audit::{canonical_audit, CanonicalAuditRequest};
use firecrow_backend::orchestrator::execution::{
    begin_execution, finalize_execution, Finalization, ScannerRunRecord,
};
use firecrow_backend::scanners::{GitleaksAdapter, OsvAdapter, ScanInput, ScannerAdapter};
use firecrow_backend::schemas::report::{build_report, ExecutionIdentity};
use firecrow_backend::schemas::scan_contract::normalize_repository_url;
use firecrow_backend::services::attack_graph::build_attack_graph;
use firecrow_backend::services::egress_policy::{evaluate_ip, EgressDecision};
use firecrow_backend::services::reporter::ReportGenerator;
use firecrow_backend::services::sandbox::SandboxOutput;
use flate2::write::GzEncoder;
use flate2::Compression;
use sqlx::PgPool;
use std::io::Write;
use std::net::IpAddr;
use std::process::Command;

const PLANTED_PAT: &str = "ghp_16C7e42F292c6912E7710c838347Ae178B4a";

fn resolve_bin(name: &str) -> std::path::PathBuf {
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("binary {name} not found on PATH");
}

fn run_real_gitleaks(repo: &std::path::Path, report_path: &std::path::Path) -> SandboxOutput {
    let bin = resolve_bin("gitleaks");
    let out = Command::new(bin)
        .env_clear()
        .args([
            "detect",
            "--no-git",
            "--source",
            repo.to_str().unwrap(),
            "--report-format",
            "json",
            "--report-path",
            report_path.to_str().unwrap(),
            "--exit-code",
            "1",
            "--log-level=error",
        ])
        .output()
        .expect("real gitleaks binary must run");
    let report = std::fs::read_to_string(report_path).unwrap_or_default();
    SandboxOutput {
        stdout: report,
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        success: out.status.success(),
    }
}

fn run_real_osv(lockfile: &std::path::Path) -> SandboxOutput {
    let out = Command::new("osv-scanner")
        .args([
            "scan",
            "source",
            "-L",
            lockfile.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("real osv-scanner binary must run");
    SandboxOutput {
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        success: out.status.success(),
    }
}

fn tar_header(name: &str, typeflag: u8, size: usize, linkname: Option<&str>) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name.as_bytes()[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{:011o}\0", size);
    h[124..136].copy_from_slice(size_field.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].copy_from_slice(b"        ");
    h[156] = typeflag;
    if let Some(target) = linkname {
        let ln = target.len().min(100);
        h[157..157 + ln].copy_from_slice(&target.as_bytes()[..ln]);
    }
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let checksum: u32 = h.iter().map(|&b| b as u32).sum();
    let chk = format!("{:06o}\0 ", checksum);
    h[148..156].copy_from_slice(chk.as_bytes());
    h
}

#[sqlx::test(migrations = "./migrations")]
async fn zero_llm_live_scan_persists_stable_fingerprints_and_valid_sarif(pool: PgPool) {
    // This test exercises deterministic scanners and canonical/report/persist
    // code paths directly; it never calls an LLM provider.

    let tmp = std::env::temp_dir().join(format!("fc-phase8-live-{}", uuid::Uuid::new_v4()));
    let repo = tmp.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    // (a) SQLi + command injection target file (note: semgrep CLI absent on this host)
    std::fs::write(
        repo.join("src/app.py"),
        "import subprocess, sqlite3\n\
         def run(u):\n\
             subprocess.check_output(u, shell=True)\n\
             sqlite3.connect(':memory:').execute(\"SELECT * FROM users WHERE id=\" + u)\n",
    )
    .unwrap();
    // (b) Planted GitHub PAT token
    std::fs::write(
        repo.join("src/config.js"),
        format!("const GITHUB_TOKEN = \"{PLANTED_PAT}\";\n"),
    )
    .unwrap();
    // (c) Real vulnerable dependency lockfile (lodash@4.17.15)
    let lockfile = repo.join("package-lock.json");
    std::fs::write(
        &lockfile,
        r#"{
  "name": "vuln-fixture",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "vuln-fixture", "dependencies": { "lodash": "4.17.15" } },
    "node_modules/lodash": { "name": "lodash", "version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz" }
  }
}"#,
    )
    .unwrap();

    let commit_sha = "a".repeat(40);
    let scan_input = ScanInput {
        source_dir: repo.clone(),
        commit_sha: Some(commit_sha.clone()),
        file_count: 3,
        total_size: 512,
    };

    // Execute TWO consecutive live scans.
    let mut run_fps: Vec<Vec<String>> = Vec::new();
    let mut last_audit = None;
    let mut last_report = None;
    let mut last_findings = Vec::new();

    for run_idx in 1..=2 {
        let gl_out = run_real_gitleaks(&repo, &tmp.join(format!("gl-{run_idx}.json")));
        let gl_res = GitleaksAdapter.parse_output(&scan_input, &gl_out);
        let osv_out = run_real_osv(&lockfile);
        let osv_res = OsvAdapter.parse_output(&scan_input, &osv_out);

        assert!(
            gl_res.outcome.is_success(),
            "gitleaks run {run_idx} failed: {:?}",
            gl_res.outcome
        );
        assert!(
            osv_res.outcome.is_success(),
            "osv-scanner run {run_idx} failed: {:?}",
            osv_res.outcome
        );

        let mut all_findings = Vec::new();
        all_findings.extend(gl_res.findings.clone());
        all_findings.extend(osv_res.findings.clone());
        assert!(
            !gl_res.findings.is_empty(),
            "real gitleaks must detect planted PAT"
        );
        assert!(
            !osv_res.findings.is_empty(),
            "real osv-scanner must detect lodash@4.17.15 CVEs"
        );

        let results = vec![gl_res, osv_res];
        let audit = canonical_audit(&CanonicalAuditRequest {
            scan_id: "phase8-job-1",
            repository_url: "https://github.com/example/vuln-fixture",
            repo_branch: "main",
            repo_owner: "example",
            repo_name: "vuln-fixture",
            snapshot_commit: Some(commit_sha.as_str()),
            snapshot_file_count: 3,
            snapshot_total_size: 512,
            results: &results,
            findings: &all_findings,
            security_score: None,
        })
        .expect("canonical audit build");

        let report = build_report(
            &audit,
            &ExecutionIdentity {
                execution_id: format!("phase8-exec-{run_idx}"),
                attempt_number: run_idx,
            },
        )
        .expect("report build");

        let mut fps: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
        fps.sort();
        run_fps.push(fps);
        last_audit = Some(audit);
        last_report = Some(report);
        last_findings = all_findings;
    }

    // Cleanup temp repo right away.
    let _ = std::fs::remove_dir_all(&tmp);

    // 1. Fingerprint stability across two consecutive live runs!
    assert_eq!(
        run_fps[0], run_fps[1],
        "deterministic fingerprints must be identical across two consecutive runs"
    );

    let audit = last_audit.unwrap();
    let report = last_report.unwrap();

    // Print verifiable live summary
    println!(
        "LIVE ZERO-LLM SCAN OK: findings={} (gitleaks={}, osv={}) fingerprints_stable=true unique_ids={}",
        report.findings.len(),
        report.findings.iter().filter(|f| f.provenance.scanner == "gitleaks").count(),
        report.findings.iter().filter(|f| f.provenance.scanner == "osv").count(),
        run_fps[0].len()
    );

    // 2. Verify valid SARIF 2.1.0 and zero raw secret leakage!
    let sarif_str = ReportGenerator::render_sarif(&report).expect("SARIF render");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("SARIF parse");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().unwrap().len(),
        report.findings.len()
    );
    assert!(
        !sarif_str.contains(PLANTED_PAT),
        "raw secret leaked into SARIF output!"
    );

    // 3. Verify real attack graph links findings deterministically.
    let graph = build_attack_graph(&report.findings, None);
    assert!(graph.nodes.len() > report.findings.len());
    assert!(!graph.edges.is_empty());
    println!(
        "ATTACK GRAPH OK: nodes={} edges={} chains={}",
        graph.nodes.len(),
        graph.edges.len(),
        graph.chains.len()
    );

    // 4. Persist into fresh PostgreSQL 16 and verify rows + zero AI narratives!
    sqlx::query("INSERT INTO users (id, username, email, password_hash, is_active, credit_balance, created_at) VALUES ('p8-u1','p8user','p8@example.test','hash',true,0.0,NOW())")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO audit_jobs (id, user_id, repo_url, repo_branch, status, cancel_requested, legal_hold, created_at) VALUES ('phase8-job-1','p8-u1','https://github.com/example/vuln-fixture','main','running',false,false,NOW())")
        .execute(&pool)
        .await
        .unwrap();
    let lease = begin_execution(&pool, "phase8-job-1").await.unwrap();
    let canonical_json = serde_json::to_value(&audit).unwrap();
    let report_json = serde_json::to_value(&report).unwrap();
    let md = ReportGenerator::render_markdown(&report).unwrap();
    let html = ReportGenerator::render_html(&report).unwrap();
    let scanner_runs = vec![
        ScannerRunRecord {
            scanner: "gitleaks".into(),
            version: "8.18.4".into(),
            parser: "gitleaks-json-v1".into(),
            mode: "secret".into(),
            image: "native".into(),
            status: "success_findings".into(),
            finding_count: Some(
                report
                    .findings
                    .iter()
                    .filter(|f| f.provenance.scanner == "gitleaks")
                    .count() as i32,
            ),
            coverage_known: true,
            detail: None,
            limitations: Vec::new(),
        },
        ScannerRunRecord {
            scanner: "osv".into(),
            version: "2.7.0".into(),
            parser: "osv-json-v1".into(),
            mode: "dependency".into(),
            image: "native".into(),
            status: "success_findings".into(),
            finding_count: Some(
                report
                    .findings
                    .iter()
                    .filter(|f| f.provenance.scanner == "osv")
                    .count() as i32,
            ),
            coverage_known: true,
            detail: None,
            limitations: Vec::new(),
        },
    ];
    finalize_execution(
        &pool,
        &lease,
        &Finalization {
            findings: last_findings,
            scanner_runs,
            coverage_status: "partial".into(),
            coverage_complete: false,
            coverage_limitations: vec!["semgrep binary unavailable on local host".into()],
            summary: Some(serde_json::json!({ "finding_count": report.findings.len() })),
            canonical_json: Some(canonical_json),
            report_markdown: Some(md),
            report_json: Some(report_json),
            report_html: Some(html),
            security_score: None,
            job_status: "partial".into(),
            failure_reason: None,
        },
    )
    .await
    .unwrap();

    let finding_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM findings WHERE job_id='phase8-job-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        finding_count >= 2,
        "expected >= 2 persisted findings, got {finding_count}"
    );

    let leaked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM findings WHERE job_id='phase8-job-1' AND (evidence LIKE $1 OR description LIKE $1)",
    )
    .bind(format!("%{PLANTED_PAT}%"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0, "raw secret leaked into PostgreSQL findings!");

    let ai_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ai_narratives")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ai_rows, 0, "zero-LLM scan must persist zero AI narratives");
    println!(
        "POSTGRES PERSIST OK: finding_count={finding_count} leaked_raw_secrets=0 ai_narratives=0"
    );
}

#[test]
fn adversarial_symlink_to_etc_passwd_is_rejected_by_extract_tarball() {
    let mut tar_buf = Vec::new();
    // '2' is TAR symlink typeflag.
    tar_buf.extend_from_slice(&tar_header(
        "repo-abc/evil_passwd_link",
        b'2',
        0,
        Some("/etc/passwd"),
    ));
    // Two zero-filled EOF blocks.
    tar_buf.extend_from_slice(&[0u8; 1024]);

    let mut gz_buf = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut gz_buf, Compression::default());
        enc.write_all(&tar_buf).unwrap();
        enc.finish().unwrap();
    }

    let dest = std::env::temp_dir().join(format!("fc-phase8-sym-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dest).unwrap();
    let res = extract_tarball(&gz_buf, &dest);
    let _ = std::fs::remove_dir_all(&dest);
    assert!(
        res.is_err(),
        "symlink archive entry pointing to /etc/passwd MUST be rejected"
    );
    println!("SYMLINK REJECTION OK: {:?}", res.err().unwrap());
}

#[test]
fn adversarial_ssrf_targets_and_subprocess_env_isolation() {
    for bad_ip in [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "::1",
        "fe80::1",
    ] {
        let ip: IpAddr = bad_ip.parse().unwrap();
        assert!(
            matches!(evaluate_ip(ip), EgressDecision::Block(_)),
            "must block {bad_ip}"
        );
    }
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/api/v1/health",
        "https://169.254.169.254/org/repo",
        "https://127.0.0.1/org/repo",
        "https://[::1]/org/repo",
    ] {
        assert!(
            normalize_repository_url(bad_url).is_err(),
            "must reject {bad_url}"
        );
    }

    // Prove env_clear() strips ambient host variables from a scanner-style
    // subprocess without mutating this process's environment (which would race
    // parallel sqlx::test database setup).
    let out = Command::new("/usr/bin/env")
        .env_clear()
        .env("FIRECROW_PROBE", "visible")
        .output()
        .expect("env probe");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FIRECROW_PROBE=visible"));
    assert!(
        !stdout.lines().any(|line| line.starts_with("DATABASE_URL=")),
        "host DATABASE_URL leaked into env-cleared subprocess!"
    );
    assert!(
        !stdout.lines().any(|line| line.starts_with("SECRET_KEY=")),
        "host SECRET_KEY leaked into env-cleared subprocess!"
    );
    println!("SSRF & ENV ISOLATION OK");
}

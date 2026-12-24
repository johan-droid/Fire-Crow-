use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_firecrow")
}

#[test]
fn cli_scan_vulnerable_fixture_sarif_exits_nonzero() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../backend/test-fixtures/semgrep/vulnerable");
    let out = Command::new(cli_bin())
        .args([
            "scan",
            fixture.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .output()
        .expect("firecrow CLI must run");

    assert!(
        !out.status.success(),
        "expected non-zero exit code on vulnerable fixture; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert!(
        results.len() >= 10,
        "expected >= 10 findings on vuln.py, got {}",
        results.len()
    );
    let rules: Vec<&str> = results
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    assert!(
        rules.contains(&"firecrow.python.sql-injection"),
        "missing SQLi detection; got rules: {rules:?}"
    );
    assert!(
        rules.contains(&"firecrow.python.command-injection"),
        "missing command injection detection; got rules: {rules:?}"
    );
}

#[test]
fn cli_scan_writes_deterministic_cyclonedx_sbom() {
    let dir = std::env::temp_dir().join(format!(
        "fc-cli-sbom-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"cli-sbom","dependencies":{"lodash":"^4.17.21"},"devDependencies":{"jest":"^29.0.0"}}"#,
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        "[scanners]\nbuiltin_sast = false\ngitleaks = false\nsemgrep = false\nosv = false\ncicd = false\n",
    )
    .unwrap();
    let sbom = dir.join("out").join("sbom.cdx.json");
    let out = Command::new(cli_bin())
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--format",
            "json",
            "--sbom",
            sbom.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sbom scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bom: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sbom).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.5");
    let names: Vec<&str> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(names.contains(&"lodash"));
    assert!(names.contains(&"jest"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_init_and_baseline_diff_workflow() {
    let dir = std::env::temp_dir().join(format!("fc-cli-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. `firecrow init` writes valid .firecrow.toml
    let init_out = Command::new(cli_bin())
        .current_dir(&dir)
        .arg("init")
        .output()
        .unwrap();
    assert!(init_out.status.success(), "firecrow init must succeed");
    assert!(dir.join(".firecrow.toml").is_file());

    // Disable external tools for deterministic offline CLI test
    let policy_path = dir.join("test.toml");
    std::fs::write(
        &policy_path,
        "fail_on = \"high\"\n[scanners]\nbuiltin_sast = true\ngitleaks = false\nsemgrep = false\nosv = false\n",
    )
    .unwrap();

    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("app.py"), "eval(x)\n").unwrap();

    // 2. Write baseline from initial scan
    let baseline = dir.join("baseline.json");
    let w = Command::new(cli_bin())
        .args([
            "scan",
            repo.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--format",
            "json",
            "--write-baseline",
            baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!w.status.success(), "initial unbaselined scan must fail");
    assert!(baseline.is_file());

    // 3. Re-scan unchanged repo against baseline -> exit 0, baseline_count=1
    let pass = Command::new(cli_bin())
        .args([
            "scan",
            repo.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--format",
            "json",
            "--baseline",
            baseline.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    assert!(
        pass.status.success(),
        "baselined unchanged repo must pass; stderr={}",
        String::from_utf8_lossy(&pass.stderr)
    );
    let pass_json: serde_json::Value = serde_json::from_slice(&pass.stdout).unwrap();
    assert_eq!(pass_json["baseline_count"], 1);
    assert_eq!(pass_json["findings"].as_array().unwrap().len(), 0);

    // 4. Inject a NEW high-severity vulnerability -> exit 1, 1 new finding, baseline_count=1
    std::fs::write(
        repo.join("app.py"),
        "eval(x)\nimport pickle\npickle.loads(data)\n",
    )
    .unwrap();
    let fail = Command::new(cli_bin())
        .args([
            "scan",
            repo.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--baseline",
            baseline.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    assert!(
        !fail.status.success(),
        "newly injected finding must fail CI"
    );
    let fail_sarif: serde_json::Value = serde_json::from_slice(&fail.stdout).unwrap();
    assert_eq!(fail_sarif["version"], "2.1.0");
    assert_eq!(
        fail_sarif["runs"][0]["results"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        fail_sarif["runs"][0]["results"][0]["ruleId"],
        "firecrow.python.unsafe-pickle"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn fix_scratch(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "fail_on = \"high\"\n[scanners]\nbuiltin_sast = true\ngitleaks = false\nsemgrep = false\nosv = false\ncicd = false\n",
    )
    .unwrap();
    dir
}

#[test]
fn cli_fix_dry_run_reports_proposals_without_modifying() {
    let dir = fix_scratch("fc-cli-fix-dry");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let original = "import yaml\ncfg = yaml.load(data)\n";
    std::fs::write(repo.join("app.py"), original).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "fix",
            repo.to_str().unwrap(),
            "--dry-run",
            "--format",
            "json",
            "--policy",
            dir.join("policy.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dry-run must exit 0; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(
        json["proposals"][0]["rule_id"],
        "firecrow.python.unsafe-yaml"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("app.py")).unwrap(),
        original
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_fix_apply_writes_and_verifies() {
    let dir = fix_scratch("fc-cli-fix-apply");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("app.py"),
        "import hashlib, yaml\ncfg = yaml.load(data)\ndigest = hashlib.md5(data)\n",
    )
    .unwrap();

    let out = Command::new(cli_bin())
        .args([
            "fix",
            repo.to_str().unwrap(),
            "--apply",
            "--format",
            "json",
            "--policy",
            dir.join("policy.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verified apply must exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["verified"], true);
    assert_eq!(json["rolled_back"], false);
    assert_eq!(json["applied_count"], 2);
    let updated = std::fs::read_to_string(repo.join("app.py")).unwrap();
    assert!(updated.contains("yaml.safe_load(data)"));
    assert!(updated.contains("hashlib.sha256(data)"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_fix_apply_rolls_back_and_exits_nonzero_when_unresolved() {
    let dir = fix_scratch("fc-cli-fix-rollback");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let original = "import hashlib\nx = hashlib.md5(a) + hashlib.sha1(b)\n";
    std::fs::write(repo.join("app.py"), original).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "fix",
            repo.to_str().unwrap(),
            "--apply",
            "--format",
            "json",
            "--policy",
            dir.join("policy.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "unverified apply must exit 1; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["verified"], false);
    assert_eq!(json["rolled_back"], true);
    assert_eq!(
        std::fs::read_to_string(repo.join("app.py")).unwrap(),
        original
    );

    let _ = std::fs::remove_dir_all(&dir);
}

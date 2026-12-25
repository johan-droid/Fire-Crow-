use chrono::NaiveDate;
use firecrow_core::{render_sarif, scan_directory, BaselineFile, Policy, ScanOptions, Severity};
use std::path::PathBuf;

#[test]
fn policy_rejects_suppression_without_reason_or_valid_expiry() {
    let missing_reason = r#"
[[suppressions]]
fingerprint = "fc-fp-v1:abc"
reason = ""
expires_on = "2027-01-01"
"#;
    assert!(Policy::parse_toml(missing_reason).is_err());

    let bad_date = r#"
[[suppressions]]
fingerprint = "fc-fp-v1:abc"
reason = "temporary"
expires_on = "01/01/2027"
"#;
    assert!(Policy::parse_toml(bad_date).is_err());
}

#[test]
fn expired_suppression_warns_and_keeps_finding_active() {
    let dir = std::env::temp_dir().join(format!("fc-core-exp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.py"), "eval(user_input)\n").unwrap();

    let base_policy =
        Policy::parse_toml("[scanners]\ngitleaks = false\nosv = false\nsemgrep = false\n").unwrap();
    let first = scan_directory(&dir, &base_policy, &ScanOptions::default());
    assert!(!first.report.findings.is_empty());
    let fp = first.report.findings[0].fingerprint.clone();

    // Active (future) suppression hides the finding cleanly.
    let active_toml = format!(
        r#"
fail_on = "high"
[scanners]
gitleaks = false
osv = false
semgrep = false
[[suppressions]]
fingerprint = "{fp}"
reason = "tracked in SEC-123"
expires_on = "2099-12-31"
"#
    );
    let active_policy = Policy::parse_toml(&active_toml).unwrap();
    let res_active = scan_directory(&dir, &active_policy, &ScanOptions::default());
    assert_eq!(res_active.report.suppressed_count, 1);
    assert!(res_active.report.findings.is_empty());
    assert!(!res_active.breached);

    // Expired suppression MUST emit warning and keep finding active.
    let expired_toml = format!(
        r#"
fail_on = "high"
[[suppressions]]
fingerprint = "{fp}"
reason = "old exception"
expires_on = "2020-01-01"
"#
    );
    let expired_policy = Policy::parse_toml(&expired_toml).unwrap();
    let today = NaiveDate::from_ymd_opt(2026, 12, 24).unwrap();
    let eval = expired_policy.evaluate(first.report.findings, today, Some(Severity::High));
    assert!(!eval.warnings.is_empty(), "expired suppression must warn");
    assert_eq!(
        eval.active_findings.len(),
        1,
        "expired finding must remain active"
    );
    assert!(eval.breached);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_diff_suppresses_existing_and_fails_only_on_new_findings() {
    let dir = std::env::temp_dir().join(format!("fc-core-base-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.py"), "eval(user_input)\n").unwrap();

    let policy = Policy::parse_toml(
        "fail_on = \"high\"\n[scanners]\ngitleaks = false\nosv = false\nsemgrep = false\n",
    )
    .unwrap();
    let base_exec = scan_directory(&dir, &policy, &ScanOptions::default());
    assert!(base_exec.breached);

    let baseline_file = dir.join("baseline.json");
    BaselineFile::from_findings(&base_exec.all_active_findings)
        .write_to_path(&baseline_file)
        .unwrap();
    let baseline = firecrow_core::load_baseline_fingerprints(&baseline_file).unwrap();

    // Rescan unchanged repo against baseline -> PASS, baseline_count >= 1
    let clean_diff = scan_directory(
        &dir,
        &policy,
        &ScanOptions {
            baseline: Some(baseline.clone()),
            fail_on_override: Some(Severity::High),
            changed_files: None,
        },
    );
    assert!(!clean_diff.breached);
    assert!(clean_diff.report.findings.is_empty());
    assert_eq!(clean_diff.report.baseline_count, 1);

    // Inject a NEW high-severity finding -> FAIL only on the new one!
    std::fs::write(
        dir.join("app.py"),
        "eval(user_input)\nimport pickle\npickle.loads(blob)\n",
    )
    .unwrap();
    let new_diff = scan_directory(
        &dir,
        &policy,
        &ScanOptions {
            baseline: Some(baseline),
            fail_on_override: Some(Severity::High),
            changed_files: None,
        },
    );
    assert!(new_diff.breached);
    assert_eq!(new_diff.report.baseline_count, 1);
    assert_eq!(new_diff.report.findings.len(), 1);
    assert_eq!(
        new_diff.report.findings[0].rule_id,
        "firecrow.python.unsafe-pickle"
    );

    let sarif_str = render_sarif(&new_diff.report).unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = PathBuf::new();
}

#[test]
fn builtin_sast_avoids_orm_exec_and_property_name_false_positives() {
    let dir = std::env::temp_dir().join(format!("fc-core-sast-fp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.py"),
        "session.exec(select(User))\nif errors.password = 'Please enter your password.':\n    pass\npassword = '{{ password }}'\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("mail.tsx"),
        "export default function Mail({ password = \"{{ password }}\" }): string {\n  if (!pw) { errors.registerPassword = 'Password is required.'; }\n  return password;\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("env.py"),
        "DB_PASSWORD = \"prod-db-password-9f2c1a\"\n",
    )
    .unwrap();

    let policy =
        Policy::parse_toml("[scanners]\ngitleaks = false\nosv = false\nsemgrep = false\n").unwrap();
    let exec = scan_directory(&dir, &policy, &ScanOptions::default());
    let rules: Vec<&str> = exec
        .report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(
        !rules.contains(&"firecrow.python.code-injection"),
        "ORM session.exec() must not be flagged as dynamic code execution: {rules:?}"
    );
    assert_eq!(
        rules
            .iter()
            .filter(|r| **r == "firecrow.secret.hardcoded-credential")
            .count(),
        1,
        "only the real DB_PASSWORD assignment should be flagged: {rules:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn starter_toml_parses_and_validates() {
    let p =
        Policy::parse_toml(Policy::starter_toml()).expect("starter .firecrow.toml must be valid");
    assert_eq!(p.fail_on.as_deref(), Some("high"));
    assert!(p.is_excluded("node_modules/pkg/index.js"));
    assert!(!p.is_excluded("src/main.rs"));
}

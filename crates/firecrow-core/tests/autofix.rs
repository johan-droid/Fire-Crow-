use firecrow_core::{apply_verified_fixes, Policy, ScannerToggles};
use std::path::PathBuf;

fn builtin_only_policy() -> Policy {
    Policy {
        scanners: ScannerToggles {
            builtin_sast: true,
            gitleaks: false,
            semgrep: false,
            osv: false,
            cicd: false,
        },
        ..Policy::default()
    }
}

fn scratch_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid_like()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{}", std::process::id(), nanos)
}

#[test]
fn dry_run_proposes_without_modifying_files() {
    let dir = scratch_dir("fc-fix-dry");
    let file = dir.join("app.py");
    std::fs::write(&file, "import yaml\ncfg = yaml.load(data)\n").unwrap();

    let result = apply_verified_fixes(&dir, &builtin_only_policy(), false).unwrap();
    assert!(result.dry_run);
    assert_eq!(result.proposals.len(), 1);
    assert!(result.proposals[0].before.contains("yaml.load("));
    assert!(result.proposals[0].after.contains("yaml.safe_load("));
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "import yaml\ncfg = yaml.load(data)\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn apply_fixes_python_rules_and_verifies_resolution() {
    let dir = scratch_dir("fc-fix-apply");
    let file = dir.join("app.py");
    std::fs::write(
        &file,
        "import hashlib, yaml\ncfg = yaml.load(data)\ndigest = hashlib.md5(data)\nother = hashlib.sha1(data)\n",
    )
    .unwrap();

    let result = apply_verified_fixes(&dir, &builtin_only_policy(), true).unwrap();
    assert!(!result.dry_run);
    assert!(result.verified, "message: {}", result.message);
    assert!(!result.rolled_back);
    assert_eq!(result.applied_count, 3);
    assert_eq!(result.unresolved.len(), 0);
    assert_eq!(result.regressions.len(), 0);
    let updated = std::fs::read_to_string(&file).unwrap();
    assert!(updated.contains("yaml.safe_load(data)"));
    assert!(updated.contains("hashlib.sha256(data)"));
    assert!(!updated.contains("md5("));
    assert!(!updated.contains("sha1("));

    let rescan = firecrow_core::scan_directory(
        &dir,
        &builtin_only_policy(),
        &firecrow_core::ScanOptions::default(),
    );
    assert!(rescan.report.findings.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_verification_rolls_back_the_file() {
    let dir = scratch_dir("fc-fix-rollback");
    let file = dir.join("app.py");
    let original = "import hashlib\nx = hashlib.md5(a) + hashlib.sha1(b)\n";
    std::fs::write(&file, original).unwrap();

    let result = apply_verified_fixes(&dir, &builtin_only_policy(), true).unwrap();
    assert!(!result.verified);
    assert!(result.rolled_back);
    assert!(!result.unresolved.is_empty());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn safe_loader_call_is_not_rewritten() {
    let dir = scratch_dir("fc-fix-safe");
    let file = dir.join("app.py");
    let original = "import yaml\ncfg = yaml.load(data, Loader=yaml.SafeLoader)\n";
    std::fs::write(&file, original).unwrap();

    let result = apply_verified_fixes(&dir, &builtin_only_policy(), false).unwrap();
    assert!(result.proposals.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

//! Standalone `firecrow` developer & CI CLI.
//!
//! Commands:
//!   firecrow scan <path> [--format sarif|json|markdown|table]
//!                        [--fail-on critical|high|medium|low]
//!                        [--baseline <file>] [--write-baseline <file>]
//!                        [--diff-base <git-ref>] [--policy <file>]
//!   firecrow fix <path> [--dry-run|--apply] [--format table|json] [--policy <file>]
//!   firecrow init [--force]

use firecrow_core::{
    apply_verified_fixes, generate_cyclonedx_for_repo, load_baseline_fingerprints, render_json,
    render_markdown, render_sarif, render_table, scan_directory, BaselineFile, Policy, ScanOptions,
    Severity,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn print_usage() {
    eprintln!(
        "Usage:
  firecrow scan <path> [--format sarif|json|markdown|table]
                       [--fail-on critical|high|medium|low]
                       [--baseline <file>] [--write-baseline <file>]
                       [--diff-base <git-ref>] [--policy <file>]
                       [--sbom <cyclonedx.json>]
  firecrow fix <path> [--dry-run|--apply] [--format table|json]
                       [--policy <file>]
  firecrow init [--force]"
    );
}

fn load_policy(root: &Path, policy_path: Option<&Path>) -> Result<Policy, String> {
    if let Some(ppath) = policy_path {
        return Policy::load_from_path(ppath).map_err(|e| e.to_string());
    }
    let local = root.join(".firecrow.toml");
    let cwd_cfg = Path::new(".firecrow.toml");
    if local.is_file() {
        Policy::load_from_path(&local).map_err(|e| e.to_string())
    } else if cwd_cfg.is_file() {
        Policy::load_from_path(cwd_cfg).map_err(|e| e.to_string())
    } else {
        Ok(Policy::default())
    }
}

fn cmd_fix(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    let mut target: Option<PathBuf> = None;
    let mut apply = false;
    let mut explicit_dry_run = false;
    let mut format = "table".to_string();
    let mut policy_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--apply" => apply = true,
            "--dry-run" => explicit_dry_run = true,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --format requires a value");
                    return ExitCode::from(2);
                };
                format = val.to_ascii_lowercase();
            }
            "--policy" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --policy requires a path");
                    return ExitCode::from(2);
                };
                policy_path = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            pos => target = Some(PathBuf::from(pos)),
        }
        i += 1;
    }
    if apply && explicit_dry_run {
        eprintln!("error: --apply and --dry-run are mutually exclusive");
        return ExitCode::from(2);
    }
    let Some(root) = target else {
        eprintln!("error: missing fix <path>");
        print_usage();
        return ExitCode::from(2);
    };
    if !root.exists() {
        eprintln!("error: fix path '{}' does not exist", root.display());
        return ExitCode::from(2);
    }
    let policy = match load_policy(&root, policy_path.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match apply_verified_fixes(&root, &policy, apply) {
        Ok(result) => result,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match format.as_str() {
        "json" => match serde_json::to_string_pretty(&result) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("error: failed rendering fix result: {e}");
                return ExitCode::from(2);
            }
        },
        "table" | "markdown" | "md" => {
            if result.proposals.is_empty() {
                println!("No deterministic fixes available.");
            }
            for proposal in &result.proposals {
                println!(
                    "{}:{} [{}] {} -> {}",
                    proposal.file_path,
                    proposal.line_number,
                    proposal.rule_id,
                    proposal.before.trim_end(),
                    proposal.after.trim_end()
                );
            }
            println!("{}", result.message);
            if result.verified && !result.dry_run {
                println!(
                    "Verified: {} fix(es) resolved with no regressions.",
                    result.applied_count
                );
            }
        }
        other => {
            eprintln!("error: unsupported format '{other}' (expected table|json)");
            return ExitCode::from(2);
        }
    }
    if apply && !result.verified {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn git_changed_files(root: &Path, diff_base: &str) -> Result<BTreeSet<String>, String> {
    let range = format!("{diff_base}...HEAD");
    let scratch = std::env::temp_dir().join(format!("firecrow-git-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&scratch);
    let out = Command::new("git")
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &scratch)
        .env("TMPDIR", &scratch)
        .env("LC_ALL", "C.UTF-8")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.symlinks=false",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "submodule.recurse=false",
        ])
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", &range])
        .output();
    let _ = std::fs::remove_dir_all(&scratch);
    let out = out.map_err(|e| format!("failed invoking git diff: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff --name-only {range} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect())
}

fn cmd_init(args: &[String]) -> ExitCode {
    let force = args.iter().any(|a| a == "--force");
    let path = Path::new(".firecrow.toml");
    if path.exists() && !force {
        eprintln!("error: .firecrow.toml already exists (pass --force to overwrite)");
        return ExitCode::from(2);
    }
    match std::fs::write(path, Policy::starter_toml()) {
        Ok(()) => {
            println!("Created .firecrow.toml");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: failed writing .firecrow.toml: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_scan(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    let mut target: Option<PathBuf> = None;
    let mut format = "table".to_string();
    let mut fail_on: Option<Severity> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut write_baseline_path: Option<PathBuf> = None;
    let mut diff_base: Option<String> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut sbom_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --format requires a value");
                    return ExitCode::from(2);
                };
                format = val.to_ascii_lowercase();
            }
            "--fail-on" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --fail-on requires a value");
                    return ExitCode::from(2);
                };
                let Some(sev) = Severity::parse(val) else {
                    eprintln!("error: invalid --fail-on value '{val}' (expected critical|high|medium|low)");
                    return ExitCode::from(2);
                };
                fail_on = Some(sev);
            }
            "--baseline" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --baseline requires a path");
                    return ExitCode::from(2);
                };
                baseline_path = Some(PathBuf::from(val));
            }
            "--write-baseline" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --write-baseline requires a path");
                    return ExitCode::from(2);
                };
                write_baseline_path = Some(PathBuf::from(val));
            }
            "--diff-base" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --diff-base requires a git ref");
                    return ExitCode::from(2);
                };
                diff_base = Some(val.clone());
            }
            "--policy" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --policy requires a path");
                    return ExitCode::from(2);
                };
                policy_path = Some(PathBuf::from(val));
            }
            "--sbom" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --sbom requires an output path");
                    return ExitCode::from(2);
                };
                sbom_path = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            pos => {
                target = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let Some(root) = target else {
        eprintln!("error: missing scan <path>");
        print_usage();
        return ExitCode::from(2);
    };
    if !root.exists() {
        eprintln!("error: scan path '{}' does not exist", root.display());
        return ExitCode::from(2);
    }

    let policy = match load_policy(&root, policy_path.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let baseline = match baseline_path {
        Some(ref bpath) => match load_baseline_fingerprints(bpath) {
            Ok(fps) => Some(fps),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let changed_files = match diff_base {
        Some(ref git_ref) => match git_changed_files(&root, git_ref) {
            Ok(set) => Some(set),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let execution = scan_directory(
        &root,
        &policy,
        &ScanOptions {
            baseline,
            fail_on_override: fail_on,
            changed_files,
        },
    );

    if let Some(ref wb) = write_baseline_path {
        let bf = BaselineFile::from_findings(&execution.all_active_findings);
        if let Err(e) = bf.write_to_path(wb) {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
        eprintln!(
            "Wrote baseline with {} fingerprint(s) to {}",
            bf.fingerprints.len(),
            wb.display()
        );
    }

    if let Some(ref sb) = sbom_path {
        match generate_cyclonedx_for_repo(&root) {
            Ok(json) => {
                if let Some(parent) = sb.parent().filter(|p| !p.as_os_str().is_empty()) {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!("error: failed creating SBOM directory: {e}");
                        return ExitCode::from(2);
                    }
                }
                if let Err(e) = std::fs::write(sb, json) {
                    eprintln!("error: failed writing SBOM to {}: {e}", sb.display());
                    return ExitCode::from(2);
                }
                eprintln!("Wrote CycloneDX 1.5 SBOM to {}", sb.display());
            }
            Err(e) => {
                eprintln!("error: failed generating SBOM: {e}");
                return ExitCode::from(2);
            }
        }
    }

    for w in &execution.report.warnings {
        eprintln!("warning: {w}");
    }

    let rendered = match format.as_str() {
        "sarif" => render_sarif(&execution.report).map_err(|e| e.to_string()),
        "json" => render_json(&execution.report).map_err(|e| e.to_string()),
        "markdown" | "md" => Ok(render_markdown(&execution.report)),
        "table" => Ok(render_table(&execution.report)),
        other => Err(format!(
            "unsupported format '{other}' (expected sarif|json|markdown|table)"
        )),
    };

    match rendered {
        Ok(text) => println!("{text}"),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    }

    if execution.breached {
        eprintln!(
            "policy failure: {} new/active finding(s) breached threshold (suppressed={}, baseline={})",
            execution.breach_count,
            execution.report.suppressed_count,
            execution.report.baseline_count
        );
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("scan") => cmd_scan(&args[1..]),
        Some("fix") => cmd_fix(&args[1..]),
        Some("init") => cmd_init(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

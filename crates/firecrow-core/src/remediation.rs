//! Deterministic, prioritized remediation planner for core findings.

use crate::types::{Finding, RemediationAction};

pub fn build_remediation_plan(findings: &[Finding]) -> Vec<RemediationAction> {
    let mut actions: Vec<RemediationAction> = findings.iter().map(action_for).collect();
    actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    actions
}

fn action_for(f: &Finding) -> RemediationAction {
    let priority = match f.severity.rank() {
        4 => 10,
        3 => 20,
        2 => 30,
        1 => 40,
        _ => 50,
    };

    if f.scanner == "osv" {
        let pkg = f
            .metadata
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or("dependency");
        let fixed = f
            .metadata
            .get("fixed_version")
            .and_then(|v| v.as_str())
            .map(String::from);
        let summary = match fixed {
            Some(ref ver) => format!("Upgrade `{pkg}` to `{ver}` or newer."),
            None => format!("Evaluate upstream advisory and mitigation for `{pkg}`."),
        };
        return RemediationAction {
            priority,
            fingerprint: f.fingerprint.clone(),
            severity: f.severity.as_str().into(),
            category: "dependency".into(),
            title: f.title.clone(),
            file_path: f.file_path.clone(),
            line_number: f.line_number,
            summary,
            steps: vec![
                f.remediation.clone().unwrap_or_else(|| {
                    format!("Update `{pkg}` in `{}` to a patched version.", f.file_path)
                }),
                "Regenerate lockfile and re-run `firecrow scan` to confirm remediation.".into(),
            ],
            fixed_version: fixed,
        };
    }

    if f.scanner == "gitleaks" || f.cwe_id.as_deref() == Some("CWE-798") {
        return RemediationAction {
            priority,
            fingerprint: f.fingerprint.clone(),
            severity: f.severity.as_str().into(),
            category: "secret".into(),
            title: f.title.clone(),
            file_path: f.file_path.clone(),
            line_number: f.line_number,
            summary: format!(
                "Rotate exposed credential detected in `{}:{}`.",
                f.file_path, f.line_number
            ),
            steps: vec![
                "Revoke and rotate the exposed secret at the issuing provider immediately.".into(),
                "Move the credential to runtime environment configuration or a secret manager."
                    .into(),
                "Rewrite git history if committed to a shared branch.".into(),
            ],
            fixed_version: None,
        };
    }

    RemediationAction {
        priority,
        fingerprint: f.fingerprint.clone(),
        severity: f.severity.as_str().into(),
        category: "sast".into(),
        title: f.title.clone(),
        file_path: f.file_path.clone(),
        line_number: f.line_number,
        summary: f.remediation.clone().unwrap_or_else(|| {
            format!(
                "Remediate {} in `{}:{}`.",
                f.rule_id, f.file_path, f.line_number
            )
        }),
        steps: vec![
            f.remediation.clone().unwrap_or_else(|| {
                "Review the flagged code path and apply a safe API or input validation.".into()
            }),
            "Add a regression test covering the unsafe input.".into(),
        ],
        fixed_version: None,
    }
}

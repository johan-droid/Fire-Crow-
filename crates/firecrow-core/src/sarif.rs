//! Deterministic report exporters: SARIF 2.1.0, JSON, Markdown, and terminal table.

use crate::types::ScanReport;
use serde_json::json;
use std::collections::BTreeMap;

pub fn render_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut rules: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        rules.entry(f.rule_id.clone()).or_insert_with(|| {
            let mut tags = vec!["security".to_string(), f.scanner.clone()];
            if let Some(ref cwe) = f.cwe_id {
                tags.push(cwe.clone());
            }
            json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "defaultConfiguration": { "level": f.severity.sarif_level() },
                "properties": { "tags": tags },
            })
        });

        let mut props = serde_json::Map::new();
        props.insert("scanner".into(), json!(f.scanner));
        props.insert("severity".into(), json!(f.severity.as_str()));
        props.insert("confidence".into(), json!(f.confidence.as_str()));
        if let Some(ref cwe) = f.cwe_id {
            props.insert("cwe".into(), json!(cwe));
        }

        results.push(json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": { "text": f.title },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file_path },
                    "region": {
                        "startLine": f.line_number.max(1),
                        "snippet": { "text": f.evidence }
                    }
                }
            }],
            "partialFingerprints": {
                "firecrow/v1": f.fingerprint,
                "canonical/v1": f.fingerprint
            },
            "properties": props
        }));
    }

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Firecrow",
                    "version": report.tool_version,
                    "informationUri": "https://github.com/johan-droid/Fire-Crow-",
                    "rules": rules.into_values().collect::<Vec<_>>()
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&doc)
}

pub fn render_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

fn escape_md_cell(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '\r' | '`' => {}
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

pub fn render_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("# Firecrow Security Scan Report\n\n");
    out.push_str(&format!(
        "- **Target:** `{}`\n",
        escape_md_cell(&report.target)
    ));
    out.push_str(&format!(
        "- **Findings (new/active):** {}\n",
        report.findings.len()
    ));
    out.push_str(&format!("- **Suppressed:** {}\n", report.suppressed_count));
    out.push_str(&format!("- **Baseline:** {}\n", report.baseline_count));
    out.push_str(&format!(
        "- **Coverage complete:** {}\n\n",
        report.coverage.complete
    ));

    if !report.warnings.is_empty() {
        out.push_str("## Warnings\n\n");
        for w in &report.warnings {
            out.push_str(&format!("- {w}\n"));
        }
        out.push('\n');
    }

    if report.findings.is_empty() {
        out.push_str("No active findings.\n");
        return out;
    }

    out.push_str("| Severity | Scanner | Rule | Location | CWE | Fingerprint |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for f in &report.findings {
        out.push_str(&format!(
            "| {} | {} | `{}` | `{}:{}` | {} | `{}` |\n",
            escape_md_cell(f.severity.as_str()),
            escape_md_cell(&f.scanner),
            escape_md_cell(&f.rule_id),
            escape_md_cell(&f.file_path),
            f.line_number,
            escape_md_cell(f.cwe_id.as_deref().unwrap_or("—")),
            escape_md_cell(&f.fingerprint[..f.fingerprint.len().min(22)]),
        ));
    }
    out
}

pub fn render_table(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Firecrow v{} | target={} | active={} | suppressed={} | baseline={}\n",
        report.tool_version,
        report.target,
        report.findings.len(),
        report.suppressed_count,
        report.baseline_count
    ));
    for w in &report.warnings {
        out.push_str(&format!("WARN: {w}\n"));
    }
    if report.findings.is_empty() {
        out.push_str("No active findings.\n");
        return out;
    }
    out.push_str(&format!(
        "{:<9} {:<13} {:<28} {:<36} {}\n",
        "SEVERITY", "SCANNER", "RULE", "LOCATION", "CWE"
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "{:<9} {:<13} {:<28} {:<36} {}\n",
            f.severity.as_str().to_uppercase(),
            f.scanner,
            f.rule_id,
            format!("{}:{}", f.file_path, f.line_number),
            f.cwe_id.as_deref().unwrap_or("-"),
        ));
    }
    out
}

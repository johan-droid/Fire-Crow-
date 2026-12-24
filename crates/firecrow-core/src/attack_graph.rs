//! Deterministic cross-scanner correlation & attack-path graph engine.

use crate::types::{
    AttackChain, AttackGraph, Finding, GraphEdge, GraphEdgeKind, GraphNode, GraphNodeKind,
};
use std::collections::{BTreeMap, BTreeSet};

pub fn build_attack_graph(findings: &[Finding]) -> AttackGraph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut push_edge = |from: String, to: String, kind: GraphEdgeKind, evidence: String| {
        let key = (from.clone(), to.clone(), format!("{kind:?}"));
        if seen_edges.insert(key) {
            edges.push(GraphEdge {
                from,
                to,
                kind,
                evidence,
            });
        }
    };

    let mut by_file: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    let mut by_cwe: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    let mut secrets: Vec<&Finding> = Vec::new();

    for f in findings {
        let fid = format!("finding:{}", f.fingerprint);
        nodes.entry(fid.clone()).or_insert_with(|| GraphNode {
            id: fid.clone(),
            kind: GraphNodeKind::Finding,
            label: f.title.clone(),
            severity: Some(f.severity.as_str().to_string()),
            file_path: Some(f.file_path.clone()),
            line_number: Some(f.line_number),
        });

        let file_id = format!("file:{}", f.file_path);
        nodes.entry(file_id.clone()).or_insert_with(|| GraphNode {
            id: file_id.clone(),
            kind: GraphNodeKind::File,
            label: f.file_path.clone(),
            severity: None,
            file_path: Some(f.file_path.clone()),
            line_number: None,
        });
        push_edge(
            file_id.clone(),
            fid.clone(),
            GraphEdgeKind::CoLocatedInFile,
            format!("{}:{}", f.file_path, f.line_number),
        );
        by_file.entry(f.file_path.clone()).or_default().push(f);

        if let Some(cwe) = f.cwe_id.as_deref() {
            let cid = format!("cwe:{cwe}");
            nodes.entry(cid.clone()).or_insert_with(|| GraphNode {
                id: cid.clone(),
                kind: GraphNodeKind::CweClass,
                label: cwe.to_string(),
                severity: None,
                file_path: None,
                line_number: None,
            });
            push_edge(
                fid.clone(),
                cid,
                GraphEdgeKind::SharesCweClass,
                format!("{} classified as {cwe}", f.rule_id),
            );
            by_cwe.entry(cwe.to_string()).or_default().push(f);
        }

        if f.scanner == "gitleaks" || f.cwe_id.as_deref() == Some("CWE-798") {
            let sid = format!("secret:{}", f.fingerprint);
            nodes.entry(sid.clone()).or_insert_with(|| GraphNode {
                id: sid.clone(),
                kind: GraphNodeKind::Secret,
                label: f.rule_id.clone(),
                severity: Some(f.severity.as_str().to_string()),
                file_path: Some(f.file_path.clone()),
                line_number: Some(f.line_number),
            });
            push_edge(
                sid,
                fid.clone(),
                GraphEdgeKind::ExposedSecretInConfig,
                format!("{}:{}", f.file_path, f.line_number),
            );
            secrets.push(f);
        }

        if let Some(pkg) = f.metadata.get("package").and_then(|v| v.as_str()) {
            let pid = format!("package:{pkg}");
            nodes.entry(pid.clone()).or_insert_with(|| GraphNode {
                id: pid.clone(),
                kind: GraphNodeKind::Package,
                label: pkg.to_string(),
                severity: Some(f.severity.as_str().to_string()),
                file_path: Some(f.file_path.clone()),
                line_number: Some(f.line_number),
            });
            let edge_kind = match f.metadata.get("direct").and_then(|v| v.as_bool()) {
                Some(true) => GraphEdgeKind::DependsOnDirect,
                _ => GraphEdgeKind::DependsOnTransitive,
            };
            push_edge(
                file_id,
                pid.clone(),
                edge_kind,
                format!("{} declares {pkg}", f.file_path),
            );
            push_edge(
                pid,
                fid,
                GraphEdgeKind::CoLocatedInFile,
                format!("advisory affects {pkg}"),
            );
        }
    }

    let mut chains = Vec::new();
    for (file, group) in &by_file {
        let scanners: BTreeSet<&str> = group.iter().map(|f| f.scanner.as_str()).collect();
        if group.len() >= 2 && scanners.len() >= 2 {
            chains.push(AttackChain {
                id: format!("chain:colocated:{file}"),
                kind: "co_located_multi_scanner".into(),
                severity: highest_severity(group).into(),
                node_ids: group
                    .iter()
                    .map(|f| format!("finding:{}", f.fingerprint))
                    .collect(),
                summary: format!(
                    "{} findings from {} scanners co-located in {file}",
                    group.len(),
                    scanners.len()
                ),
                evidence_refs: group
                    .iter()
                    .map(|f| {
                        format!(
                            "{}:{} [{} {}]",
                            f.file_path, f.line_number, f.scanner, f.rule_id
                        )
                    })
                    .collect(),
            });
        }
    }

    if secrets.len() >= 2 {
        chains.push(AttackChain {
            id: "chain:secrets:cluster".into(),
            kind: "exposed_secret_cluster".into(),
            severity: highest_severity(&secrets).into(),
            node_ids: secrets
                .iter()
                .map(|s| format!("secret:{}", s.fingerprint))
                .collect(),
            summary: format!("{} exposed secrets detected across target", secrets.len()),
            evidence_refs: secrets
                .iter()
                .map(|s| format!("{}:{} [{}]", s.file_path, s.line_number, s.rule_id))
                .collect(),
        });
    }

    for (cwe, group) in &by_cwe {
        if group.len() >= 2 {
            chains.push(AttackChain {
                id: format!("chain:cwe:{cwe}"),
                kind: "shared_cwe_cluster".into(),
                severity: highest_severity(group).into(),
                node_ids: group
                    .iter()
                    .map(|f| format!("finding:{}", f.fingerprint))
                    .collect(),
                summary: format!("{} findings share {cwe}", group.len()),
                evidence_refs: group
                    .iter()
                    .map(|f| format!("{}:{}", f.file_path, f.line_number))
                    .collect(),
            });
        }
    }

    AttackGraph {
        nodes: nodes.into_values().collect(),
        edges,
        chains,
    }
}

fn highest_severity(group: &[&Finding]) -> &'static str {
    group
        .iter()
        .map(|f| f.severity)
        .max_by_key(|s| s.rank())
        .map(|s| s.as_str())
        .unwrap_or("unknown")
}

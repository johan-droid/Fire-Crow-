//! Deterministic cross-scanner correlation & attack-path graph engine.
//!
//! Zero fabricated edges, zero LLM prose. Every node and edge originates
//! strictly from verified finding fields (file path, line, package, manifest,
//! CWE, secret rule) and optional read-only import inspection of `source_dir`.

use crate::schemas::canonical_audit::CanonicalAuditFinding;
use crate::services::evidence_normalizer::is_test_or_fixture_path;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeKind {
    EntryPoint,
    File,
    Package,
    Secret,
    Finding,
    CweClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: GraphNodeKind,
    pub label: String,
    pub severity: Option<String>,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphEdgeKind {
    DependsOnDirect,
    DependsOnTransitive,
    CoLocatedInFile,
    ExposedSecretInConfig,
    ReachableImport,
    SharesCweClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: GraphEdgeKind,
    pub evidence: String,
}

/// A deterministic, verifiable correlation chain backed by exact locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChain {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub node_ids: Vec<String>,
    pub summary: String,
    pub evidence_refs: Vec<String>,
}

/// Complete deterministic correlation graph for one canonical audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub chains: Vec<AttackChain>,
}

const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;
const MAX_SCAN_FILES: usize = 500;

/// Build a deterministic cross-scanner correlation graph from canonical findings.
///
/// When `source_dir` is supplied, performs bounded read-only import scanning
/// over production source files (excluding tests/fixtures/`node_modules`) to
/// add verifiable `ReachableImport` edges for vulnerable OSV packages.
pub fn build_attack_graph(
    findings: &[CanonicalAuditFinding],
    source_dir: Option<&Path>,
) -> AttackGraph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut edge_seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut push_edge = |from: String, to: String, kind: GraphEdgeKind, evidence: String| {
        let k = format!("{kind:?}");
        if edge_seen.insert((from.clone(), to.clone(), k)) {
            edges.push(GraphEdge {
                from,
                to,
                kind,
                evidence,
            });
        }
    };

    let mut file_to_findings: BTreeMap<String, Vec<&CanonicalAuditFinding>> = BTreeMap::new();
    let mut cwe_to_findings: BTreeMap<String, Vec<&CanonicalAuditFinding>> = BTreeMap::new();
    let mut packages: BTreeMap<String, Vec<&CanonicalAuditFinding>> = BTreeMap::new();
    let mut secrets: Vec<&CanonicalAuditFinding> = Vec::new();

    for f in findings {
        let fid = format!("finding:{}", f.id);
        nodes.entry(fid.clone()).or_insert_with(|| GraphNode {
            id: fid.clone(),
            kind: GraphNodeKind::Finding,
            label: f.title.clone(),
            severity: Some(f.severity.as_str().to_string()),
            file_path: Some(f.location.file.clone()),
            line_number: Some(f.location.line),
        });

        let file_id = format!("file:{}", f.location.file);
        let is_entry = looks_like_entrypoint(&f.location.file);
        nodes.entry(file_id.clone()).or_insert_with(|| GraphNode {
            id: file_id.clone(),
            kind: if is_entry {
                GraphNodeKind::EntryPoint
            } else {
                GraphNodeKind::File
            },
            label: f.location.file.clone(),
            severity: None,
            file_path: Some(f.location.file.clone()),
            line_number: None,
        });

        push_edge(
            file_id.clone(),
            fid.clone(),
            GraphEdgeKind::CoLocatedInFile,
            format!("{}:{}", f.location.file, f.location.line),
        );
        file_to_findings
            .entry(f.location.file.clone())
            .or_default()
            .push(f);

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
                format!("{} classified as {cwe}", f.provenance.rule_id),
            );
            cwe_to_findings.entry(cwe.to_string()).or_default().push(f);
        }

        if f.provenance.scanner == "gitleaks" {
            let sid = format!("secret:{}", f.id);
            nodes.entry(sid.clone()).or_insert_with(|| GraphNode {
                id: sid.clone(),
                kind: GraphNodeKind::Secret,
                label: f.provenance.rule_id.clone(),
                severity: Some(f.severity.as_str().to_string()),
                file_path: Some(f.location.file.clone()),
                line_number: Some(f.location.line),
            });
            push_edge(
                sid,
                fid.clone(),
                GraphEdgeKind::ExposedSecretInConfig,
                format!("{}:{}", f.location.file, f.location.line),
            );
            secrets.push(f);
        }

        if let Some(pkg) = f.scanner_metadata.get("package").and_then(|v| v.as_str()) {
            let pid = format!("package:{pkg}");
            nodes.entry(pid.clone()).or_insert_with(|| GraphNode {
                id: pid.clone(),
                kind: GraphNodeKind::Package,
                label: pkg.to_string(),
                severity: Some(f.severity.as_str().to_string()),
                file_path: Some(f.location.file.clone()),
                line_number: Some(f.location.line),
            });
            let is_direct = f.scanner_metadata.get("direct").and_then(|v| v.as_bool());
            let edge_kind = match is_direct {
                Some(true) => GraphEdgeKind::DependsOnDirect,
                _ => GraphEdgeKind::DependsOnTransitive,
            };
            push_edge(
                file_id.clone(),
                pid.clone(),
                edge_kind,
                format!("{} declares {pkg}", f.location.file),
            );
            push_edge(
                pid,
                fid.clone(),
                GraphEdgeKind::CoLocatedInFile,
                format!("advisory affects {pkg}"),
            );
            packages.entry(pkg.to_string()).or_default().push(f);
        }
    }

    // Optional deterministic reachability heuristic: find prod files importing
    // vulnerable OSV packages (bounded read, excludes tests/fixtures/node_modules).
    let mut reachable_pkgs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(root) = source_dir {
        if !packages.is_empty() {
            let pkg_names: Vec<String> = packages.keys().cloned().collect();
            reachable_pkgs = find_package_imports(root, &pkg_names);
            for (pkg, files) in &reachable_pkgs {
                let pid = format!("package:{pkg}");
                for rel in files {
                    let fid = format!("file:{rel}");
                    let is_entry = looks_like_entrypoint(rel);
                    nodes.entry(fid.clone()).or_insert_with(|| GraphNode {
                        id: fid.clone(),
                        kind: if is_entry {
                            GraphNodeKind::EntryPoint
                        } else {
                            GraphNodeKind::File
                        },
                        label: rel.clone(),
                        severity: None,
                        file_path: Some(rel.clone()),
                        line_number: None,
                    });
                    push_edge(
                        fid,
                        pid.clone(),
                        GraphEdgeKind::ReachableImport,
                        format!("production source {rel} references package {pkg}"),
                    );
                }
            }
        }
    }

    // Build deterministic, verifiable chains (never invent relationships).
    let mut chains: Vec<AttackChain> = Vec::new();

    // 1. Co-located multi-scanner findings in the same file.
    for (file, group) in &file_to_findings {
        let scanners: BTreeSet<&str> = group
            .iter()
            .map(|f| f.provenance.scanner.as_str())
            .collect();
        if group.len() >= 2 && scanners.len() >= 2 {
            let mut node_ids = vec![format!("file:{file}")];
            let mut refs = Vec::new();
            for f in group {
                node_ids.push(format!("finding:{}", f.id));
                refs.push(format!(
                    "{}:{} [{} {}]",
                    f.location.file, f.location.line, f.provenance.scanner, f.provenance.rule_id
                ));
            }
            chains.push(AttackChain {
                id: format!("chain:colocated:{file}"),
                kind: "co_located_multi_scanner".into(),
                severity: highest_severity(group).into(),
                node_ids,
                summary: format!(
                    "{} findings from {} scanners co-located in {}",
                    group.len(),
                    scanners.len(),
                    file
                ),
                evidence_refs: refs,
            });
        }
    }

    // 2. Reachable vulnerable package chains (imported in prod code).
    for (pkg, files) in &reachable_pkgs {
        if let Some(pkg_findings) = packages.get(pkg) {
            let mut node_ids = vec![format!("package:{pkg}")];
            let mut refs: Vec<String> =
                files.iter().map(|r| format!("import:{r}->{pkg}")).collect();
            for f in pkg_findings {
                node_ids.push(format!("finding:{}", f.id));
                refs.push(format!(
                    "{}:{} [{}]",
                    f.location.file, f.location.line, f.provenance.rule_id
                ));
            }
            chains.push(AttackChain {
                id: format!("chain:reachable:{pkg}"),
                kind: "reachable_vulnerable_dependency".into(),
                severity: highest_severity(pkg_findings).into(),
                node_ids,
                summary: format!(
                    "Vulnerable package '{pkg}' referenced in {} production source file(s)",
                    files.len()
                ),
                evidence_refs: refs,
            });
        }
    }

    // 3. Exposed secrets paired with config/code findings (blast-radius cluster).
    if secrets.len() >= 2 {
        let mut node_ids = Vec::new();
        let mut refs = Vec::new();
        for s in &secrets {
            node_ids.push(format!("secret:{}", s.id));
            refs.push(format!(
                "{}:{} [{}]",
                s.location.file, s.location.line, s.provenance.rule_id
            ));
        }
        chains.push(AttackChain {
            id: "chain:secrets:cluster".into(),
            kind: "exposed_secret_cluster".into(),
            severity: highest_severity(&secrets).into(),
            node_ids,
            summary: format!(
                "{} exposed secrets detected across repository",
                secrets.len()
            ),
            evidence_refs: refs,
        });
    }

    // 4. Shared CWE class clusters (>= 2 findings with same CWE).
    for (cwe, group) in &cwe_to_findings {
        if group.len() >= 2 {
            let mut node_ids = vec![format!("cwe:{cwe}")];
            let mut refs = Vec::new();
            for f in group {
                node_ids.push(format!("finding:{}", f.id));
                refs.push(format!("{}:{}", f.location.file, f.location.line));
            }
            chains.push(AttackChain {
                id: format!("chain:cwe:{cwe}"),
                kind: "shared_cwe_blast_radius".into(),
                severity: highest_severity(group).into(),
                node_ids,
                summary: format!("{} findings share {cwe}", group.len()),
                evidence_refs: refs,
            });
        }
    }

    AttackGraph {
        nodes: nodes.into_values().collect(),
        edges,
        chains,
    }
}

fn looks_like_entrypoint(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        name,
        "main.rs"
            | "main.py"
            | "app.py"
            | "index.ts"
            | "index.js"
            | "server.ts"
            | "server.js"
            | "main.go"
            | "routes.rs"
            | "routes.py"
            | "app.rs"
    ) || lower.contains("/api/")
        || lower.contains("/routes/")
}

fn highest_severity(findings: &[&CanonicalAuditFinding]) -> &'static str {
    let mut best = 0u8;
    let mut label = "unknown";
    for f in findings {
        let rank = match f.severity.as_str() {
            "critical" => 4,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        if rank > best {
            best = rank;
            label = match rank {
                4 => "critical",
                3 => "high",
                2 => "medium",
                1 => "low",
                _ => "unknown",
            };
        }
    }
    label
}

/// Bounded read-only scan checking whether production source files import or
/// mention any vulnerable package name.
fn find_package_imports(root: &Path, packages: &[String]) -> BTreeMap<String, Vec<String>> {
    let mut hits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return hits;
    };
    let mut stack = vec![canon_root.clone()];
    let mut scanned = 0usize;

    while let Some(dir) = stack.pop() {
        if scanned >= MAX_SCAN_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= MAX_SCAN_FILES {
                break;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = match path.strip_prefix(&canon_root) {
                Ok(r) => r.to_string_lossy().replace('\\', "/"),
                Err(_) => continue,
            };
            if rel
                .split('/')
                .any(|s| matches!(s, ".git" | "node_modules" | "target" | "dist"))
            {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if is_test_or_fixture_path(&rel) || meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(
                ext,
                "rs" | "py" | "js" | "jsx" | "ts" | "tsx" | "go" | "java"
            ) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            scanned += 1;
            for pkg in packages {
                let needle_rust = pkg.replace('-', "_");
                let imported = text.contains(&format!("'{pkg}'"))
                    || text.contains(&format!("\"{pkg}\""))
                    || text.contains(&format!("import {pkg}"))
                    || text.contains(&format!("from {pkg}"))
                    || text.contains(&format!("use {needle_rust}::"))
                    || text.contains(&format!("extern crate {needle_rust}"));
                if imported {
                    let list = hits.entry(pkg.clone()).or_default();
                    if list.len() < 10 {
                        list.push(rel.clone());
                    }
                }
            }
        }
    }
    hits
}

/// JSON helper for API/report consumers.
pub fn attack_graph_body(
    findings: &[CanonicalAuditFinding],
    source_dir: Option<&Path>,
) -> serde_json::Value {
    serde_json::to_value(build_attack_graph(findings, source_dir)).unwrap_or_default()
}

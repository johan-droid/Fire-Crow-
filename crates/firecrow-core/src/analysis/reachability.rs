//! Deterministic dependency reachability classification & risk weighting.
//!
//! Preserves raw severity/CVSS while attaching:
//!   - `REACHABLE_PROD`: imported in non-test production source reachable from an entry point
//!   - `IMPORTED_UNVERIFIED`: imported in production source, entry-point path uncertain
//!   - `TRANSITIVE_ONLY`: present in lockfile only, not directly imported
//!   - `DEV_OR_TEST_ONLY`: only in devDependencies or test/fixture paths

use crate::analysis::index::RepoIndex;
use crate::types::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReachabilityClass {
    ReachableProd,
    ImportedUnverified,
    TransitiveOnly,
    DevOrTestOnly,
}

impl ReachabilityClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReachableProd => "REACHABLE_PROD",
            Self::ImportedUnverified => "IMPORTED_UNVERIFIED",
            Self::TransitiveOnly => "TRANSITIVE_ONLY",
            Self::DevOrTestOnly => "DEV_OR_TEST_ONLY",
        }
    }

    pub fn risk_multiplier(self) -> f64 {
        match self {
            Self::ReachableProd => 1.0,
            Self::ImportedUnverified => 0.85,
            Self::TransitiveOnly => 0.55,
            Self::DevOrTestOnly => 0.25,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ManifestScopes {
    pub prod_deps: BTreeSet<String>,
    pub dev_deps: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityResult {
    pub package: String,
    pub classification: ReachabilityClass,
    pub evidence_locations: Vec<String>,
}

/// Collect direct production vs dev dependency names from manifests.
pub fn parse_manifest_scopes(root: &Path) -> ManifestScopes {
    let mut scopes = ManifestScopes::default();

    // package.json
    let pkg_json = root.join("package.json");
    if let Ok(raw) = std::fs::read_to_string(&pkg_json) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            for key in ["dependencies", "peerDependencies", "optionalDependencies"] {
                if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
                    for name in obj.keys() {
                        scopes.prod_deps.insert(normalize_dep_key(name));
                    }
                }
            }
            if let Some(obj) = val.get("devDependencies").and_then(|v| v.as_object()) {
                for name in obj.keys() {
                    scopes.dev_deps.insert(normalize_dep_key(name));
                }
            }
        }
    }

    // Cargo.toml
    let cargo_toml = root.join("Cargo.toml");
    if let Ok(raw) = std::fs::read_to_string(&cargo_toml) {
        if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
            if let Some(deps) = val.get("dependencies").and_then(|v| v.as_table()) {
                for name in deps.keys() {
                    scopes.prod_deps.insert(normalize_dep_key(name));
                }
            }
            if let Some(deps) = val.get("dev-dependencies").and_then(|v| v.as_table()) {
                for name in deps.keys() {
                    scopes.dev_deps.insert(normalize_dep_key(name));
                }
            }
        }
    }

    scopes
}

fn normalize_dep_key(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with('@') {
        lower
    } else {
        lower.replace('_', "-")
    }
}

fn package_matches_import(target_pkg: &str, import_pkg: &str) -> bool {
    let t = normalize_dep_key(target_pkg);
    let i = normalize_dep_key(import_pkg);
    if t == i {
        return true;
    }
    // Go module paths: github.com/gin-gonic/gin matches subpackages
    if t.contains('/') && i.starts_with(&format!("{t}/")) {
        return true;
    }
    false
}

/// Deterministically classify a single package against the Tree-sitter index and manifest scopes.
pub fn classify_dependency_reachability(
    package: &str,
    index: &RepoIndex,
    scopes: &ManifestScopes,
) -> ReachabilityResult {
    let norm = normalize_dep_key(package);
    let in_dev_only = scopes.dev_deps.contains(&norm) && !scopes.prod_deps.contains(&norm);

    let mut prod_reachable_evidence = Vec::new();
    let mut prod_unverified_evidence = Vec::new();
    let mut test_evidence = Vec::new();

    for (rel, fi) in &index.files {
        for imp in &fi.imports {
            if imp.is_relative || !package_matches_import(package, &imp.package_name) {
                continue;
            }
            let loc = format!("{rel}:{}", imp.line);
            if fi.is_test {
                test_evidence.push(loc);
            } else if index.reachable_from_entrypoints.contains(rel) {
                prod_reachable_evidence.push(loc);
            } else {
                prod_unverified_evidence.push(loc);
            }
        }
    }

    // A production import wins even if the manifest misdeclares the package as
    // dev-only: the vulnerable code is still reachable at runtime.
    if !prod_reachable_evidence.is_empty() {
        return ReachabilityResult {
            package: package.to_string(),
            classification: ReachabilityClass::ReachableProd,
            evidence_locations: prod_reachable_evidence,
        };
    }

    if !prod_unverified_evidence.is_empty() {
        return ReachabilityResult {
            package: package.to_string(),
            classification: ReachabilityClass::ImportedUnverified,
            evidence_locations: prod_unverified_evidence,
        };
    }

    if in_dev_only || !test_evidence.is_empty() {
        return ReachabilityResult {
            package: package.to_string(),
            classification: ReachabilityClass::DevOrTestOnly,
            evidence_locations: test_evidence,
        };
    }

    ReachabilityResult {
        package: package.to_string(),
        classification: ReachabilityClass::TransitiveOnly,
        evidence_locations: Vec::new(),
    }
}

/// Adjust risk score using reachability multiplier while preserving raw CVSS.
pub fn adjust_risk_score(raw_cvss: f64, class: ReachabilityClass) -> f64 {
    ((raw_cvss * class.risk_multiplier()) * 100.0).round() / 100.0
}

/// Enrich all OSV findings in place with deterministic Tree-sitter reachability metadata.
pub fn annotate_osv_reachability(
    findings: &mut [Finding],
    index: &RepoIndex,
    scopes: &ManifestScopes,
) {
    for f in findings.iter_mut() {
        if !f.scanner.starts_with("osv") {
            continue;
        }
        let Some(pkg) = f
            .metadata
            .get("package")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            continue;
        };
        let res = classify_dependency_reachability(&pkg, index, scopes);
        let raw_cvss = f
            .metadata
            .get("cvss")
            .or_else(|| f.metadata.get("cvss_score"))
            .and_then(|v| v.as_f64())
            .unwrap_or(match f.severity.rank() {
                4 => 9.5,
                3 => 7.5,
                2 => 5.0,
                1 => 2.5,
                _ => 0.0,
            });
        let effective = adjust_risk_score(raw_cvss, res.classification);
        f.metadata.insert(
            "reachability".into(),
            serde_json::json!(res.classification.as_str()),
        );
        f.metadata.insert(
            "reachability_evidence".into(),
            serde_json::json!(res.evidence_locations),
        );
        f.metadata
            .insert("raw_cvss".into(), serde_json::json!(raw_cvss));
        f.metadata
            .insert("effective_risk_score".into(), serde_json::json!(effective));
    }
}

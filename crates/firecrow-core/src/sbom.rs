//! Deterministic CycloneDX 1.5 SBOM exporter.
//!
//! Emits reproducible CycloneDX 1.5 JSON from manifests/lockfiles (`package-lock.json`,
//! `package.json`, `Cargo.lock`, `requirements.txt`, `go.mod`) or from canonical
//! package findings.

use crate::analysis::parse_manifest_scopes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

const MAX_SBOM_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn read_manifest_bounded(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_SBOM_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_SBOM_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_SBOM_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub scope: String, // "required" | "optional"
}

fn deterministic_serial(components: &[SbomComponent]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"firecrow-cyclonedx-1.5|");
    for c in components {
        hasher.update(c.purl.as_bytes());
        hasher.update(b"|");
        hasher.update(c.scope.as_bytes());
        hasher.update(b"\n");
    }
    let hex = hex::encode(hasher.finalize());
    format!(
        "urn:uuid:{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

pub fn make_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let eco = ecosystem.to_ascii_lowercase();
    match eco.as_str() {
        "npm" => {
            if let Some((scope, pkg)) = name.split_once('/') {
                format!("pkg:npm/{}/{}@{}", scope.replace('@', "%40"), pkg, version)
            } else {
                format!("pkg:npm/{name}@{version}")
            }
        }
        "cargo" | "crates.io" => format!("pkg:cargo/{name}@{version}"),
        "pypi" => format!(
            "pkg:pypi/{}@{version}",
            name.to_ascii_lowercase().replace('_', "-")
        ),
        "golang" | "go" => format!("pkg:golang/{name}@{version}"),
        other => format!("pkg:{other}/{name}@{version}"),
    }
}

/// Coerce a manifest range (`^1.2.3`, `~=1.2`, `=1.2.3`, `1.2.3 || 1.3.0`) to a
/// deterministic version string without inventing a resolution.
fn normalize_declared_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first = trimmed
        .split(['|', ',', ' '])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', '!', '*'])
        .trim();
    if first.is_empty() || first == "*" {
        return String::new();
    }
    first.to_string()
}

/// Extract components deterministically from repository manifests & lockfiles.
pub fn extract_components_from_repo(root: &Path) -> Vec<SbomComponent> {
    let scopes = parse_manifest_scopes(root);
    let mut map: BTreeMap<String, SbomComponent> = BTreeMap::new();

    // 1. package-lock.json (v2/v3 `packages` or v1 `dependencies`)
    if let Some(raw) = read_manifest_bounded(&root.join("package-lock.json")) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
                for (path, entry) in pkgs {
                    if path.is_empty() {
                        continue;
                    }
                    let name = entry
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .unwrap_or_else(|| {
                            path.rsplit("node_modules/")
                                .next()
                                .unwrap_or(path)
                                .to_string()
                        });
                    let version = entry
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0")
                        .to_string();
                    let is_dev = entry.get("dev").and_then(|v| v.as_bool()).unwrap_or(false)
                        || (scopes.dev_deps.contains(&name.to_ascii_lowercase())
                            && !scopes.prod_deps.contains(&name.to_ascii_lowercase()));
                    let purl = make_purl("npm", &name, &version);
                    map.insert(
                        purl.clone(),
                        SbomComponent {
                            ecosystem: "npm".into(),
                            name,
                            version,
                            purl,
                            scope: if is_dev { "optional" } else { "required" }.into(),
                        },
                    );
                }
            } else if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                // Lockfile v1 has a nested `dependencies` map.
                let mut stack: Vec<(&str, &serde_json::Value)> =
                    deps.iter().map(|(k, v)| (k.as_str(), v)).collect();
                while let Some((name, entry)) = stack.pop() {
                    let version = entry
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0")
                        .to_string();
                    let is_dev = entry.get("dev").and_then(|v| v.as_bool()).unwrap_or(false)
                        || (scopes.dev_deps.contains(&name.to_ascii_lowercase())
                            && !scopes.prod_deps.contains(&name.to_ascii_lowercase()));
                    let purl = make_purl("npm", name, &version);
                    map.insert(
                        purl.clone(),
                        SbomComponent {
                            ecosystem: "npm".into(),
                            name: name.to_string(),
                            version,
                            purl,
                            scope: if is_dev { "optional" } else { "required" }.into(),
                        },
                    );
                    if let Some(children) = entry.get("dependencies").and_then(|v| v.as_object()) {
                        for (child_name, child) in children {
                            stack.push((child_name.as_str(), child));
                        }
                    }
                }
            }
        }
    }

    // 1b. package.json direct dependencies (fills gaps when no lockfile exists).
    if let Some(raw) = read_manifest_bounded(&root.join("package.json")) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            for (section, is_dev_section) in [
                ("dependencies", false),
                ("peerDependencies", false),
                ("optionalDependencies", false),
                ("devDependencies", true),
            ] {
                if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
                    for (name, declared) in obj {
                        let raw_ver = declared.as_str().unwrap_or("").trim();
                        let version = normalize_declared_version(raw_ver);
                        if version.is_empty() {
                            continue;
                        }
                        let norm = name.to_ascii_lowercase();
                        let is_dev = is_dev_section
                            || (scopes.dev_deps.contains(&norm)
                                && !scopes.prod_deps.contains(&norm));
                        let purl = make_purl("npm", name, &version);
                        map.entry(purl.clone()).or_insert_with(|| SbomComponent {
                            ecosystem: "npm".into(),
                            name: name.clone(),
                            version,
                            purl,
                            scope: if is_dev { "optional" } else { "required" }.into(),
                        });
                    }
                }
            }
        }
    }

    // 1c. Cargo.toml direct dependencies fallback when Cargo.lock is absent.
    if let Some(raw) = read_manifest_bounded(&root.join("Cargo.toml")) {
        if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
            for (section, is_dev_section) in [
                ("dependencies", false),
                ("build-dependencies", false),
                ("dev-dependencies", true),
            ] {
                if let Some(deps) = val.get(section).and_then(|v| v.as_table()) {
                    for (name, spec) in deps {
                        let version = match spec {
                            toml::Value::String(s) => normalize_declared_version(s),
                            toml::Value::Table(t) => t
                                .get("version")
                                .and_then(|v| v.as_str())
                                .map(normalize_declared_version)
                                .unwrap_or_default(),
                            _ => String::new(),
                        };
                        if version.is_empty() {
                            continue;
                        }
                        let norm = name.to_ascii_lowercase().replace('_', "-");
                        let is_dev = is_dev_section
                            || (scopes.dev_deps.contains(&norm)
                                && !scopes.prod_deps.contains(&norm));
                        let purl = make_purl("cargo", name, &version);
                        map.entry(purl.clone()).or_insert_with(|| SbomComponent {
                            ecosystem: "cargo".into(),
                            name: name.clone(),
                            version,
                            purl,
                            scope: if is_dev { "optional" } else { "required" }.into(),
                        });
                    }
                }
            }
        }
    }

    // 2. Cargo.lock
    if let Some(raw) = read_manifest_bounded(&root.join("Cargo.lock")) {
        if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
            if let Some(pkgs) = val.get("package").and_then(|v| v.as_array()) {
                for pkg in pkgs {
                    let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let version = pkg
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0");
                    let norm = name.to_ascii_lowercase().replace('_', "-");
                    let is_dev =
                        scopes.dev_deps.contains(&norm) && !scopes.prod_deps.contains(&norm);
                    let purl = make_purl("cargo", name, version);
                    map.insert(
                        purl.clone(),
                        SbomComponent {
                            ecosystem: "cargo".into(),
                            name: name.into(),
                            version: version.into(),
                            purl,
                            scope: if is_dev { "optional" } else { "required" }.into(),
                        },
                    );
                }
            }
        }
    }

    // 3. requirements.txt
    if let Some(raw) = read_manifest_bounded(&root.join("requirements.txt")) {
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                continue;
            }
            if let Some((name, ver)) = trimmed.split_once("==") {
                let n = name.trim();
                let v = ver.split([';', ' ']).next().unwrap_or("").trim();
                if !n.is_empty() && !v.is_empty() {
                    let purl = make_purl("pypi", n, v);
                    map.insert(
                        purl.clone(),
                        SbomComponent {
                            ecosystem: "pypi".into(),
                            name: n.into(),
                            version: v.into(),
                            purl,
                            scope: "required".into(),
                        },
                    );
                }
            }
        }
    }

    // 4. go.mod
    if let Some(raw) = read_manifest_bounded(&root.join("go.mod")) {
        let mut in_require = false;
        for line in raw.lines() {
            let trimmed = line.split("//").next().unwrap_or("").trim();
            if trimmed == "require (" {
                in_require = true;
                continue;
            }
            if in_require && trimmed == ")" {
                in_require = false;
                continue;
            }
            let entry = if in_require {
                Some(trimmed)
            } else {
                trimmed.strip_prefix("require ").map(str::trim)
            };
            if let Some(e) = entry {
                let mut parts = e.split_whitespace();
                if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                    let purl = make_purl("golang", name, ver);
                    map.insert(
                        purl.clone(),
                        SbomComponent {
                            ecosystem: "golang".into(),
                            name: name.into(),
                            version: ver.into(),
                            purl,
                            scope: "required".into(),
                        },
                    );
                }
            }
        }
    }

    map.into_values().collect()
}

/// Render a valid deterministic CycloneDX 1.5 JSON document from extracted components.
pub fn render_cyclonedx_1_5(
    target_name: &str,
    components: &[SbomComponent],
) -> Result<String, serde_json::Error> {
    let mut sorted = components.to_vec();
    sorted.sort_by(|a, b| a.purl.cmp(&b.purl));
    let serial = deterministic_serial(&sorted);

    let comp_json: Vec<serde_json::Value> = sorted
        .iter()
        .map(|c| {
            json!({
                "type": "library",
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "scope": c.scope,
            })
        })
        .collect();

    let depends_on: Vec<&str> = sorted.iter().map(|c| c.purl.as_str()).collect();
    let root_ref = format!("pkg:generic/{target_name}");

    let bom = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": target_name,
            },
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "firecrow",
                    "version": crate::CORE_VERSION,
                }]
            }
        },
        "components": comp_json,
        "dependencies": [{
            "ref": root_ref,
            "dependsOn": depends_on,
        }]
    });

    serde_json::to_string_pretty(&bom)
}

/// Convenience helper: extract manifests from `root` and render CycloneDX 1.5 JSON.
pub fn generate_cyclonedx_for_repo(root: &Path) -> Result<String, serde_json::Error> {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("application");
    let components = extract_components_from_repo(root);
    render_cyclonedx_1_5(name, &components)
}

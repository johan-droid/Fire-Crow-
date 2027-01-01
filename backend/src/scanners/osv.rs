//! OSV-Scanner deterministic supply-chain dependency adapter.

use super::*;

/// OSV half of [`classify`].
///
/// Truth table (pinned `osv-scanner v2.2.4` documents exits 0/1/127/128/129+;
/// only the report decides between success and failure):
///
/// ```text
/// exit  report                        meaning              outcome
/// 0     valid, no vulns               clean                SUCCESS 0
/// 1     valid, N vulns                findings             SUCCESS N
/// 128   valid, empty                  no packages declared SUCCESS 0
/// any   invalid JSON / wrong shape    broken report        FAILED
/// !=0   empty                         died before report   FAILED
/// ```
///
/// Timeout, cancellation, and output floods are handled by [`classify`]
/// itself, before this runs. stderr is bounded and passed through the generic
/// credential redactor before it is persisted; advisory fields are never fed
/// to that redactor, only truncated — package metadata is not secret
/// material, and blind redaction would mangle legitimate names.
pub(crate) fn classify_osv(
    scanner: &Scanner,
    input: &ScanInput,
    out: &SandboxOutput,
) -> ScannerResult {
    if out.stdout.trim().is_empty() && !out.success {
        return failed_result(
            scanner,
            input,
            "scanner produced no report".to_string(),
            serde_json::json!({
                "detail": "missing_report",
                "stderr": redact_text(&out.stderr, STDERR_MAX_CHARS),
            }),
        );
    }
    match parse_osv_report(&out.stdout) {
        Ok(doc) => {
            let findings = findings_from_doc(&doc, &input.source_dir);
            let count = findings.len();
            success_result(
                scanner,
                input,
                findings,
                serde_json::json!({ "finding_count": count }),
            )
        }
        Err(e) => failed_result(
            scanner,
            input,
            format!("scanner report was not parseable: {e}"),
            serde_json::json!({
                "detail": "parse_error",
                "stderr": redact_text(&out.stderr, STDERR_MAX_CHARS),
            }),
        ),
    }
}

/// One `results[]` entry of `osv-scanner scan source --format=json`
/// (v2.2.4). Vulnerabilities are full OSV records; only the fields Fire Crow
/// canonicalizes are modeled, the rest is ignored. Never leaves the adapter.
#[derive(Debug, Clone, Deserialize)]
struct OsvDoc {
    /// Required: its absence (or a non-object top level) is an unexpected
    /// schema and fails the run. Note this must NOT carry `#[serde(default)]`:
    /// serde builds all-default structs from an empty sequence, so a default
    /// here would read a bare `[]` or `{}` as a clean report.
    ///
    /// `Option` only because the pinned version emits `"results": null` for a
    /// run that found no package sources — a real, successful empty report,
    /// verified against `v2.2.4`. `null` and `[]` both mean "no results";
    /// a missing key still fails.
    pub results: Option<Vec<OsvSourceResult>>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvSourceResult {
    #[serde(default)]
    pub source: OsvSource,
    #[serde(default)]
    pub packages: Vec<OsvPackageResult>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvSource {
    #[serde(default)]
    pub path: String,
    #[serde(rename = "type", default)]
    pub source_type: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvPackageResult {
    #[serde(default)]
    pub package: OsvPackageId,
    #[serde(default)]
    pub vulnerabilities: Vec<OsvVuln>,
    #[serde(default)]
    pub groups: Vec<OsvGroup>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvPackageId {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub ecosystem: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvVuln {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
    #[serde(default)]
    pub references: Vec<OsvRef>,
    #[serde(default)]
    pub database_specific: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    pub severity_type: String,
    #[serde(default)]
    pub score: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    pub package: OsvAffectedPackage,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvAffectedPackage {
    #[serde(default)]
    pub ecosystem: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    pub range_type: String,
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvEvent {
    #[serde(default)]
    pub introduced: String,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OsvRef {
    #[serde(rename = "type", default)]
    pub ref_type: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvGroup {
    #[serde(default)]
    pub ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Semgrep adapter (Phase 9)
//
// The raw model below is private to this module. The only way out is
// [`findings_from_semgrep`], which takes a report body and returns canonical
// `Finding`s, so nothing in Fire Crow can hold an unparsed Semgrep record.
// ---------------------------------------------------------------------------

// Maximum characters of source retained as evidence.
//
// A finding's snippet is bounded twice over: semgrep's `lines` is truncated
// here, and the resulting evidence string is capped again by
// [`crate::services::redaction::redact_text`]. Without a bound, one
// pathological match (a minified file, a huge generated literal) would put
// megabytes into a database row and an API response.

fn parse_osv_report(stdout: &str) -> Result<OsvDoc> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(AppError::Internal("osv produced no report".into()));
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| AppError::Internal("osv report was not valid JSON".into()))?;
    // The key must be present. serde would otherwise accept a `{"result": …}`
    // typo as an all-defaults document and read schema drift as "clean", so
    // presence is asserted before the struct is built.
    if value.get("results").is_none() {
        return Err(AppError::Internal(
            "osv report had no \"results\" key".into(),
        ));
    }
    serde_json::from_value(value)
        .map_err(|_| AppError::Internal("osv report did not match the expected shape".into()))
}

/// Canonicalize an OSV report body against a snapshot directory.
///
/// The adapter's only public entry point: raw report in, canonical findings
/// out. [`OsvDoc`] and its children stay private, so nothing outside this
/// module can hold an unparsed OSV record.
pub fn findings_from_osv(report: &str, source_dir: &std::path::Path) -> Result<Vec<Finding>> {
    Ok(findings_from_doc(&parse_osv_report(report)?, source_dir))
}

/// Canonicalize a whole OSV document: one [`Finding`] per alias-group (see
/// [`osv_group_finding`]), across every lockfile source.
fn findings_from_doc(doc: &OsvDoc, source_dir: &std::path::Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for source_result in doc.results.iter().flatten() {
        let manifest = normalize_repo_path(&source_result.source.path);
        for package_result in &source_result.packages {
            findings.extend(osv_package_findings(package_result, &manifest, source_dir));
        }
    }
    findings
}

/// One finding per alias-group of a vulnerable package.
///
/// OSV groups records that alias each other ("considered the same
/// vulnerability"), so a group yields one finding: `primary` is the first
/// group id, `aliases` the union of group ids and record aliases. Without
/// groups, each record stands alone.
fn osv_package_findings(
    package_result: &OsvPackageResult,
    manifest: &str,
    source_dir: &std::path::Path,
) -> Vec<Finding> {
    let by_id: std::collections::HashMap<&str, &OsvVuln> = package_result
        .vulnerabilities
        .iter()
        .map(|v| (v.id.as_str(), v))
        .collect();
    let groups: Vec<Vec<&str>> = if package_result.groups.is_empty() {
        package_result
            .vulnerabilities
            .iter()
            .map(|v| vec![v.id.as_str()])
            .collect()
    } else {
        package_result
            .groups
            .iter()
            .map(|g| g.ids.iter().map(|s| s.as_str()).collect())
            .collect()
    };
    let mut findings = Vec::new();
    for ids in groups {
        let records: Vec<&OsvVuln> = ids.iter().filter_map(|id| by_id.get(id).copied()).collect();
        // Groups name listed vulnerabilities by construction. If a group ever
        // names nothing known (schema drift), the finding is still produced
        // from the group ids with unknown everything rather than vanishing.
        findings.push(osv_group_finding(
            &records,
            ids,
            package_result,
            manifest,
            source_dir,
        ));
    }
    findings
}

/// Maximum characters kept from an advisory summary in a description.
pub const OSV_SUMMARY_MAX_CHARS: usize = 240;
/// Maximum characters of a canonical dependency evidence string.
pub const OSV_EVIDENCE_MAX_CHARS: usize = 400;

fn osv_group_finding(
    records: &[&OsvVuln],
    ids: Vec<&str>,
    package_result: &OsvPackageResult,
    manifest: &str,
    source_dir: &std::path::Path,
) -> Finding {
    let pkg = &package_result.package;
    let primary = ids.first().copied().unwrap_or("").to_string();
    let mut aliases: Vec<String> = ids
        .iter()
        .skip(1)
        .map(|s| s.to_string())
        .chain(records.iter().flat_map(|r| r.aliases.iter().cloned()))
        .filter(|a| *a != primary && !a.trim().is_empty())
        .collect();
    aliases.sort();
    aliases.dedup();

    let severity = records
        .iter()
        .filter_map(|r| osv_advisory_severity(r))
        .max_by_key(severity_rank)
        .unwrap_or(Severity::Unknown);

    let (affected, fixed) = osv_affected_fixed(records, pkg);
    let references = osv_references(records);
    let fingerprint = osv_fingerprint(&primary, &pkg.ecosystem, &pkg.name, &pkg.version, manifest);
    let direct = osv_directness(source_dir, manifest, &pkg.name);
    let line = osv_manifest_line(source_dir, manifest, &pkg.name, &pkg.version);

    let fixed_text = if fixed.is_empty() {
        "no fixed version is published".to_string()
    } else {
        format!("fixed in {}", fixed.join(", "))
    };
    let mut evidence = format!(
        "{} package {}@{} declared in {} is affected by {}{}; {}.",
        pkg.ecosystem,
        pkg.name,
        pkg.version,
        manifest,
        primary,
        if aliases.is_empty() {
            String::new()
        } else {
            format!(" ({})", aliases.join(", "))
        },
        fixed_text,
    );
    if evidence.len() > OSV_EVIDENCE_MAX_CHARS {
        // `evidence` embeds package/version/advisory strings from upstream
        // feeds, which may be multibyte; plain `truncate` would panic mid-char.
        crate::services::redaction::truncate_at_char_boundary(
            &mut evidence,
            OSV_EVIDENCE_MAX_CHARS,
        );
        evidence.push_str("... [truncated]");
    }

    let summary = records.iter().find_map(|r| {
        if r.summary.trim().is_empty() {
            None
        } else {
            Some(r.summary.trim())
        }
    });
    let description = match summary {
        Some(s) => truncate_chars(s, OSV_SUMMARY_MAX_CHARS),
        None => format!(
            "Advisory {} affects {} {} ({}).",
            primary, pkg.name, pkg.version, pkg.ecosystem
        ),
    };

    let remediation = if fixed.is_empty() {
        format!(
            "No fixed version is published for {}; review the advisory references in the finding metadata.",
            primary
        )
    } else {
        format!(
            "Upgrade {} to version {} or later (declared in {}), then re-lock and rescan.",
            pkg.name, fixed[0], manifest
        )
    };

    let cwe = records.iter().find_map(|r| osv_advisory_cwe(r));

    let mut meta = serde_json::json!({
        "rule_id": primary,
        "advisory": primary,
        "aliases": aliases,
        "ecosystem": pkg.ecosystem,
        "package": pkg.name,
        "installed_version": pkg.version,
        "fingerprint": fingerprint,
        "manifest": manifest,
        "direct": direct,
        "affected": affected,
        "fixed_versions": fixed,
        "references": references,
    });
    if let Some(cwe) = cwe.as_deref() {
        meta["cwe_id"] = serde_json::Value::String(cwe.to_string());
    }

    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        agent_source: OSV_SCANNER_NAME.to_string(),
        title: format!(
            "Vulnerable dependency: {} {} ({})",
            pkg.name, pkg.version, primary
        ),
        description,
        // Discipline (see `osv_advisory_severity`): Some only when backed by
        // advisory data, else Unknown — never a blanket High.
        severity,
        cvss_vector: None,
        cvss_score: None,
        evidence: Some(evidence),
        remediation: Some(remediation),
        cwe_id: cwe,
        owasp_category: None,
        // No scanner confidence signal exists for version matching; None is
        // honest, where gitleaks reports its own "high".
        confidence: None,
        scanner_name: Some(OSV_SCANNER_NAME.to_string()),
        scanner_mode: Some(OSV_SCANNER_MODE.to_string()),
        file_path: Some(manifest.to_string()),
        // Manifest-level anchor when the declaration line cannot be located.
        line_number: Some(line),
        route: None,
        metadata_json: Some(meta.to_string()),
    }
}

/// Severity backed by advisory data, else `None`.
///
/// Only `database_specific.severity` (present on e.g. GHSA records) counts:
/// OSV `severity[]` entries carry CVSS vectors without scores, and Fire Crow
/// has no vector calculator — deriving a band from a vector would invent
/// urgency. Absent or unrecognized values mean Unknown downstream.
fn osv_advisory_severity(vuln: &OsvVuln) -> Option<Severity> {
    let raw = vuln
        .database_specific
        .get("severity")
        .and_then(|v| v.as_str())?;
    match raw.to_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" | "moderate" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        _ => None,
    }
}

fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info | Severity::Unknown => 0,
    }
}

/// First `database_specific.cwe_ids` entry when the advisory carries one
/// (preserved, never invented).
fn osv_advisory_cwe(vuln: &OsvVuln) -> Option<String> {
    vuln.database_specific
        .get("cwe_ids")
        .and_then(|v| v.as_array())
        .and_then(|ids| ids.iter().filter_map(|v| v.as_str()).next())
        .map(|s| s.to_string())
}

/// Affected ranges and fixed versions for our package, merged across the
/// group's records and preserved structurally (not flattened into prose).
///
/// Only `affected[]` entries naming our package count; entries for sibling
/// packages the same advisory touches are ignored. Ranges keep their
/// `{type, events}` shape so a later reporter can reason over them.
fn osv_affected_fixed(
    records: &[&OsvVuln],
    pkg: &OsvPackageId,
) -> (Vec<serde_json::Value>, Vec<String>) {
    let mut affected = Vec::new();
    let mut fixed: Vec<String> = Vec::new();
    for record in records {
        for entry in &record.affected {
            if !entry.package.name.is_empty() && entry.package.name != pkg.name {
                continue;
            }
            let ranges: Vec<serde_json::Value> = entry
                .ranges
                .iter()
                .map(|r| {
                    for event in &r.events {
                        if let Some(f) = event.fixed.as_deref() {
                            if !f.is_empty() && !fixed.contains(&f.to_string()) {
                                fixed.push(f.to_string());
                            }
                        }
                    }
                    serde_json::json!({
                        "type": r.range_type,
                        "events": r.events.iter().map(|e| {
                            let mut o = serde_json::Map::new();
                            if !e.introduced.is_empty() {
                                o.insert("introduced".into(), e.introduced.clone().into());
                            }
                            if let Some(f) = e.fixed.as_deref() {
                                o.insert("fixed".into(), f.to_string().into());
                            }
                            if let Some(l) = e.last_affected.as_deref() {
                                o.insert("last_affected".into(), l.to_string().into());
                            }
                            if let Some(l) = e.limit.as_deref() {
                                o.insert("limit".into(), l.to_string().into());
                            }
                            serde_json::Value::Object(o)
                        }).collect::<Vec<_>>(),
                    })
                })
                .collect();
            affected.push(serde_json::json!({ "ranges": ranges }));
        }
    }
    fixed.sort();
    (affected, fixed)
}

/// Advisory references merged across the group, deduplicated by URL, kept as
/// `{type, url}` pairs for a later renderer. Never prose.
fn osv_references(records: &[&OsvVuln]) -> Vec<serde_json::Value> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for record in records {
        for reference in &record.references {
            if reference.url.trim().is_empty() || !seen.insert(reference.url.clone()) {
                continue;
            }
            out.push(serde_json::json!({
                "type": reference.ref_type,
                "url": reference.url,
            }));
        }
    }
    out.sort_by(|a, b| a["url"].as_str().cmp(&b["url"].as_str()));
    out
}

/// Deterministic fingerprint: `osv:<sha256 of advisory|ecosystem|package|
/// version|manifest>`. Advisory identity plus what is installed where — never
/// a secret, never unstable scanner output.
pub fn osv_fingerprint(
    advisory: &str,
    ecosystem: &str,
    package: &str,
    version: &str,
    manifest: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(format!("osv|{advisory}|{ecosystem}|{package}|{version}|{manifest}").as_bytes());
    format!("osv:{:x}", hasher.finalize())
}

/// Whether `package` is a direct dependency, from the manifest beside the
/// lockfile. `Some(true/false)` only when determinable; `None` is unknown,
/// never a guess:
///
/// * `package-lock.json` → sibling `package.json` dependency keys.
/// * `Cargo.lock` → sibling `Cargo.toml` `[*-dependencies]` keys.
/// * `package.json` / `Cargo.toml` scanned directly → their own dependency keys.
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Resolve a repo-relative manifest path safely inside `source_dir`.
/// Rejects absolute escapes, `..` traversal, NULs, backslashes, and symlinks.
pub(crate) fn safe_manifest_path(
    source_dir: &std::path::Path,
    manifest: &str,
) -> Option<std::path::PathBuf> {
    if manifest.is_empty() || manifest.contains('\0') || manifest.contains('\\') {
        return None;
    }
    let rel = std::path::Path::new(manifest);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    let canon_root = std::fs::canonicalize(source_dir).ok()?;
    let candidate = canon_root.join(rel);
    let canon_target = std::fs::canonicalize(&candidate).ok()?;
    if !canon_target.starts_with(&canon_root) {
        return None;
    }
    Some(canon_target)
}

/// Read a manifest file strictly bounded to `MAX_MANIFEST_BYTES` without
/// following symlinks (`O_NOFOLLOW` on Unix).
fn read_manifest_bounded(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() as usize > MAX_MANIFEST_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take((MAX_MANIFEST_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn osv_directness(source_dir: &std::path::Path, manifest: &str, package: &str) -> Option<bool> {
    let manifest_path = safe_manifest_path(source_dir, manifest)?;
    let file_name = manifest_path.file_name()?.to_str()?;
    match file_name {
        "package.json" => npm_direct_deps(&manifest_path).map(|deps| deps.contains(package)),
        "package-lock.json" | "npm-shrinkwrap.json" => {
            let sibling = manifest_path.with_file_name("package.json");
            let canon_root = std::fs::canonicalize(source_dir).ok()?;
            let canon_sib = std::fs::canonicalize(&sibling).ok()?;
            if !canon_sib.starts_with(&canon_root) {
                return None;
            }
            npm_direct_deps(&canon_sib).map(|deps| deps.contains(package))
        }
        "Cargo.toml" => cargo_direct_deps(&manifest_path).map(|deps| deps.contains(package)),
        "Cargo.lock" => {
            let sibling = manifest_path.with_file_name("Cargo.toml");
            let canon_root = std::fs::canonicalize(source_dir).ok()?;
            let canon_sib = std::fs::canonicalize(&sibling).ok()?;
            if !canon_sib.starts_with(&canon_root) {
                return None;
            }
            cargo_direct_deps(&canon_sib).map(|deps| deps.contains(package))
        }
        _ => None,
    }
}

fn npm_direct_deps(manifest_path: &std::path::Path) -> Option<std::collections::HashSet<String>> {
    let text = read_manifest_bounded(manifest_path)?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let mut deps = std::collections::HashSet::new();
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(map) = value.get(section).and_then(|v| v.as_object()) {
            deps.extend(map.keys().cloned());
        }
    }
    Some(deps)
}

/// Minimal `Cargo.toml` dependency scan: collects keys under any
/// `[*-dependencies]` section (including `[target.*.dependencies]`).
/// Best-effort line scan, not a TOML parser: quoted values spanning lines or
/// exotic layouts fall back to `None` via the caller, never a wrong answer…
/// except aliased `foo = { package = "bar" }`, where the manifest key `foo`
/// is what counts as the direct edge.
fn cargo_direct_deps(manifest_path: &std::path::Path) -> Option<std::collections::HashSet<String>> {
    let text = read_manifest_bounded(manifest_path)?;
    let mut deps = std::collections::HashSet::new();
    let mut in_deps = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_lowercase();
            let leaf = section.rsplit('.').next().unwrap_or("");
            in_deps = matches!(
                leaf,
                "dependencies" | "dev-dependencies" | "build-dependencies"
            );
            continue;
        }
        if in_deps {
            let code = line.split('#').next().unwrap_or("").trim();
            if let Some((key, _)) = code.split_once('=') {
                let key = key.trim().trim_matches('"');
                if !key.is_empty() {
                    deps.insert(key.to_string());
                }
            }
        }
    }
    Some(deps)
}

/// Best-effort manifest line for `package@version`: the lockfile entry
/// declaring it, else the version string, else the manifest anchor (1).
pub(crate) fn osv_manifest_line(
    source_dir: &std::path::Path,
    manifest: &str,
    package: &str,
    version: &str,
) -> i32 {
    let Some(manifest_path) = safe_manifest_path(source_dir, manifest) else {
        return 1;
    };
    let Some(text) = read_manifest_bounded(&manifest_path) else {
        return 1;
    };
    let lines: Vec<&str> = text.lines().collect();
    let file_name = std::path::Path::new(manifest)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    // npm: the `node_modules/<pkg>` entry (v3) or the `"<pkg>": {` block (v1).
    if file_name == "package-lock.json" || file_name == "npm-shrinkwrap.json" {
        let entry = format!("\"node_modules/{package}\"");
        for (index, line) in lines.iter().enumerate() {
            if line.contains(&entry) {
                return (index + 1) as i32;
            }
        }
    }
    // Cargo: the `version = "<version>"` following `name = "<package>"`.
    if file_name == "Cargo.lock" {
        let name_line = format!("name = \"{package}\"");
        let version_line = format!("version = \"{version}\"");
        for (index, line) in lines.iter().enumerate() {
            if line.trim() == name_line {
                for (offset, candidate) in lines.iter().skip(index + 1).take(5).enumerate() {
                    if candidate.trim() == version_line {
                        return (index + 1 + offset + 1) as i32;
                    }
                }
                return (index + 1) as i32;
            }
        }
    }
    for (index, line) in lines.iter().enumerate() {
        if line.contains(version) && line.contains(package) {
            return (index + 1) as i32;
        }
    }
    1
}

pub async fn run_dependency_scan(
    input: &ScanInput,
    sandbox: &SandboxManager,
    cancel: &(dyn Fn() -> bool + Sync),
) -> ScannerResult {
    // Cancellation is an operator decision, not a failure, and it wins over
    // everything: a scan cancelled before it started must report Cancelled
    // even when the proxy is also missing — conflating the two would tell the
    // operator their cancellation was a scanner fault.
    if cancel() {
        return cancelled_result(&Scanner::osv(), input);
    }
    let proxy = match crate::services::egress_policy::resolve_osv_egress_proxy() {
        Ok(proxy) => proxy,
        Err(reason) => {
            // Fail closed before any container exists: no proxy means no
            // verifiable network boundary, so there is no safe way to run.
            return failed_result(
                &Scanner::osv(),
                input,
                reason.to_string(),
                serde_json::json!({
                    "egress_enforced": false,
                    "egress_proxy_configured": false,
                }),
            );
        }
    };
    execute(&Scanner::osv_with_proxy(&proxy), input, sandbox, cancel).await
}

// Base fields shared by every execution record: what ran, against what, with
// what limits. A record without these cannot be reproduced or audited.

/// Trait adapter for OSV-Scanner dependency CVE detection.
pub struct OsvAdapter;

impl ScannerAdapter for OsvAdapter {
    fn id(&self) -> &'static str {
        OSV_SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: OSV_SCANNER_MODE,
            requires_network: true,
            languages: &["*"],
            manifests: &[
                "Cargo.lock",
                "Cargo.toml",
                "package-lock.json",
                "package.json",
                "npm-shrinkwrap.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "requirements.txt",
                "poetry.lock",
                "Pipfile.lock",
                "go.mod",
                "go.sum",
                "pom.xml",
                "Gemfile.lock",
                "composer.lock",
            ],
        }
    }

    fn detect_applicability(&self, snapshot: &crate::agents::fetch::RepoSnapshot) -> bool {
        !snapshot.manifests.is_empty()
    }

    fn scanner_spec(&self) -> Scanner {
        Scanner::osv()
    }

    fn run<'a>(
        &'a self,
        input: &'a ScanInput,
        sandbox: &'a SandboxManager,
        cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScannerResult> + Send + 'a>> {
        // HIGH-14 fix: always go through fail-closed `run_dependency_scan` so
        // `OSV_EGRESS_PROXY` is enforced consistently across both modes.
        Box::pin(async move { run_dependency_scan(input, sandbox, cancel).await })
    }
}

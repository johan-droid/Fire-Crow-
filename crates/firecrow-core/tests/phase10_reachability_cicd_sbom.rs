use firecrow_core::analysis::{
    annotate_osv_reachability, classify_dependency_reachability, index_repository,
    parse_manifest_scopes, ReachabilityClass,
};
use firecrow_core::cicd::{analyze_dockerfile, analyze_github_workflow};
use firecrow_core::fingerprint::stable_fingerprint;
use firecrow_core::sbom::generate_cyclonedx_for_repo;
use firecrow_core::{ConfidenceBand, Finding, Policy, Severity};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn temp_fixture(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fc-phase10-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

fn reachability_fixture() -> PathBuf {
    let root = temp_fixture("reach");
    write(
        &root,
        "package.json",
        r#"{
  "name": "reach-fixture",
  "dependencies": {
    "lodash": "^4.17.21",
    "@scope/pkg": "1.0.0"
  },
  "devDependencies": {
    "jest": "^29.0.0",
    "dev-only-tool": "^1.0.0"
  }
}"#,
    );
    write(
        &root,
        "package-lock.json",
        r#"{
  "name": "reach-fixture",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "reach-fixture"},
    "node_modules/lodash": {"version": "4.17.21"},
    "node_modules/@scope/pkg": {"version": "1.0.0"},
    "node_modules/jest": {"version": "29.0.0", "dev": true},
    "node_modules/dev-only-tool": {"version": "1.0.0", "dev": true},
    "node_modules/transitive-only": {"version": "2.3.4"}
  }
}"#,
    );
    write(
        &root,
        "src/app.ts",
        "import express from \"express\";\nimport { helper } from \"./helper\";\nimport _ from \"lodash\";\n\nexport const GET = async (_req: Request) => {\n  helper();\n  return _.chunk([1, 2], 1);\n};\n",
    );
    write(
        &root,
        "src/helper.ts",
        "import axios from \"axios\";\nexport function helper() {\n  return axios;\n}\n",
    );
    write(
        &root,
        "src/orphan.ts",
        "import leftPad from \"left-pad\";\nexport const value = leftPad(\"x\", 2);\n",
    );
    write(
        &root,
        "tests/app.test.ts",
        "import { describe } from \"jest\";\ndescribe(\"x\", () => {});\n",
    );
    write(
        &root,
        "src/legacy.js",
        "const moment = require(\"moment\");\nmodule.exports = moment;\n",
    );
    root
}

#[test]
fn tree_sitter_index_extracts_imports_exports_and_entrypoints() {
    let root = reachability_fixture();
    let index = index_repository(&root, &Policy::default());

    let app = index.files.get("src/app.ts").expect("src/app.ts indexed");
    assert!(!app.is_test);
    assert!(app
        .entry_points
        .iter()
        .any(|e| e.kind == "exported_handler"));
    assert!(app.exports.contains(&"GET".to_string()));
    let lodash_import = app
        .imports
        .iter()
        .find(|i| i.package_name == "lodash")
        .expect("lodash import extracted");
    assert_eq!(lodash_import.line, 3);
    assert_eq!(lodash_import.file_path, "src/app.ts");

    let helper = index.files.get("src/helper.ts").expect("helper indexed");
    assert!(helper.imports.iter().any(|i| i.package_name == "axios"));
    assert!(index.reachable_from_entrypoints.contains("src/app.ts"));
    assert!(
        index.reachable_from_entrypoints.contains("src/helper.ts"),
        "relative import chain from entry point must be reachable"
    );
    assert!(!index.reachable_from_entrypoints.contains("src/orphan.ts"));
    assert!(index.files.get("tests/app.test.ts").unwrap().is_test);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dependency_reachability_classifies_all_four_states_deterministically() {
    let root = reachability_fixture();
    let index = index_repository(&root, &Policy::default());
    let scopes = parse_manifest_scopes(&root);

    let lodash = classify_dependency_reachability("lodash", &index, &scopes);
    assert_eq!(lodash.classification, ReachabilityClass::ReachableProd);
    assert_eq!(lodash.evidence_locations, vec!["src/app.ts:3"]);

    let axios = classify_dependency_reachability("axios", &index, &scopes);
    assert_eq!(axios.classification, ReachabilityClass::ReachableProd);
    assert_eq!(axios.evidence_locations, vec!["src/helper.ts:1"]);

    let orphan = classify_dependency_reachability("left-pad", &index, &scopes);
    assert_eq!(orphan.classification, ReachabilityClass::ImportedUnverified);
    assert_eq!(orphan.evidence_locations, vec!["src/orphan.ts:1"]);

    let legacy = classify_dependency_reachability("moment", &index, &scopes);
    assert_eq!(legacy.classification, ReachabilityClass::ImportedUnverified);
    assert_eq!(legacy.evidence_locations, vec!["src/legacy.js:1"]);

    let transitive = classify_dependency_reachability("transitive-only", &index, &scopes);
    assert_eq!(transitive.classification, ReachabilityClass::TransitiveOnly);
    assert!(transitive.evidence_locations.is_empty());

    let jest = classify_dependency_reachability("jest", &index, &scopes);
    assert_eq!(jest.classification, ReachabilityClass::DevOrTestOnly);
    assert_eq!(jest.evidence_locations, vec!["tests/app.test.ts:1"]);

    let dev_only = classify_dependency_reachability("dev-only-tool", &index, &scopes);
    assert_eq!(dev_only.classification, ReachabilityClass::DevOrTestOnly);
    assert!(dev_only.evidence_locations.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn annotate_osv_reachability_preserves_raw_cvss_and_severity() {
    let root = reachability_fixture();
    let index = index_repository(&root, &Policy::default());
    let scopes = parse_manifest_scopes(&root);

    let make = |pkg: &str| {
        let mut meta = BTreeMap::new();
        meta.insert("package".into(), serde_json::json!(pkg));
        meta.insert("cvss".into(), serde_json::json!(9.8));
        Finding {
            fingerprint: stable_fingerprint("package-lock.json", "OSV-TEST", Some("CWE-1395"), pkg),
            scanner: "osv".into(),
            rule_id: "OSV-TEST".into(),
            title: format!("vulnerable {pkg}"),
            description: String::new(),
            severity: Severity::Critical,
            confidence: ConfidenceBand::High,
            file_path: "package-lock.json".into(),
            line_number: 1,
            cwe_id: Some("CWE-1395".into()),
            owasp_category: None,
            evidence: pkg.into(),
            remediation: None,
            references: Vec::new(),
            metadata: meta,
        }
    };

    let mut findings = vec![make("lodash"), make("transitive-only"), make("jest")];
    annotate_osv_reachability(&mut findings, &index, &scopes);

    assert_eq!(findings[0].metadata["reachability"], "REACHABLE_PROD");
    assert_eq!(
        findings[0].metadata["reachability_evidence"],
        serde_json::json!(["src/app.ts:3"])
    );
    assert_eq!(
        findings[0].severity,
        Severity::Critical,
        "raw severity preserved"
    );
    assert_eq!(findings[0].metadata["raw_cvss"], 9.8);
    assert_eq!(findings[0].metadata["effective_risk_score"], 9.8);

    assert_eq!(findings[1].metadata["reachability"], "TRANSITIVE_ONLY");
    assert_eq!(findings[1].severity, Severity::Critical);
    assert_eq!(findings[1].metadata["raw_cvss"], 9.8);
    assert_eq!(findings[1].metadata["effective_risk_score"], 5.39);

    assert_eq!(findings[2].metadata["reachability"], "DEV_OR_TEST_ONLY");
    assert_eq!(findings[2].severity, Severity::Critical);
    assert_eq!(findings[2].metadata["effective_risk_score"], 2.45);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn github_workflow_detects_all_attack_patterns_and_clean_on_hardened() {
    let vulnerable = r#"
name: Dangerous
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: evil/action@v1
      - name: greet
        run: echo "${{ github.event.issue.title }}"
"#;
    let findings = analyze_github_workflow(".github/workflows/danger.yml", vulnerable);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"cicd.gha.pull-request-target-checkout"),
        "missing pull_request_target checkout: {rules:?}"
    );
    assert!(
        rules.contains(&"cicd.gha.script-injection"),
        "missing script injection: {rules:?}"
    );
    assert!(
        rules.contains(&"cicd.gha.unpinned-action"),
        "missing unpinned action: {rules:?}"
    );
    assert!(
        rules.contains(&"cicd.gha.missing-or-write-all-permissions"),
        "missing permissions finding: {rules:?}"
    );

    let missing_perms = r#"
name: No Permissions
on: [pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 1
"#;
    let perms_findings = analyze_github_workflow(".github/workflows/perms.yml", missing_perms);
    assert_eq!(perms_findings.len(), 1);
    assert_eq!(
        perms_findings[0].rule_id,
        "cicd.gha.missing-or-write-all-permissions"
    );

    let hardened = r#"
name: Hardened
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: safe
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
"#;
    let clean = analyze_github_workflow(".github/workflows/hardened.yml", hardened);
    assert!(
        clean.is_empty(),
        "hardened workflow produced false positives: {clean:?}"
    );
}

#[test]
fn dockerfile_detects_root_remote_add_and_secret_arg_env_with_zero_fp() {
    let vulnerable = r#"
FROM ubuntu:22.04
ADD https://example.com/tool.tar.gz /tmp/tool.tar.gz
ARG API_TOKEN=supersecret
ENV SECRET_KEY=abc
CMD ["bash"]
"#;
    let findings = analyze_dockerfile("Dockerfile", vulnerable);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"cicd.docker.runs-as-root"), "got {rules:?}");
    assert!(rules.contains(&"cicd.docker.remote-add"), "got {rules:?}");
    assert!(
        rules.contains(&"cicd.docker.secret-in-arg-env"),
        "got {rules:?}"
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.rule_id == "cicd.docker.secret-in-arg-env")
            .count(),
        2
    );

    let explicit_root = "FROM node:22-alpine\nUSER root\n";
    let root_findings = analyze_dockerfile("Dockerfile", explicit_root);
    assert!(root_findings
        .iter()
        .any(|f| f.rule_id == "cicd.docker.runs-as-root"));

    let hardened = r#"
FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
FROM node:22-alpine
RUN adduser -D app
WORKDIR /app
COPY --from=build /app /app
USER app
ENTRYPOINT ["node", "server.js"]
"#;
    let clean = analyze_dockerfile("Dockerfile", hardened);
    assert!(
        clean.is_empty(),
        "hardened Dockerfile false positives: {clean:?}"
    );
}

#[test]
fn cyclonedx_1_5_export_is_deterministic_and_well_formed() {
    let root = reachability_fixture();
    let first = generate_cyclonedx_for_repo(&root).unwrap();
    let second = generate_cyclonedx_for_repo(&root).unwrap();
    assert_eq!(first, second, "SBOM export must be byte-deterministic");

    let bom: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.5");
    assert_eq!(bom["version"], 1);
    assert_eq!(
        bom["$schema"],
        "http://cyclonedx.org/schema/bom-1.5.schema.json"
    );
    let serial = bom["serialNumber"].as_str().unwrap();
    assert!(serial.starts_with("urn:uuid:"));
    assert_eq!(serial.len(), 45);
    let uuid_part = &serial["urn:uuid:".len()..];
    assert_eq!(uuid_part.chars().filter(|c| *c == '-').count(), 4);
    assert!(uuid_part.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));

    let components = bom["components"].as_array().unwrap();
    assert!(!components.is_empty());
    let mut refs: Vec<&str> = Vec::new();
    for c in components {
        assert_eq!(c["type"], "library");
        let name = c["name"].as_str().unwrap();
        assert!(!c["version"].as_str().unwrap().is_empty());
        let purl = c["purl"].as_str().unwrap();
        assert!(purl.starts_with("pkg:npm/"));
        assert_eq!(
            c["scope"].as_str().unwrap(),
            if name == "jest" || name == "dev-only-tool" {
                "optional"
            } else {
                "required"
            }
        );
        assert_eq!(c["bom-ref"], purl);
        refs.push(purl);
    }
    let lodash = components
        .iter()
        .find(|c| c["name"] == "lodash")
        .expect("lodash component present");
    assert_eq!(lodash["version"], "4.17.21");
    assert_eq!(lodash["purl"], "pkg:npm/lodash@4.17.21");
    let scoped = components
        .iter()
        .find(|c| c["name"] == "@scope/pkg")
        .expect("scoped component present");
    assert_eq!(scoped["purl"], "pkg:npm/%40scope/pkg@1.0.0");

    let sorted_refs: Vec<&str> = {
        let mut sorted = refs.clone();
        sorted.sort();
        sorted
    };
    assert_eq!(
        refs, sorted_refs,
        "components must be sorted deterministically"
    );
    let deps = bom["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 1);
    let root_name = root.file_name().unwrap().to_string_lossy();
    assert_eq!(deps[0]["ref"], format!("pkg:generic/{root_name}"));
    let depends_on: Vec<&str> = deps[0]["dependsOn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(depends_on, sorted_refs);

    let _ = std::fs::remove_dir_all(&root);
}

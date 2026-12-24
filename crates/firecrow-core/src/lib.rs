//! `firecrow-core` — Zero-server deterministic security analysis engine.
//!
//! Contains zero Axum, SQLx, HTTP server, or LLM dependencies.

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod analysis;
pub mod attack_graph;
pub mod autofix;
pub mod baseline;
pub mod cicd;
pub mod engine;
pub mod fingerprint;
pub mod policy;
pub mod remediation;
pub mod sarif;
pub mod sbom;
pub mod scanners;
pub mod types;

pub use analysis::{
    adjust_risk_score, annotate_osv_reachability, classify_dependency_reachability, index_file,
    index_repository, parse_manifest_scopes, ReachabilityClass, ReachabilityResult, RepoIndex,
};
pub use attack_graph::build_attack_graph;
pub use autofix::{apply_verified_fixes, AutofixError, FixProposal, FixResult};
pub use baseline::{diff_against_baseline, load_baseline_fingerprints, BaselineDiff, BaselineFile};
pub use cicd::{analyze_dockerfile, analyze_github_workflow, CicdScanner};
pub use engine::{scan_directory, ScanExecution, ScanOptions};
pub use fingerprint::{
    has_known_secret_prefix, is_test_or_fixture_path, normalized_context_hash, redact_secret,
    shannon_entropy, stable_fingerprint,
};
pub use policy::{glob_to_regex, Policy, PolicyError, PolicyOutcome, ScannerToggles, Suppression};
pub use remediation::build_remediation_plan;
pub use sarif::{render_json, render_markdown, render_sarif, render_table};
pub use sbom::{
    extract_components_from_repo, generate_cyclonedx_for_repo, make_purl, render_cyclonedx_1_5,
    SbomComponent,
};
pub use types::*;

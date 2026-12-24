//! Deterministic Tree-sitter AST static indexing and dependency reachability.

pub mod index;
pub mod reachability;

pub use index::{
    index_file, index_repository, normalize_package_name, EntryPoint, FileIndex, ImportRef,
    LanguageKind, RepoIndex,
};
pub use reachability::{
    adjust_risk_score, annotate_osv_reachability, classify_dependency_reachability,
    parse_manifest_scopes, ManifestScopes, ReachabilityClass, ReachabilityResult,
};

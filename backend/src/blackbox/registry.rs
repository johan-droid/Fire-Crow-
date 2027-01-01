//! Black Box 1.0 — Canonical Scanner Registry.
//!
//! Single source of truth for registered deterministic scanner adapters,
//! ordered from lightest in-process Rust engines to heavier external tools
//! so Render Free (512 MB RAM, sequential execution) runs high-signal,
//! low-memory engines first.

use crate::scanners::{
    CicdAdapter, GitleaksAdapter, NativeAdapter, OsvAdapter, ScannerAdapter, ScannerDescriptor,
    SemgrepAdapter, TrivyAdapter,
};
use std::sync::Arc;

/// Canonical execution order for all registered Black Box 1.0 scanners.
pub const REGISTRY_SCANNER_NAMES: [&str; 6] =
    ["native", "cicd", "gitleaks", "osv", "semgrep", "trivy"];

/// Instantiate the default deterministic Docker-free scanner suite.
pub fn default_adapters() -> Vec<Arc<dyn ScannerAdapter>> {
    vec![
        Arc::new(NativeAdapter),
        Arc::new(CicdAdapter),
        Arc::new(GitleaksAdapter),
        Arc::new(OsvAdapter),
        Arc::new(SemgrepAdapter),
        Arc::new(TrivyAdapter),
    ]
}

/// Return the canonical ordered list of scanner IDs.
pub fn registered_scanner_names() -> &'static [&'static str] {
    &REGISTRY_SCANNER_NAMES
}

/// Resolve a single registered adapter by its stable ID.
pub fn adapter_by_id(id: &str) -> Option<Arc<dyn ScannerAdapter>> {
    default_adapters()
        .into_iter()
        .find(|adapter| adapter.id() == id)
}

/// Build capability/identity descriptors for all registered adapters.
pub fn registered_descriptors() -> Vec<ScannerDescriptor> {
    default_adapters()
        .iter()
        .map(|adapter| ScannerDescriptor::from_adapter(adapter.as_ref()))
        .collect()
}

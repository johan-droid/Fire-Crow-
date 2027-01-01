//! Black Box 1.0 — Unified scanner execution boundary for Firecrow.
//!
//! Consolidates scanner discovery, resource-aware admission control,
//! subprocess/in-process execution, failure classification, cross-scanner
//! deduplication, normalization, reachability enrichment, and progress
//! reporting behind one modular orchestration interface.
//!
//! Internal modules stay small and focused (no monolith):
//! - [`registry`]   — Canonical Scanner Registry (single ordered catalog)
//! - [`classifier`] — Unified Error & Failure Classifier (`failure != clean`)
//! - [`aggregator`] — Result Normalizer & Finding Aggregator
//! - [`engine`]     — Resource-aware Scan Orchestrator & Persistence wiring

pub mod aggregator;
pub mod classifier;
pub mod engine;
pub mod registry;

pub use aggregator::{
    aggregate_and_normalize, deduplicate_cross_scanner_findings, finding_in_changed_scope,
    normalize_scope_path, AggregationOutput,
};
pub use classifier::{classify_result, ClassifiedScannerOutcome, FailureClass};
pub use engine::{BlackBoxEngine, BlackBoxRequest, BlackBoxResult, ExecutionMetrics};
pub use registry::{
    adapter_by_id, default_adapters, registered_descriptors, registered_scanner_names,
    REGISTRY_SCANNER_NAMES,
};

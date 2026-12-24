//! Deterministic CycloneDX 1.5 SBOM export for a job execution.

use super::require_owned_job;
use crate::error::{AppError, Result};
use axum::extract::{Path, State};
use axum::response::Response;
use firecrow_core::sbom::{make_purl, render_cyclonedx_1_5, SbomComponent};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Project dependency findings onto CycloneDX components. Only packages the
/// canonical audit actually observed are emitted — never invented entries.
pub fn components_from_audit(
    audit: &crate::schemas::canonical_audit::CanonicalAudit,
) -> Vec<SbomComponent> {
    let mut map: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for finding in &audit.findings {
        let meta = &finding.scanner_metadata;
        let Some(name) = meta.get("package").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(version) = meta.get("installed_version").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.trim().is_empty() || version.trim().is_empty() {
            continue;
        }
        let ecosystem = meta
            .get("ecosystem")
            .and_then(|v| v.as_str())
            .unwrap_or("generic")
            .to_ascii_lowercase();
        let purl = make_purl(&ecosystem, name, version);
        let scope = match meta.get("direct").and_then(|v| v.as_bool()) {
            Some(false) => "required",
            _ => "required",
        };
        map.entry(purl.clone()).or_insert_with(|| SbomComponent {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
            purl,
            scope: scope.to_string(),
        });
    }
    map.into_values().collect()
}

pub fn render_sbom_for_audit(
    audit: &crate::schemas::canonical_audit::CanonicalAudit,
) -> Result<String> {
    let target = if !audit.repo_name.trim().is_empty() {
        audit.repo_name.as_str()
    } else if !audit.repository_url.trim().is_empty() {
        audit.repository_url.as_str()
    } else {
        "firecrow-audit"
    };
    render_cyclonedx_1_5(target, &components_from_audit(audit))
        .map_err(|e| AppError::Internal(format!("failed rendering CycloneDX SBOM: {e}")))
}

pub fn sbom_response(body: String) -> Response {
    axum::response::Response::builder()
        .status(200)
        .header(
            "Content-Type",
            "application/vnd.cyclonedx+json; charset=utf-8",
        )
        .header(
            "Content-Disposition",
            "attachment; filename=\"firecrow-sbom.cdx.json\"",
        )
        .body(axum::body::Body::from(body))
        .unwrap()
}

async fn serve_sbom(
    state: Arc<crate::AppState>,
    job_id: String,
    user_id: String,
    execution_id: Option<String>,
) -> Result<Response> {
    let _job = require_owned_job(state.pool(), &job_id, &user_id).await?;
    let Some(source) = crate::orchestrator::execution::reconstruct_report_source(
        state.pool(),
        &job_id,
        execution_id.as_deref(),
    )
    .await?
    else {
        return Err(AppError::NotFound("SBOM not found".into()));
    };
    let body = render_sbom_for_audit(&source.audit)?;
    Ok(sbom_response(body))
}

/// Latest execution's CycloneDX 1.5 SBOM for an owned job.
pub async fn download_sbom(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Response> {
    serve_sbom(state, job_id, user.user_id, None).await
}

/// CycloneDX 1.5 SBOM for a specific historical execution.
pub async fn download_execution_sbom(
    State(state): State<Arc<crate::AppState>>,
    Path((job_id, execution_id)): Path<(String, String)>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Response> {
    serve_sbom(state, job_id, user.user_id, Some(execution_id)).await
}

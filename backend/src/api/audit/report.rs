use super::require_owned_job;
use super::status::ReportFormat;
use crate::error::{AppError, Result};
use axum::extract::{Path, Query, State};
use axum::Json;
use std::sync::Arc;

fn report_response(format: ReportFormat, body: String) -> axum::response::Response {
    let mut builder = axum::response::Response::builder()
        .status(200)
        .header("Content-Type", format.content_type());

    if matches!(format, ReportFormat::Html) {
        builder = builder
            .header(
                "Content-Disposition",
                "attachment; filename=\"firecrow-audit-report.html\"",
            )
            .header(
                "Content-Security-Policy",
                "sandbox; default-src 'none'; style-src 'unsafe-inline';",
            );
    } else if matches!(format, ReportFormat::Sarif) {
        builder = builder.header(
            "Content-Disposition",
            "attachment; filename=\"firecrow-audit-report.sarif\"",
        );
    } else if matches!(format, ReportFormat::Sbom) {
        builder = builder.header(
            "Content-Disposition",
            "attachment; filename=\"firecrow-sbom.cdx.json\"",
        );
    }

    builder.body(axum::body::Body::from(body)).unwrap()
}

/// Latest finalized report for a job.
pub async fn download_report(
    State(state): State<Arc<crate::AppState>>,
    Path(job_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
    Query(query): Query<crate::schemas::audit_api::ReportQuery>,
) -> Result<axum::response::Response> {
    serve_report(
        state,
        job_id,
        user.user_id,
        None,
        ReportFormat::from_query(&query)?,
    )
    .await
}

/// Report for a specific (historical) execution of a job.
pub async fn download_execution_report(
    State(state): State<Arc<crate::AppState>>,
    Path((job_id, execution_id)): Path<(String, String)>,
    user: crate::middleware::auth::AuthenticatedUser,
    Query(query): Query<crate::schemas::audit_api::ReportQuery>,
) -> Result<axum::response::Response> {
    serve_report(
        state,
        job_id,
        user.user_id,
        Some(execution_id),
        ReportFormat::from_query(&query)?,
    )
    .await
}

/// Serve a report for a job the caller owns.
///
/// The persisted report is preferred because it was committed atomically with
/// the execution and is therefore byte-stable. If it is absent, the report is
/// rebuilt deterministically from the execution's canonical audit — the same
/// source of truth, never a fresh read of the database's findings. A running or
/// report-less execution surfaces as a conflict, never as an invented report.
async fn serve_report(
    state: Arc<crate::AppState>,
    job_id: String,
    user_id: String,
    execution_id: Option<String>,
    format: ReportFormat,
) -> Result<axum::response::Response> {
    let _job = require_owned_job(state.pool(), &job_id, &user_id).await?;

    if let Some(stored) = crate::orchestrator::execution::load_stored_report(
        state.pool(),
        &job_id,
        execution_id.as_deref(),
    )
    .await?
    {
        let body = match format {
            ReportFormat::Markdown => stored.markdown,
            ReportFormat::Json => stored.json.map(|value| {
                let mut rendered =
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string());
                rendered.push('\n');
                rendered
            }),
            ReportFormat::Html => stored.html,
            // SARIF 2.1.0 and CycloneDX 1.5 are rendered deterministically on
            // demand from the canonical audit so historical executions never
            // need re-migration.
            ReportFormat::Sarif | ReportFormat::Sbom => None,
        };
        if let Some(body) = body {
            return Ok(report_response(format, body));
        }
    }

    let Some(source) = crate::orchestrator::execution::reconstruct_report_source(
        state.pool(),
        &job_id,
        execution_id.as_deref(),
    )
    .await?
    else {
        return Err(AppError::NotFound("Report not found".into()));
    };
    let identity = crate::schemas::report::ExecutionIdentity {
        execution_id: source.execution_id.clone(),
        attempt_number: source.attempt_number,
    };
    let report = crate::schemas::report::build_report(&source.audit, &identity)
        .map_err(|error| AppError::Internal(error.to_string()))?;
    let body = match format {
        ReportFormat::Markdown => {
            crate::services::reporter::ReportGenerator::render_markdown(&report)?
        }
        ReportFormat::Json => crate::services::reporter::ReportGenerator::render_json(&report)?,
        ReportFormat::Html => crate::services::reporter::ReportGenerator::render_html(&report)?,
        ReportFormat::Sarif => crate::services::reporter::ReportGenerator::render_sarif(&report)?,
        ReportFormat::Sbom => super::sbom::render_sbom_for_audit(&source.audit)?,
    };
    Ok(report_response(format, body))
}

/// Deterministic cross-scanner correlation & attack-path graph for one
/// execution, derived strictly from its persisted canonical findings.
pub async fn get_execution_graph(
    State(state): State<Arc<crate::AppState>>,
    Path((job_id, execution_id)): Path<(String, String)>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<crate::services::attack_graph::AttackGraph>> {
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;
    let Some(source) = crate::orchestrator::execution::reconstruct_report_source(
        state.pool(),
        &job_id,
        Some(&execution_id),
    )
    .await?
    else {
        return Err(AppError::NotFound("Execution not found".into()));
    };
    let graph = crate::services::attack_graph::build_attack_graph(&source.audit.findings, None);
    Ok(Json(graph))
}

/// The validated AI narrative persisted for one execution of a job.
///
/// Only an already-validated narrative is ever stored, so serving it back
/// requires no re-validation and cannot introduce a claim the Phase 14
/// validator refused. Raw model output has no route to the client.
pub async fn download_execution_narrative(
    State(state): State<Arc<crate::AppState>>,
    Path((job_id, execution_id)): Path<(String, String)>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    // Ownership first: a caller must not learn that an execution exists for
    // somebody else's job.
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;
    // Execution-scoped: the lookup is keyed by the execution the caller named,
    // so a retried job can never return the wrong attempt's narrative. An
    // execution that belongs to another job simply does not resolve.
    let Some(stored) = crate::orchestrator::execution::load_ai_narrative(
        state.pool(),
        &job_id,
        Some(&execution_id),
    )
    .await?
    else {
        return Err(AppError::NotFound("AI narrative not found".into()));
    };
    Ok(Json(serde_json::json!({
        "execution_id": stored.execution_id,
        "attempt_number": stored.attempt_number,
        "narrative_schema_version": stored.narrative_schema_version,
        "narrative": stored.narrative,
    })))
}

/// Explain one execution, on explicit request.
///
/// A `POST` rather than an automatic step in the scan pipeline, because the
/// deterministic audit is already complete and valid without it. Fire Crow stays
/// fully functional when the AI provider is unavailable; this route is the only
/// place that can fail because of it, and its failure leaves the audit
/// untouched.
///
/// Idempotent: an execution that already has a narrative returns it unchanged
/// rather than paying for a second generation.
pub async fn generate_execution_narrative(
    State(state): State<Arc<crate::AppState>>,
    Path((job_id, execution_id)): Path<(String, String)>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    // Ownership first: never spend a model call, or reveal that an execution
    // exists, on somebody else's job.
    let _job = require_owned_job(state.pool(), &job_id, &user.user_id).await?;

    let model_config = crate::services::narrative::ModelConfig::from_settings(state.settings());
    // The transport is constructed *inside* the generation step, not here. An
    // unconfigured AI layer must not mask the answer to "does this execution
    // exist and is it yours": a missing credential is reported only once there
    // is a finalized report to explain.
    let settings = state.settings().clone();
    let generation_config = model_config.clone();
    let stored = crate::orchestrator::ai_narrative::ensure_ai_narrative(
        state.pool(),
        &job_id,
        &execution_id,
        &model_config,
        move |prompt| {
            let settings = settings.clone();
            let generation_config = generation_config.clone();
            async move {
                // Phase 4: AI enrichment is strictly opt-in and disabled by default.
                if !settings.ai_enrichment_enabled {
                    return Err(AppError::from(crate::error::GenerationError::NotConfigured));
                }
                // The Phase 15B boundary speaks AppError; the provider's own
                // failure classes are preserved rather than flattened to a string.
                let provider = crate::services::llm_provider::ProviderClient::from_model_config(
                    &generation_config,
                    crate::services::llm_provider::DEFAULT_BASE_URL,
                )
                .map_err(AppError::from)?;
                provider.complete(&prompt).await.map_err(AppError::from)
            }
        },
    )
    .await?;

    Ok(Json(serde_json::json!({
        "execution_id": stored.execution_id,
        "attempt_number": stored.attempt_number,
        "narrative_schema_version": stored.narrative_schema_version,
        "narrative": stored.narrative,
    })))
}

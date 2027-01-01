use crate::error::{AppError, Result};
use axum::{
    extract::{Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/artifacts/:artifact_id/download", get(download_artifact))
        .route("/artifacts/:artifact_id/legal-hold", post(set_legal_hold))
}

pub async fn download_artifact(
    State(state): State<Arc<crate::AppState>>,
    Path(artifact_id): Path<String>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<axum::response::Response> {
    let artifact: Option<crate::models::ArtifactObject> =
        sqlx::query_as::<_, crate::models::ArtifactObject>(
            "SELECT * FROM audit_artifacts WHERE id=$1 AND user_id=$2",
        )
        .bind(artifact_id)
        .bind(&user.user_id)
        .fetch_optional(state.pool())
        .await
        .map_err(AppError::Database)?;
    let artifact = artifact.ok_or_else(|| AppError::NotFound("Artifact not found".into()))?;
    let data = state
        .storage()
        .download_artifact(&artifact.storage_key)
        .await?;
    let safe_filename = std::path::Path::new(&artifact.file_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.bin")
        .replace(['"', '\r', '\n', ';'], "");

    axum::response::Response::builder()
        .status(200)
        .header(
            "Content-Type",
            artifact
                .mime_type
                .unwrap_or_else(|| "application/octet-stream".into()),
        )
        .header(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", safe_filename),
        )
        .header("Content-Security-Policy", "sandbox; default-src 'none'")
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(data))
        .map_err(|e| AppError::Internal(format!("failed building artifact response: {e}")))
}

#[derive(serde::Deserialize)]
pub struct LegalHoldQuery {
    pub hold: Option<bool>,
}

pub async fn set_legal_hold(
    State(state): State<Arc<crate::AppState>>,
    Path(artifact_id): Path<String>,
    Query(params): Query<LegalHoldQuery>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<serde_json::Value>> {
    let hold = params.hold.unwrap_or(true);
    let r = sqlx::query("UPDATE audit_artifacts SET legal_hold=$1 WHERE id=$2 AND user_id=$3")
        .bind(hold)
        .bind(artifact_id)
        .bind(&user.user_id)
        .execute(state.pool())
        .await
        .map_err(AppError::Database)?;
    if r.rows_affected() == 0 {
        return Err(AppError::NotFound("Artifact not found".into()));
    }
    Ok(Json(
        serde_json::json!({"status": "updated", "legal_hold": hold}),
    ))
}

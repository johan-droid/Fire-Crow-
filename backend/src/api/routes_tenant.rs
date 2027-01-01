use crate::error::{AppError, Result};
use crate::models::Tenant;
use crate::services::tenant_service::{TenantService, TenantUpdate};
use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/", get(list_tenants).post(create_tenant))
        .route("/:id", get(get_tenant).put(update_tenant))
        .route("/:id/deactivate", post(deactivate_tenant))
}

pub async fn list_tenants(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Result<Json<Vec<Tenant>>> {
    let tenants = if user.tenant_id.is_empty() {
        Vec::new()
    } else {
        let tenants = TenantService::list_for_tenant(state.pool(), &user.tenant_id).await?;
        // A deactivated tenant must not keep serving tenant data to members
        // holding still-valid user sessions.
        if tenants.iter().any(|t| !t.is_active) {
            return Err(AppError::Forbidden("Tenant is not active".into()));
        }
        tenants
    };
    Ok(Json(tenants))
}

pub async fn create_tenant(
    State(state): State<Arc<crate::AppState>>,
    _admin: crate::middleware::auth::AdminUser,
    Json(mut tenant): Json<Tenant>,
) -> Result<Json<Tenant>> {
    if tenant.id.is_empty() {
        tenant.id = uuid::Uuid::new_v4().to_string();
    }
    TenantService::create(state.pool(), tenant).await.map(Json)
}

pub async fn get_tenant(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<Tenant>> {
    if user.tenant_id.is_empty() || user.tenant_id != id {
        return Err(AppError::Forbidden("Tenant access denied".into()));
    }
    let t = TenantService::get_by_id(state.pool(), &id).await?;
    match t {
        Some(tenant) if !tenant.is_active => {
            Err(AppError::Forbidden("Tenant is not active".into()))
        }
        Some(tenant) => Ok(Json(tenant)),
        None => TenantService::get_by_slug(state.pool(), &id)
            .await?
            .filter(|tenant| tenant.is_active)
            .map(Json)
            .ok_or_else(|| AppError::NotFound("Tenant not found".into())),
    }
}

pub async fn update_tenant(
    State(state): State<Arc<crate::AppState>>,
    // Tenant-scoped administration: platform admins may update any tenant; a
    // tenant administrator may update only the tenant they belong to, and only
    // while that tenant is active.
    user: crate::middleware::auth::AuthenticatedUser,
    Path(id): Path<String>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<Tenant>> {
    crate::middleware::auth::authorize_tenant_admin(state.pool(), &user, &id).await?;
    let is_platform =
        crate::middleware::auth::is_platform_admin(state.pool(), &user.user_id).await?;
    let touches_privileged_fields = ["plan", "max_users", "max_storage_gb"]
        .iter()
        .any(|field| payload.get(*field).is_some_and(|v| !v.is_null()));
    if touches_privileged_fields && !is_platform {
        return Err(AppError::Forbidden(
            "Only platform administrators may modify plan or quota limits".into(),
        ));
    }

    let updates = TenantUpdate {
        name: payload
            .get("name")
            .and_then(|v| v.as_str())
            .map(String::from),
        domain: payload
            .get("domain")
            .and_then(|v| v.as_str())
            .map(String::from),
        plan: if is_platform {
            payload
                .get("plan")
                .and_then(|v| v.as_str())
                .map(String::from)
        } else {
            None
        },
        usecase: payload
            .get("usecase")
            .and_then(|v| v.as_str())
            .map(String::from),
        industry_type: payload
            .get("industry_type")
            .and_then(|v| v.as_str())
            .map(String::from),
        billing_email: payload
            .get("billing_email")
            .and_then(|v| v.as_str())
            .map(String::from),
        // P2-E (ZT-06-20): `as i32` truncates i64 silently; a huge value
        // wraps negative and a negative one is stored verbatim. Clamp to
        // 0..=i32::MAX before the cast so neither can happen.
        max_users: if is_platform {
            payload
                .get("max_users")
                .and_then(|v| v.as_i64())
                .map(|v| v.clamp(0, i32::MAX as i64) as i32)
        } else {
            None
        },
        max_storage_gb: if is_platform {
            payload
                .get("max_storage_gb")
                .and_then(|v| v.as_i64())
                .map(|v| v.clamp(0, i32::MAX as i64) as i32)
        } else {
            None
        },
    };

    TenantService::update(state.pool(), &id, &updates)
        .await?
        .map(Json)
        .ok_or_else(|| AppError::NotFound("Tenant not found".into()))
}

pub async fn deactivate_tenant(
    State(state): State<Arc<crate::AppState>>,
    // Same authority rule as update: platform admin, or the tenant's own
    // administrator while the tenant is still active.
    user: crate::middleware::auth::AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>> {
    crate::middleware::auth::authorize_tenant_admin(state.pool(), &user, &id).await?;
    let ok = TenantService::deactivate(state.pool(), &id).await?;
    if ok {
        Ok(Json(serde_json::json!({"status": "deactivated", "id": id})))
    } else {
        Err(AppError::NotFound("Tenant not found".into()))
    }
}

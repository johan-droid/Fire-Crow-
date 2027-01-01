use crate::error::{AppError, Result};
use crate::models::PrivacyAuditLog;

pub struct PrivacyAuditService;

impl PrivacyAuditService {
    pub async fn list_user_logs(
        pool: &sqlx::PgPool,
        user_id: &str,
    ) -> Result<Vec<PrivacyAuditLog>> {
        sqlx::query_as::<_, PrivacyAuditLog>(
            "SELECT * FROM privacy_audit_logs WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100"
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)
    }
}

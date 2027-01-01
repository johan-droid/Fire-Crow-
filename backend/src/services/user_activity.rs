use crate::error::{AppError, Result};
use crate::models::UserActivityEvent;

pub async fn list_user_activities(
    pool: &sqlx::PgPool,
    user_id: &str,
    limit: i64,
) -> Result<Vec<UserActivityEvent>> {
    let limit = limit.clamp(1, 200);
    sqlx::query_as::<_, UserActivityEvent>(
        "SELECT id, user_id, action, details_json, created_at FROM user_activity_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2"
    )
    .bind(user_id).bind(limit)
    .fetch_all(pool).await.map_err(AppError::Database)
}

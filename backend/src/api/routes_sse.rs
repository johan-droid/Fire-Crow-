use axum::{
    extract::{Path, State},
    response::sse::{Event, KeepAlive, Sse},
    routing::get,
    Router,
};
use futures::stream::Stream;
use std::{convert::Infallible, sync::Arc, time::Duration};

pub fn router() -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/job/:job_id", get(sse_job))
        .route("/dashboard", get(sse_dashboard))
}

/// Named scanner lifecycle events delivered on the job SSE stream. The state
/// is persisted before any event is published, and reconnect rehydrates the
/// full persisted state, so duplicate or out-of-order frames are safe.
pub const SCANNER_EVENTS: [&str; 9] = [
    "scanner_queued",
    "scanner_started",
    "scanner_stage_changed",
    "scanner_progress_changed",
    "scanner_completed",
    "scanner_failed",
    "scanner_unavailable",
    "scanner_cancelled",
    "scanner_skipped",
];

/// P1-I (ZT-01/02-24): re-check authorization while a long-lived SSE stream
/// stays open. The `AuthenticatedUser` extractor only authorizes at connect;
/// without this, a user deactivated, deleted, moved to another tenant, with a
/// deactivated tenant, or with a revoked token family keeps receiving events
/// until the client disconnects. Returns the user's current `tenant_id` when
/// still authorized, or `None` to terminate the stream.
async fn auth_still_valid(
    pool: &sqlx::PgPool,
    user_id: &str,
    token_family: &str,
) -> Option<String> {
    let row: Option<(bool, Option<chrono::NaiveDateTime>, Option<String>)> =
        sqlx::query_as("SELECT is_active, deleted_at, tenant_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .unwrap_or(None);
    let (is_active, deleted_at, current_tenant) = row?;
    if !is_active || deleted_at.is_some() {
        return None;
    }
    let current_tenant_id = current_tenant.unwrap_or_default();
    if !current_tenant_id.is_empty() {
        let tenant_active: Option<bool> =
            sqlx::query_scalar("SELECT is_active FROM tenants WHERE id = $1")
                .bind(&current_tenant_id)
                .fetch_optional(pool)
                .await
                .unwrap_or(None);
        if tenant_active != Some(true) {
            return None;
        }
    }
    let revoked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM token_revocations WHERE token_family = $1 AND expires_at > NOW()",
    )
    .bind(token_family)
    .fetch_one(pool)
    .await
    .unwrap_or(1); // fail closed: a failed revocation lookup ends the stream
    if revoked == 0 {
        Some(current_tenant_id)
    } else {
        None
    }
}

async fn revalidation_ticker() -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    ticker
}

/// Rehydrate the job + phases + backend-owned scanner progress into one payload.
async fn job_snapshot(
    pool: &sqlx::PgPool,
    job: &crate::models::AuditJob,
    phases: Vec<crate::models::PhaseLedgerModel>,
) -> serde_json::Value {
    let progress = crate::scanners::agent::load_progress(pool, &job.id, job.status.as_str())
        .await
        .ok();
    let scanners = progress
        .as_ref()
        .map(|p| p.scanners.clone())
        .unwrap_or_default();
    serde_json::json!({
        "job": crate::schemas::audit_api::JobResponse::from(job.clone()),
        "phases": phases,
        "scanners": scanners,
        "progress": progress,
    })
}

/// SSE stream for a single audit job — event-driven via tokio broadcast.
/// On connect it rehydrates persisted state (including per-scanner execution
/// rows), then emits real scanner lifecycle events and terminal completion.
async fn sse_job(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
    Path(job_id): Path<String>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let pool = state.pool().clone();
    let user_id = user.user_id.clone();
    let tenant_id = user.tenant_id.clone();
    let token_family = user.token_family.clone();
    let mut revalidate = revalidation_ticker().await;
    let mut rx = state.subscribe_job_updates();

    let stream = async_stream::stream! {
        let job_res: Result<Option<crate::models::AuditJob>, sqlx::Error> = sqlx::query_as::<_, crate::models::AuditJob>(
            "SELECT * FROM audit_jobs WHERE id=$1 AND (user_id=$2 OR (tenant_id IS NOT NULL AND tenant_id <> '' AND tenant_id=$3))",
        )
        .bind(&job_id)
        .bind(&user_id)
        .bind(&tenant_id)
        .fetch_optional(&pool)
        .await;

        let job = match job_res {
            Ok(Some(job)) => job,
            Ok(None) => {
                let evt = Event::default()
                    .event("error")
                    .data(r#"{"error":"job not found or access denied"}"#);
                yield Ok(evt);
                return;
            }
            Err(_) => {
                let evt = Event::default()
                    .event("error")
                    .data(r#"{"error":"temporarily unavailable"}"#);
                yield Ok(evt);
                return;
            }
        };

        let phases: Vec<crate::models::PhaseLedgerModel> =
            sqlx::query_as::<_, crate::models::PhaseLedgerModel>(
                "SELECT * FROM phase_ledger WHERE job_id=$1 ORDER BY started_at ASC",
            )
            .bind(&job_id)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

        let is_terminal = job.status.is_terminal();
        let payload = job_snapshot(&pool, &job, phases).await;
        let json_str = serde_json::to_string(&payload).unwrap_or_default();

        if is_terminal {
            yield Ok(Event::default().event("done").data(json_str.clone()));
            yield Ok(Event::default().event("audit_completed").data(json_str));
            return;
        }

        let evt = Event::default().event("update").data(json_str);
        yield Ok(evt);

        loop {
            tokio::select! {
                _ = revalidate.tick() => {
                    match auth_still_valid(&pool, &user_id, &token_family).await {
                        Some(current_tenant) if current_tenant == tenant_id => {}
                        _ => break,
                    }
                }
                msg = rx.recv() => match msg {
                Ok(event) => {
                    if event.job_id == job_id {
                        let payload = serde_json::json!({
                            "job": event.job,
                            "phases": event.phases,
                            "scanners": event.scanners,
                            "progress": event.progress,
                            "event": event.event,
                        });
                        let json_str = serde_json::to_string(&payload).unwrap_or_default();

                        if event.is_terminal {
                            yield Ok(Event::default().event("done").data(json_str.clone()));
                            yield Ok(Event::default().event("audit_completed").data(json_str));
                            break;
                        } else {
                            // Persisted scanner lifecycle events are delivered
                            // under their own names; everything else is `update`.
                            let name = if SCANNER_EVENTS.contains(&event.event.as_str()) {
                                event.event.as_str()
                            } else {
                                "update"
                            };
                            yield Ok(Event::default().event(name).data(json_str));
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Receiver fell behind; rehydrate from persisted state once.
                    let job: Option<crate::models::AuditJob> = sqlx::query_as::<_, crate::models::AuditJob>(
                        "SELECT * FROM audit_jobs WHERE id=$1 AND (user_id=$2 OR (tenant_id IS NOT NULL AND tenant_id <> '' AND tenant_id=$3))",
                    )
                    .bind(&job_id)
                    .bind(&user_id)
                    .bind(&tenant_id)
                    .fetch_optional(&pool)
                    .await
                    .unwrap_or(None);

                    if let Some(job) = job {
                        let phases: Vec<crate::models::PhaseLedgerModel> =
                            sqlx::query_as::<_, crate::models::PhaseLedgerModel>(
                                "SELECT * FROM phase_ledger WHERE job_id=$1 ORDER BY started_at ASC",
                            )
                            .bind(&job_id)
                            .fetch_all(&pool)
                            .await
                            .unwrap_or_default();

                        let is_term = job.status.is_terminal();
                        let payload = job_snapshot(&pool, &job, phases).await;
                        let json_str = serde_json::to_string(&payload).unwrap_or_default();

                        if is_term {
                            yield Ok(Event::default().event("done").data(json_str.clone()));
                            yield Ok(Event::default().event("audit_completed").data(json_str));
                            break;
                        } else {
                            yield Ok(Event::default().event("update").data(json_str));
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    break;
                }
                }
            }
        }
    };

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

/// SSE stream for dashboard — event-driven updates via broadcast channel.
async fn sse_dashboard(
    State(state): State<Arc<crate::AppState>>,
    user: crate::middleware::auth::AuthenticatedUser,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let pool = state.pool().clone();
    let user_id = user.user_id.clone();
    let tenant_id = user.tenant_id.clone();
    let token_family = user.token_family.clone();
    let mut revalidate = revalidation_ticker().await;
    let mut rx = state.subscribe_job_updates();

    let stream = async_stream::stream! {
        let jobs = match sqlx::query_as::<_, crate::models::AuditJob>(
            "SELECT * FROM audit_jobs WHERE user_id=$1 OR (tenant_id IS NOT NULL AND tenant_id <> '' AND tenant_id=$2) ORDER BY created_at DESC LIMIT 100",
        )
        .bind(&user_id)
        .bind(&tenant_id)
        .fetch_all(&pool)
        .await
        {
            Ok(rows) => rows,
            Err(_) => {
                yield Ok(Event::default()
                    .event("error")
                    .data(r#"{"error":"temporarily unavailable"}"#));
                return;
            }
        };

        let payload = serde_json::json!({
            "jobs": jobs.into_iter().map(crate::schemas::audit_api::JobResponse::from).collect::<Vec<_>>(),
            "ts": chrono::Utc::now().to_rfc3339(),
        });
        yield Ok(Event::default().event("dashboard").data(payload.to_string()));

        loop {
            tokio::select! {
                _ = revalidate.tick() => {
                    match auth_still_valid(&pool, &user_id, &token_family).await {
                        Some(current_tenant) if current_tenant == tenant_id => {}
                        _ => break,
                    }
                }
                msg = rx.recv() => match msg {
                Ok(event) => {
                    let same_tenant = !tenant_id.is_empty()
                        && event.tenant_id.as_deref() == Some(tenant_id.as_str());
                    // Coalesce high-frequency intermediate scanner stage ticks so
                    // dashboard tabs don't trigger a query storm on small Postgres pools.
                    let is_granular_tick = matches!(
                        event.event.as_str(),
                        "scanner_stage_changed" | "scanner_progress_changed"
                    );
                    if (event.user_id == user_id || same_tenant) && !is_granular_tick {
                        match sqlx::query_as::<_, crate::models::AuditJob>(
                            "SELECT * FROM audit_jobs WHERE user_id=$1 OR (tenant_id IS NOT NULL AND tenant_id <> '' AND tenant_id=$2) ORDER BY created_at DESC LIMIT 100",
                        )
                        .bind(&user_id)
                        .bind(&tenant_id)
                        .fetch_all(&pool)
                        .await
                        {
                            Ok(jobs) => {
                                let payload = serde_json::json!({
                                    "jobs": jobs.into_iter().map(crate::schemas::audit_api::JobResponse::from).collect::<Vec<_>>(),
                                    "ts": chrono::Utc::now().to_rfc3339(),
                                });
                                yield Ok(Event::default().event("dashboard").data(payload.to_string()));
                            }
                            Err(_) => {
                                yield Ok(Event::default()
                                    .event("error")
                                    .data(r#"{"error":"temporarily unavailable"}"#));
                            }
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let jobs: Vec<crate::models::AuditJob> = sqlx::query_as::<_, crate::models::AuditJob>(
                        "SELECT * FROM audit_jobs WHERE user_id=$1 OR (tenant_id IS NOT NULL AND tenant_id <> '' AND tenant_id=$2) ORDER BY created_at DESC LIMIT 100",
                    )
                    .bind(&user_id)
                    .bind(&tenant_id)
                    .fetch_all(&pool)
                    .await
                    .unwrap_or_default();

                    let payload = serde_json::json!({
                        "jobs": jobs.into_iter().map(crate::schemas::audit_api::JobResponse::from).collect::<Vec<_>>(),
                        "ts": chrono::Utc::now().to_rfc3339(),
                    });
                    yield Ok(Event::default().event("dashboard").data(payload.to_string()));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    break;
                }
                }
            }
        }
    };

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

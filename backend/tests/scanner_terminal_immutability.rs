//! DEF-04 regression suite: strict terminal immutability on `scanner_executions`.
//!
//! Covers all 8 required invariants against migration
//! `20261225000002_strict_scanner_execution_immutability.sql`:
//! 1. Completed rows cannot be modified.
//! 2. Failed rows cannot be modified.
//! 3. Cancelled rows cannot be modified.
//! 4. Skipped rows cannot be modified.
//! 5. Unavailable rows cannot be modified.
//! 6. Legal non-terminal transitions still work.
//! 7. Worker recovery (`reap_abandoned_execution`) still works and leaves
//!    already-terminal scanner rows untouched.
//! 8. Retries create a new attempt (`attempt_number = 2`) instead of reopening
//!    a terminal execution row.

mod support;

use firecrow_backend::orchestrator::execution::{begin_execution, reap_abandoned_execution};
use sqlx::PgPool;

async fn insert_scanner_row(
    pool: &PgPool,
    audit_execution_id: &str,
    job_id: &str,
    scanner_name: &str,
    attempt_number: i32,
    status: &str,
    progress_stage: &str,
) -> String {
    let id = format!("se-{}", uuid::Uuid::new_v4());
    let is_terminal = matches!(
        status,
        "completed" | "failed" | "timed_out" | "cancelled" | "unavailable" | "skipped"
    );
    sqlx::query(
        "INSERT INTO scanner_executions
            (id, audit_execution_id, job_id, scanner_name, scanner_version,
             attempt_number, execution_mode, status, progress_stage,
             started_at, completed_at, duration_ms, finding_count,
             coverage_status, error_code, sanitized_error_message, execution_metadata)
         VALUES ($1, $2, $3, $4, '1.0.0',
                 $5, 'container', $6, $7,
                 NOW() - INTERVAL '5 seconds',
                 CASE WHEN $8 THEN NOW() ELSE NULL END,
                 CASE WHEN $8 THEN 1250 ELSE NULL END,
                 CASE WHEN $6 = 'completed' THEN 2 ELSE NULL END,
                 CASE WHEN $6 = 'completed' THEN 'known'
                      WHEN $6 = 'skipped' THEN 'not_applicable'
                      ELSE 'unknown' END,
                 CASE WHEN $6 IN ('failed','unavailable') THEN 'scanner_error' ELSE NULL END,
                 CASE WHEN $6 IN ('failed','unavailable') THEN 'initial sanitized error' ELSE NULL END,
                 '{\"source\":\"test\"}'::jsonb)",
    )
    .bind(&id)
    .bind(audit_execution_id)
    .bind(job_id)
    .bind(scanner_name)
    .bind(attempt_number)
    .bind(status)
    .bind(progress_stage)
    .bind(is_terminal)
    .execute(pool)
    .await
    .expect("insert scanner_executions row");
    id
}

async fn assert_rejected(pool: &PgPool, sql: &str, id: &str, label: &str) {
    let res = sqlx::query(sql).bind(id).execute(pool).await;
    assert!(
        res.is_err(),
        "expected terminal immutability guard to reject {label}, but UPDATE succeeded"
    );
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("immutable") || err.contains("23001") || err.contains("restrict_violation"),
        "unexpected error for {label}: {err}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn terminal_rows_reject_all_column_mutations(pool: PgPool) {
    let user = support::seed_user(&pool, "imm-all").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("begin execution");
    let other_job_id = support::seed_job(&pool, &user.id, "queued").await;
    let other_lease = begin_execution(&pool, &other_job_id)
        .await
        .expect("begin other execution");

    // 1–5: completed, failed, cancelled, skipped, unavailable (plus timed_out).
    for (scanner, status, stage) in [
        ("gitleaks", "completed", "completed"),
        ("semgrep", "failed", "executing_scanner"),
        ("osv", "cancelled", "preparing_repository"),
        ("cicd", "skipped", "checking_availability"),
        ("semgrep-unavail", "unavailable", "checking_availability"),
        ("gitleaks-timeout", "timed_out", "executing_scanner"),
    ] {
        let id = insert_scanner_row(
            &pool,
            &lease.execution_id,
            &job_id,
            scanner,
            1,
            status,
            stage,
        )
        .await;

        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET status = 'running' WHERE id = $1",
            &id,
            &format!("{status}: status"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET progress_stage = CASE WHEN progress_stage = 'completed' THEN 'parsing_results' ELSE 'completed' END WHERE id = $1",
            &id,
            &format!("{status}: progress_stage"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET finding_count = 99 WHERE id = $1",
            &id,
            &format!("{status}: finding_count"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET coverage_status = CASE WHEN coverage_status = 'known' THEN 'unknown' ELSE 'known' END WHERE id = $1",
            &id,
            &format!("{status}: coverage_status"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET error_code = 'tampered_code' WHERE id = $1",
            &id,
            &format!("{status}: error_code"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET sanitized_error_message = 'tampered message' WHERE id = $1",
            &id,
            &format!("{status}: sanitized_error_message"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET duration_ms = 999999 WHERE id = $1",
            &id,
            &format!("{status}: duration_ms"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET started_at = NOW() + INTERVAL '1 hour' WHERE id = $1",
            &id,
            &format!("{status}: started_at"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET completed_at = NOW() + INTERVAL '1 hour' WHERE id = $1",
            &id,
            &format!("{status}: completed_at"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET scanner_name = 'renamed' WHERE id = $1",
            &id,
            &format!("{status}: scanner_name"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET scanner_version = '9.9.9' WHERE id = $1",
            &id,
            &format!("{status}: scanner_version"),
        )
        .await;
        assert_rejected(
            &pool,
            "UPDATE scanner_executions SET execution_metadata = '{\"tampered\":true}'::jsonb WHERE id = $1",
            &id,
            &format!("{status}: execution_metadata"),
        )
        .await;
        assert_rejected(
            &pool,
            &format!(
                "UPDATE scanner_executions SET audit_execution_id = '{}' WHERE id = $1",
                other_lease.execution_id
            ),
            &id,
            &format!("{status}: audit_execution_id"),
        )
        .await;
        assert_rejected(
            &pool,
            &format!("UPDATE scanner_executions SET job_id = '{other_job_id}' WHERE id = $1"),
            &id,
            &format!("{status}: job_id"),
        )
        .await;
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn legal_non_terminal_transitions_and_retries_still_work(pool: PgPool) {
    let user = support::seed_user(&pool, "imm-legal").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("begin execution");

    // 6: Legal non-terminal transitions pending -> queued -> running -> completed.
    let id = insert_scanner_row(
        &pool,
        &lease.execution_id,
        &job_id,
        "gitleaks",
        1,
        "pending",
        "queued",
    )
    .await;

    sqlx::query(
        "UPDATE scanner_executions SET status = 'queued', progress_stage = 'preparing_repository' WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("pending -> queued");

    sqlx::query(
        "UPDATE scanner_executions SET status = 'running', progress_stage = 'executing_scanner', heartbeat_at = NOW() WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("queued -> running");

    // Non-terminal identity mutation must still be rejected.
    assert_rejected(
        &pool,
        "UPDATE scanner_executions SET scanner_name = 'other' WHERE id = $1",
        &id,
        "non-terminal: scanner_name",
    )
    .await;

    sqlx::query(
        "UPDATE scanner_executions
            SET status = 'completed', progress_stage = 'completed',
                finding_count = 3, coverage_status = 'known',
                completed_at = NOW(), duration_ms = 420
          WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("running -> completed");

    // 8: Reopening attempt 1 is rejected; retry inserts attempt_number = 2.
    assert_rejected(
        &pool,
        "UPDATE scanner_executions SET status = 'queued', attempt_number = 2 WHERE id = $1",
        &id,
        "reopen attempt 1",
    )
    .await;
    let retry_id = insert_scanner_row(
        &pool,
        &lease.execution_id,
        &job_id,
        "gitleaks",
        2,
        "queued",
        "queued",
    )
    .await;
    assert_ne!(retry_id, id);
}

#[sqlx::test(migrations = "./migrations")]
async fn worker_recovery_closes_open_rows_and_preserves_terminal_rows(pool: PgPool) {
    let user = support::seed_user(&pool, "imm-reap").await;
    let job_id = support::seed_job(&pool, &user.id, "queued").await;
    let lease = begin_execution(&pool, &job_id)
        .await
        .expect("begin execution");

    let completed_id = insert_scanner_row(
        &pool,
        &lease.execution_id,
        &job_id,
        "cicd",
        1,
        "completed",
        "completed",
    )
    .await;
    let running_id = insert_scanner_row(
        &pool,
        &lease.execution_id,
        &job_id,
        "semgrep",
        1,
        "running",
        "executing_scanner",
    )
    .await;

    // Age heartbeat so the reaper treats this lease as abandoned.
    sqlx::query(
        "UPDATE audit_executions SET heartbeat_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
    )
    .bind(&lease.execution_id)
    .execute(&pool)
    .await
    .expect("age heartbeat");

    let stale_before = chrono::Utc::now().naive_utc() - chrono::Duration::minutes(10);
    let reaped = reap_abandoned_execution(&pool, &lease.execution_id, &stale_before, "worker lost")
        .await
        .expect("reap abandoned execution");
    assert!(reaped, "stale execution must be reaped");

    let (completed_status, completed_count): (String, Option<i32>) =
        sqlx::query_as("SELECT status, finding_count FROM scanner_executions WHERE id = $1")
            .bind(&completed_id)
            .fetch_one(&pool)
            .await
            .expect("fetch completed row");
    assert_eq!(completed_status, "completed");
    assert_eq!(completed_count, Some(2));

    let (running_status, running_code): (String, Option<String>) =
        sqlx::query_as("SELECT status, error_code FROM scanner_executions WHERE id = $1")
            .bind(&running_id)
            .fetch_one(&pool)
            .await
            .expect("fetch reaped running row");
    assert_eq!(running_status, "failed");
    assert_eq!(running_code.as_deref(), Some("worker_lost"));
}

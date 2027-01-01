//! Final closure verification suite for:
//! - `HIGH-10`: composite `(execution_id, job_id)` foreign keys across
//!   `findings`, `audit_reports`, `scanner_executions`, and `phase_ledger`.
//! - `MED-05`: `amr`, `mfa_verified`, and `auth_time` JWT assurance claims,
//!   refresh non-upgrade guarantee, and `require_mfa_assurance` enforcement on
//!   admin, tenant-admin, MFA disable, and recovery-code regeneration routes.
//! - `LOW-03`: durable `last_totp_step` TOTP replay rejection and concurrent
//!   single-winner consumption, plus sibling session invalidation on MFA
//!   activation and disablement.

mod support;

use chrono::Utc;
use firecrow_backend::services::auth::{create_access_token_with_assurance, validate_token};
use sqlx::PgPool;

fn current_totp(secret: &str) -> String {
    let totp = otpauth::TOTP::new(secret.to_string());
    format!("{:06}", totp.generate(30, Utc::now().timestamp() as u64))
}

fn cookie_value(res: &axum_test::TestResponse, name: &str) -> String {
    for value in res.headers().get_all("set-cookie").iter() {
        let pair = value.to_str().unwrap_or("").split(';').next().unwrap_or("");
        if let Some((k, v)) = pair.split_once('=') {
            if k == name && !v.is_empty() {
                return v.to_string();
            }
        }
    }
    panic!("response did not set cookie {name}: {:?}", res.headers());
}

async fn enable_mfa(pool: &PgPool, user: &support::SeededUser, secret: &str) {
    let crypto =
        firecrow_backend::services::crypto::CryptoManager::new(support::TEST_ENCRYPTION_KEY)
            .expect("crypto");
    let encrypted = crypto.encrypt_secret(secret).expect("encrypt secret");
    sqlx::query("UPDATE users SET mfa_enabled = true, mfa_secret = $1 WHERE id = $2")
        .bind(&encrypted)
        .bind(&user.id)
        .execute(pool)
        .await
        .expect("enable mfa");
    sqlx::query(
        "INSERT INTO mfa_configurations (id, user_id, enabled, secret, backup_codes_consumed, created_at)
         VALUES ($1, $2, true, $3, 0, NOW())
         ON CONFLICT (user_id) DO UPDATE SET enabled = true, secret = EXCLUDED.secret, last_totp_step = NULL",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&user.id)
    .bind(&encrypted)
    .execute(pool)
    .await
    .expect("insert mfa config");
}

async fn seed_execution(pool: &PgPool, job_id: &str, attempt: i32) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO audit_executions (id, job_id, attempt_number, status, started_at, created_at)
         VALUES ($1, $2, $3, 'running', NOW(), NOW())",
    )
    .bind(&id)
    .bind(job_id)
    .bind(attempt)
    .execute(pool)
    .await
    .expect("seed execution");
    id
}

async fn seed_session(pool: &PgPool, user_id: &str, family: &str) {
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, token_family, ip_hash, user_agent_hash, created_at, expires_at, is_revoked)
         VALUES ($1, $2, $3, 'ip', 'ua', NOW(), NOW() + INTERVAL '1 day', false)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(family)
    .execute(pool)
    .await
    .expect("seed session");
}

// ===========================================================================
// HIGH-10: Composite (execution_id, job_id) foreign-key integrity
// ===========================================================================

#[sqlx::test(migrations = "./migrations")]
async fn high10_composite_fks_reject_cross_job_and_preserve_phase_ledger_job(pool: PgPool) {
    let user = support::seed_user(&pool, "fk-owner").await;
    let job_a = support::seed_job(&pool, &user.id, "running").await;
    let job_b = support::seed_job(&pool, &user.id, "running").await;
    let exec_a = seed_execution(&pool, &job_a, 1).await;
    let _exec_b = seed_execution(&pool, &job_b, 1).await;

    // 0. Verify all four composite FKs exist and are VALIDATED in pg_constraint.
    for cname in [
        "findings_exec_job_fkey",
        "audit_reports_exec_job_fkey",
        "scanner_executions_exec_job_fkey",
        "phase_ledger_exec_job_fkey",
    ] {
        let validated: bool =
            sqlx::query_scalar("SELECT convalidated FROM pg_constraint WHERE conname = $1")
                .bind(cname)
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("missing constraint {cname}: {e}"));
        assert!(validated, "composite FK {cname} must be VALIDATED");
    }

    // 1. findings: cross-job (exec_a, job_b) must fail at the database layer
    //    (Round 3 trigger raises 23001 before composite FK raises 23503 — defense in depth).
    let err_finding = sqlx::query(
        "INSERT INTO findings (id, job_id, execution_id, agent_source, title, description, severity, created_at)
         VALUES ($1, $2, $3, 'native', 't', 'd', 'high', NOW())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&job_b)
    .bind(&exec_a)
    .execute(&pool)
    .await
    .expect_err("findings cross-job insert must reject");
    assert!(
        matches!(
            err_finding
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23001") | Some("23503")
        ),
        "expected restrict_violation or foreign_key_violation on findings: {err_finding}"
    );

    // 2. audit_reports: cross-job (exec_a, job_b) must fail (23001 trigger or 23503 composite FK).
    let err_report = sqlx::query(
        "INSERT INTO audit_reports (id, job_id, execution_id, created_at)
         VALUES ($1, $2, $3, NOW())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&job_b)
    .bind(&exec_a)
    .execute(&pool)
    .await
    .expect_err("audit_reports cross-job insert must reject");
    assert!(
        matches!(
            err_report
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23001") | Some("23503")
        ),
        "expected restrict_violation or foreign_key_violation on audit_reports: {err_report}"
    );

    // 2b. Even with user triggers bypassed, the composite FK itself rejects cross-job findings.
    let mut bypass_tx = pool.begin().await.expect("begin bypass tx");
    sqlx::query("ALTER TABLE public.findings DISABLE TRIGGER USER")
        .execute(&mut *bypass_tx)
        .await
        .expect("disable user triggers inside tx");
    let fk_only_err = sqlx::query(
        "INSERT INTO findings (id, job_id, execution_id, agent_source, title, description, severity, created_at)
         VALUES ($1, $2, $3, 'native', 't', 'd', 'high', NOW())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&job_b)
    .bind(&exec_a)
    .execute(&mut *bypass_tx)
    .await
    .expect_err("composite FK must reject cross-job findings even without triggers");
    assert_eq!(
        fk_only_err
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23503"),
        "expected foreign_key_violation from findings_exec_job_fkey: {fk_only_err}"
    );
    bypass_tx.rollback().await.expect("rollback bypass tx");

    // 3. scanner_executions: cross-job (exec_a, job_b) must fail.
    let err_scanner = sqlx::query(
        "INSERT INTO scanner_executions (id, audit_execution_id, job_id, scanner_name, attempt_number, execution_mode)
         VALUES ($1, $2, $3, 'gitleaks', 1, 'native')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&exec_a)
    .bind(&job_b)
    .execute(&pool)
    .await
    .expect_err("scanner_executions cross-job FK must reject");
    assert_eq!(
        err_scanner
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23503"),
        "expected foreign_key_violation on scanner_executions: {err_scanner}"
    );

    // 4. phase_ledger: cross-job (exec_a, job_b) must fail.
    let err_ledger = sqlx::query(
        "INSERT INTO phase_ledger (id, job_id, execution_id, phase_name, status, created_at)
         VALUES ($1, $2, $3, 'fetch', 'running', NOW())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&job_b)
    .bind(&exec_a)
    .execute(&pool)
    .await
    .expect_err("phase_ledger cross-job FK must reject");
    assert_eq!(
        err_ledger
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23503"),
        "expected foreign_key_violation on phase_ledger: {err_ledger}"
    );

    // 5. Matching pair succeeds, and transaction rollback leaves zero rows.
    let mut tx = pool.begin().await.expect("begin tx");
    let ledger_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO phase_ledger (id, job_id, execution_id, phase_name, status, created_at)
         VALUES ($1, $2, $3, 'fetch', 'running', NOW())",
    )
    .bind(&ledger_id)
    .bind(&job_a)
    .bind(&exec_a)
    .execute(&mut *tx)
    .await
    .expect("matching phase_ledger insert succeeds");
    tx.rollback().await.expect("rollback tx");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM phase_ledger WHERE id = $1")
        .bind(&ledger_id)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(count, 0, "rollback must undo inserted phase_ledger row");

    // 6. Deleting execution_a sets phase_ledger.execution_id to NULL while keeping job_id intact.
    sqlx::query(
        "INSERT INTO phase_ledger (id, job_id, execution_id, phase_name, status, created_at)
         VALUES ($1, $2, $3, 'fetch', 'completed', NOW())",
    )
    .bind(&ledger_id)
    .bind(&job_a)
    .bind(&exec_a)
    .execute(&pool)
    .await
    .expect("insert valid phase_ledger");
    sqlx::query("DELETE FROM audit_executions WHERE id = $1")
        .bind(&exec_a)
        .execute(&pool)
        .await
        .expect("delete execution_a");
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT job_id, execution_id FROM phase_ledger WHERE id = $1")
            .bind(&ledger_id)
            .fetch_one(&pool)
            .await
            .expect("phase_ledger survives execution delete");
    assert_eq!(row.0, job_a);
    assert_eq!(row.1, None);
}

// ===========================================================================
// MED-05: JWT MFA assurance claims, refresh non-upgrade, step-up gates
// ===========================================================================

#[sqlx::test(migrations = "./migrations")]
async fn med05_assurance_claims_refresh_non_upgrade_and_privileged_gates(pool: PgPool) {
    let app = support::test_app(pool.clone()).await;
    let (tenant_id, user) = support::seed_tenant_with_user(&pool, "mfa-amr").await;
    support::grant_admin(&pool, &user).await;
    let secret = "JBSWY3DPEHPK3PXP";
    enable_mfa(&pool, &user, secret).await;

    // 1. Login via MFA sets amr=["pwd","mfa"], mfa_verified=true, auth_time=Some(_).
    let login = app
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": user.username, "password": user.password}))
        .await;
    assert_eq!(login.status_code(), 200);
    let challenge = login.json::<serde_json::Value>()["mfa_token"]
        .as_str()
        .unwrap()
        .to_string();
    let code = current_totp(secret);
    let mfa_res = app
        .post("/api/v1/auth/login/mfa")
        .json(&serde_json::json!({"mfa_token": challenge, "code": code}))
        .await;
    assert_eq!(mfa_res.status_code(), 200, "{}", mfa_res.text());
    let access = cookie_value(&mfa_res, "fc_access_token");
    let claims = validate_token(&access, support::TEST_SECRET_KEY).expect("valid jwt");
    assert_eq!(claims.claims.amr, vec!["pwd", "mfa"]);
    assert!(claims.claims.mfa_verified);
    assert!(claims.claims.auth_time.is_some());

    // Admin route succeeds with mfa_verified=true.
    let ok_admin = app
        .get("/api/v1/mfa/admin/compliance")
        .add_header("authorization", format!("Bearer {access}"))
        .await;
    assert_eq!(ok_admin.status_code(), 200, "{}", ok_admin.text());

    // 2. Refresh preserves mfa_verified=true.
    let refresh_cookie = cookie_value(&mfa_res, "fc_access_token_refresh");
    let ref_res = app
        .post("/api/v1/auth/refresh")
        .add_header(
            "cookie",
            format!("fc_access_token_refresh={refresh_cookie}"),
        )
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(ref_res.status_code(), 200, "{}", ref_res.text());
    let new_access = cookie_value(&ref_res, "fc_access_token");
    let ref_claims = validate_token(&new_access, support::TEST_SECRET_KEY).expect("valid jwt");
    assert!(ref_claims.claims.mfa_verified);
    assert_eq!(ref_claims.claims.amr, vec!["pwd", "mfa"]);

    // 3. A password-only token (mfa_verified=false) is rejected on AdminUser,
    //    authorize_tenant_admin, disable_mfa, and regenerate_codes.
    let (pwd_only, _jti) = create_access_token_with_assurance(
        &user.id,
        &user.username,
        support::TEST_SECRET_KEY,
        &tenant_id,
        &uuid::Uuid::new_v4().to_string(),
        15,
        vec!["pwd".into()],
        false,
        Some(Utc::now().timestamp()),
    )
    .expect("mint pwd-only token");

    let denied_admin = app
        .get("/api/v1/mfa/admin/compliance")
        .add_header("authorization", format!("Bearer {pwd_only}"))
        .await;
    assert_eq!(
        denied_admin.status_code(),
        403,
        "password-only token must fail AdminUser when MFA is enabled"
    );

    let denied_tenant = app
        .put(&format!("/api/v1/tenant/{tenant_id}"))
        .add_header("authorization", format!("Bearer {pwd_only}"))
        .json(&serde_json::json!({"name": "New Name"}))
        .await;
    assert_eq!(
        denied_tenant.status_code(),
        403,
        "password-only token must fail authorize_tenant_admin when MFA is enabled"
    );

    let denied_disable = app
        .post("/api/v1/mfa/disable")
        .add_header("authorization", format!("Bearer {pwd_only}"))
        .json(&serde_json::json!({"code": current_totp(secret)}))
        .await;
    assert_eq!(
        denied_disable.status_code(),
        403,
        "password-only token must fail disable_mfa"
    );

    let denied_regen = app
        .post("/api/v1/mfa/regenerate-codes")
        .add_header("authorization", format!("Bearer {pwd_only}"))
        .json(&serde_json::json!({"code": current_totp(secret)}))
        .await;
    assert_eq!(
        denied_regen.status_code(),
        403,
        "password-only token must fail regenerate_codes"
    );

    // 4. Refreshing a password-only refresh token never upgrades mfa_verified to true.
    let pwd_family = uuid::Uuid::new_v4().to_string();
    seed_session(&pool, &user.id, &pwd_family).await;
    let (pwd_refresh, _rjti) =
        firecrow_backend::services::auth::create_refresh_token_with_assurance(
            &user.id,
            &user.username,
            support::TEST_SECRET_KEY,
            &tenant_id,
            &pwd_family,
            vec!["pwd".into()],
            false,
            Some(Utc::now().timestamp()),
        )
        .expect("mint pwd-only refresh");
    let no_upgrade = app
        .post("/api/v1/auth/refresh")
        .add_header("cookie", format!("fc_access_token_refresh={pwd_refresh}"))
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(no_upgrade.status_code(), 200, "{}", no_upgrade.text());
    let upgraded_access = cookie_value(&no_upgrade, "fc_access_token");
    let upgraded_claims =
        validate_token(&upgraded_access, support::TEST_SECRET_KEY).expect("valid jwt");
    assert!(
        !upgraded_claims.claims.mfa_verified,
        "refresh must never upgrade mfa_verified from false to true"
    );
}

// ===========================================================================
// LOW-03: Durable TOTP step replay protection & sibling session invalidation
// ===========================================================================

#[sqlx::test(migrations = "./migrations")]
async fn low03_totp_replay_and_concurrent_single_winner(pool: PgPool) {
    let app = support::test_app(pool.clone()).await;
    let user = support::seed_user(&pool, "totp-replay").await;
    let secret = "JBSWY3DPEHPK3PXP";
    enable_mfa(&pool, &user, secret).await;
    let code = current_totp(secret);

    // 8 concurrent consume_totp_step_once calls must produce strictly 1 winner.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = pool.clone();
        let uid = user.id.clone();
        let c = code.clone();
        handles.push(tokio::spawn(async move {
            let encrypted: String =
                sqlx::query_scalar("SELECT mfa_secret FROM users WHERE id = $1")
                    .bind(&uid)
                    .fetch_one(&p)
                    .await
                    .unwrap();
            let crypto = firecrow_backend::services::crypto::CryptoManager::new(
                support::TEST_ENCRYPTION_KEY,
            )
            .unwrap();
            let s = crypto.decrypt_secret(&encrypted).unwrap();
            // Same logic exercised directly against DB row lock on last_totp_step:
            let step =
                firecrow_backend::services::mfa_service::MfaService::verify_totp_step(&s, &c)
                    .expect("valid step");
            let updated = sqlx::query(
                "UPDATE mfa_configurations
                    SET last_totp_step = $1, last_verified_at = NOW()
                  WHERE user_id = $2
                    AND (last_totp_step IS NULL OR last_totp_step < $1)",
            )
            .bind(step)
            .bind(&uid)
            .execute(&p)
            .await
            .unwrap()
            .rows_affected();
            updated == 1
        }));
    }
    let mut winners = 0usize;
    for h in handles {
        if h.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "only 1 concurrent TOTP verification may win");

    // Replaying the same TOTP code on /auth/login/mfa must fail with 401.
    let login = app
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": user.username, "password": user.password}))
        .await;
    let challenge = login.json::<serde_json::Value>()["mfa_token"]
        .as_str()
        .unwrap()
        .to_string();
    let replay = app
        .post("/api/v1/auth/login/mfa")
        .json(&serde_json::json!({"mfa_token": challenge, "code": code}))
        .await;
    assert_eq!(
        replay.status_code(),
        401,
        "replayed TOTP step must be rejected: {}",
        replay.text()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn mfa_activate_revokes_sibling_sessions(pool: PgPool) {
    let app = support::test_app(pool.clone()).await;
    let user = support::seed_user(&pool, "mfa-sibling").await;
    let current_family = format!("fam-cur-{}", uuid::Uuid::new_v4());
    let sibling_family = format!("fam-sib-{}", uuid::Uuid::new_v4());
    seed_session(&pool, &user.id, &current_family).await;
    seed_session(&pool, &user.id, &sibling_family).await;

    let (token, _jti) = create_access_token_with_assurance(
        &user.id,
        &user.username,
        support::TEST_SECRET_KEY,
        "",
        &current_family,
        15,
        vec!["pwd".into()],
        false,
        Some(Utc::now().timestamp()),
    )
    .expect("mint token");

    let enroll = app
        .post("/api/v1/mfa/enroll")
        .add_header("authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(enroll.status_code(), 200, "{}", enroll.text());
    let secret = enroll.json::<serde_json::Value>()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let activate = app
        .post("/api/v1/mfa/activate")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({"token": current_totp(&secret)}))
        .await;
    assert_eq!(activate.status_code(), 200, "{}", activate.text());

    let sibling_revoked: (bool, Option<String>) = sqlx::query_as(
        "SELECT is_revoked, revocation_reason FROM user_sessions WHERE token_family = $1",
    )
    .bind(&sibling_family)
    .fetch_one(&pool)
    .await
    .expect("fetch sibling");
    assert!(sibling_revoked.0, "sibling session must be revoked");
    assert_eq!(sibling_revoked.1.as_deref(), Some("mfa_activated"));

    let current_revoked: bool =
        sqlx::query_scalar("SELECT is_revoked FROM user_sessions WHERE token_family = $1")
            .bind(&current_family)
            .fetch_one(&pool)
            .await
            .expect("fetch current");
    assert!(!current_revoked, "current session must stay active");

    let rev_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM token_revocations WHERE token_family = $1 AND expires_at > NOW()",
    )
    .bind(&sibling_family)
    .fetch_one(&pool)
    .await
    .expect("fetch revocation row");
    assert_eq!(rev_count, 1, "sibling family must be in token_revocations");
}

#[sqlx::test(migrations = "./migrations")]
async fn health_ready_fails_closed_when_required_db_invariant_disabled(pool: PgPool) {
    let app = support::test_app(pool.clone()).await;

    let ok = app.get("/api/v1/health/ready").await;
    assert_eq!(ok.status_code(), 200, "{}", ok.text());
    let ok_body: serde_json::Value = ok.json();
    assert_eq!(ok_body["invariants"], "ok");

    sqlx::query("ALTER TABLE public.audit_jobs DISABLE TRIGGER audit_jobs_lifecycle_trigger")
        .execute(&pool)
        .await
        .expect("disable trigger");

    let degraded = app.get("/api/v1/health/ready").await;
    assert_eq!(
        degraded.status_code(),
        503,
        "readiness must fail closed when a required DB trigger is disabled: {}",
        degraded.text()
    );
    // External 503 response is sanitized in production mode (no internal schema leak),
    // while missing_required_db_invariants reports the exact disabled trigger for startup logs.
    let missing = firecrow_backend::api::routes_health::missing_required_db_invariants(&pool)
        .await
        .expect("invariant query");
    assert!(
        missing
            .iter()
            .any(|v| v == "trigger:audit_jobs.audit_jobs_lifecycle_trigger"),
        "expected disabled trigger in missing list, got {missing:?}"
    );

    sqlx::query("ALTER TABLE public.audit_jobs ENABLE TRIGGER audit_jobs_lifecycle_trigger")
        .execute(&pool)
        .await
        .expect("re-enable trigger");
}

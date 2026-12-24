//! FC-AUTHZ containment regressions: account deactivation and tenant authority
//! separation. (SSO/IAM/PAM endpoints were removed in Phase 1.)

mod support;

use axum_test::TestServer;
use sqlx::PgPool;

async fn ensure_role(pool: &PgPool, role_id: &str) {
    sqlx::query(
        "INSERT INTO roles (id, name, description, created_at)
         VALUES ($1, $2, 'fixture', NOW()) ON CONFLICT (id) DO NOTHING",
    )
    .bind(role_id)
    .bind(format!("role-{role_id}"))
    .execute(pool)
    .await
    .expect("create role");
}

async fn grant_tenant_admin(pool: &PgPool, user_id: &str) {
    let role_id = format!("role-{}", uuid::Uuid::new_v4());
    ensure_role(pool, &role_id).await;
    sqlx::query(
        "INSERT INTO role_permissions (id, role_id, permission, resource_pattern, created_at)
         VALUES ($1, $2, 'tenant_admin', '*', NOW())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&role_id)
    .execute(pool)
    .await
    .expect("seed tenant_admin");
    sqlx::query("UPDATE users SET role_id = $1 WHERE id = $2")
        .bind(&role_id)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("attach role");
}

// ---------------------------------------------------------------------------
// Account lifecycle: deactivation invalidates authorization immediately
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations")]
async fn deactivated_user_is_rejected_despite_valid_token(pool: PgPool) {
    let app: TestServer = support::test_app(pool.clone()).await;
    let user = support::seed_user(&pool, "byebye").await;
    let header = user.auth_header();

    let res = app
        .get("/api/v1/dashboard/summary")
        .add_header("authorization", header.clone())
        .await;
    assert_eq!(
        res.status_code(),
        200,
        "active user works before deactivation"
    );

    support::deactivate_user(&pool, &user.id).await;

    let res = app
        .get("/api/v1/dashboard/summary")
        .add_header("authorization", header)
        .await;
    assert_eq!(
        res.status_code(),
        401,
        "a deactivated account must be refused before token expiry: {}",
        res.text()
    );
}

// ---------------------------------------------------------------------------
// Tenant authority separation
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations")]
async fn tenant_admin_of_one_tenant_cannot_manage_another(pool: PgPool) {
    let app: TestServer = support::test_app(pool.clone()).await;
    let (tenant_a, admin_a) = support::seed_tenant_with_user(&pool, "acme").await;
    let (tenant_b, _admin_b) = support::seed_tenant_with_user(&pool, "globex").await;
    grant_tenant_admin(&pool, &admin_a.id).await;

    // Own tenant: allowed.
    let res = app
        .put(&format!("/api/v1/tenant/{tenant_a}"))
        .add_header("authorization", admin_a.auth_header())
        .json(&serde_json::json!({"name": "Acme Renamed"}))
        .await;
    assert_eq!(
        res.status_code(),
        200,
        "own-tenant update must succeed: {}",
        res.text()
    );
    assert_eq!(res.json::<serde_json::Value>()["name"], "Acme Renamed");

    // Other tenant: refused, even though the caller is an administrator.
    let name_before: String = sqlx::query_scalar("SELECT name FROM tenants WHERE id = $1")
        .bind(&tenant_b)
        .fetch_one(&pool)
        .await
        .unwrap();
    let res = app
        .put(&format!("/api/v1/tenant/{tenant_b}"))
        .add_header("authorization", admin_a.auth_header())
        .json(&serde_json::json!({"name": "Hijacked"}))
        .await;
    assert_eq!(
        res.status_code(),
        403,
        "cross-tenant update must be refused: {}",
        res.text()
    );
    let name: String = sqlx::query_scalar("SELECT name FROM tenants WHERE id = $1")
        .bind(&tenant_b)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(name, name_before, "tenant B must be untouched");

    // Deactivation of a tenant blocks its own administrator too, and its
    // members can no longer list it.
    sqlx::query("UPDATE tenants SET is_active = false WHERE id = $1")
        .bind(&tenant_a)
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .put(&format!("/api/v1/tenant/{tenant_a}"))
        .add_header("authorization", admin_a.auth_header())
        .json(&serde_json::json!({"name": "Should Fail"}))
        .await;
    assert_eq!(
        res.status_code(),
        403,
        "inactive tenant must be refused: {}",
        res.text()
    );

    let res = app
        .get("/api/v1/tenant")
        .add_header("authorization", admin_a.auth_header())
        .await;
    assert_eq!(
        res.status_code(),
        403,
        "member listing of inactive tenant must be refused"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn tenant_context_is_database_fresh_not_jwt_cached(pool: PgPool) {
    let app: TestServer = support::test_app(pool.clone()).await;
    let (tenant_a, user) = support::seed_tenant_with_user(&pool, "fresh").await;
    let header = user.auth_header(); // minted while the user belonged to tenant A

    let res = app
        .get("/api/v1/tenant")
        .add_header("authorization", header.clone())
        .await;
    assert_eq!(res.status_code(), 200);
    let body: serde_json::Value = res.json();
    assert_eq!(body[0]["id"], tenant_a, "JWT-era tenant must be visible");

    // Move the user to another tenant directly in the database. The still-valid
    // JWT claims tenant A; the request must follow the database, not the claim.
    let (moved, _other_user) = support::seed_tenant_with_user(&pool, "moved").await;
    sqlx::query("UPDATE users SET tenant_id = $1 WHERE id = $2")
        .bind(&moved)
        .bind(&user.id)
        .execute(&pool)
        .await
        .unwrap();

    let res = app
        .get("/api/v1/tenant")
        .add_header("authorization", header)
        .await;
    assert_eq!(res.status_code(), 200);
    let body: serde_json::Value = res.json();
    let ids: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str().map(String::from))
        .collect();
    assert!(
        !ids.contains(&tenant_a),
        "stale JWT tenant claim must not surface tenant A after the move: {ids:?}"
    );
    assert_eq!(
        ids,
        vec![moved],
        "the database-current tenant must be visible"
    );
}

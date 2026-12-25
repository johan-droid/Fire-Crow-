//! GitHub App installation authorization: single-use state, repository
//! persistence, ownership isolation, revocation handling, and route gating.
//!
//! Live GitHub API calls (installation verification, token exchange, repo
//! listing) are covered by the existing `github_app` test suite with its HTTP
//! fixtures. These tests prove the persistent authorization model and API
//! boundaries that do not need the network.

mod support;

use axum::http::StatusCode;
use firecrow_backend::services::github_app::{
    apply_installation_repo_event, consume_installation_state, create_installation_state,
    find_authorized_repository, list_installation_repositories_for_user,
    list_user_authorized_repositories, list_user_installations, register_installation,
    remove_installation, set_installation_suspended, sync_installation_repositories,
    verify_installation_access_for_user, GithubInstallationInfo, GithubRepoInfo,
    InstallationAccessProof,
};
use sqlx::PgPool;

fn repo(installation_id: i64, id: i64, full_name: &str, owner: &str, name: &str) -> GithubRepoInfo {
    GithubRepoInfo {
        repository_id: id,
        owner: owner.to_string(),
        name: name.to_string(),
        full_name: full_name.to_string(),
        visibility: "private".to_string(),
        default_branch: "main".to_string(),
        html_url: format!("https://github.com/{full_name}"),
        installation_id,
        authorized: true,
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn installation_state_is_single_use_and_expires(pool: PgPool) {
    let user = support::seed_user(&pool, "state-user").await;
    let state = create_installation_state(&pool, &user.id, Some("/console/repositories"))
        .await
        .expect("state creation");
    assert!(state.len() >= 40, "state must have sufficient entropy");

    let first = consume_installation_state(&pool, &state)
        .await
        .expect("consume call");
    assert_eq!(first.unwrap().0, user.id);
    assert_eq!(
        consume_installation_state(&pool, &state).await.unwrap(),
        None,
        "replayed state must be refused"
    );

    // Expired state row.
    sqlx::query(
        "INSERT INTO github_installation_states (state, user_id, return_path, expires_at)
         VALUES ('expired-state', $1, '/console', NOW() - INTERVAL '1 minute')",
    )
    .bind(&user.id)
    .execute(&pool)
    .await
    .expect("insert expired state");
    assert_eq!(
        consume_installation_state(&pool, "expired-state")
            .await
            .unwrap(),
        None,
        "expired state must be refused"
    );

    // Unknown and oversized state values are refused without error.
    assert_eq!(consume_installation_state(&pool, "").await.unwrap(), None);
    assert_eq!(
        consume_installation_state(&pool, &"x".repeat(300))
            .await
            .unwrap(),
        None
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn repository_sync_tracks_additions_removals_and_ownership(pool: PgPool) {
    let owner = support::seed_user(&pool, "gh-owner").await;
    let other = support::seed_user(&pool, "gh-other").await;
    let installation_id = 9001_i64;
    register_installation(
        &pool,
        installation_id,
        4242,
        "acme-org",
        "Organization",
        &owner.id,
    )
    .await
    .expect("register installation");

    let repos = vec![
        repo(installation_id, 101, "acme-org/api", "acme-org", "api"),
        repo(installation_id, 102, "acme-org/web", "acme-org", "web"),
    ];
    let count = sync_installation_repositories(&pool, installation_id, &repos)
        .await
        .expect("sync repositories");
    assert_eq!(count, 2);

    // Authorized for owner, invisible to another user.
    let listed = list_user_authorized_repositories(&pool, &owner.id)
        .await
        .expect("list authorized");
    assert_eq!(listed.len(), 2);
    assert!(list_user_authorized_repositories(&pool, &other.id)
        .await
        .expect("other list")
        .is_empty());

    let found = find_authorized_repository(&pool, &owner.id, "acme-org", "API")
        .await
        .expect("find repo")
        .expect("case-insensitive match");
    assert_eq!(found, (installation_id, 101));
    assert_eq!(
        find_authorized_repository(&pool, &other.id, "acme-org", "api")
            .await
            .expect("other lookup"),
        None
    );

    // Repository removal: only the remaining repo stays authorized.
    sync_installation_repositories(&pool, installation_id, &repos[0..1])
        .await
        .expect("resync");
    let listed = list_installation_repositories_for_user(&pool, &owner.id, installation_id)
        .await
        .expect("list installation repos");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].repository_id, 101);
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "web")
            .await
            .unwrap(),
        None
    );

    // Cross-user installation repository listing is hidden (NotFound-style error).
    assert!(
        list_installation_repositories_for_user(&pool, &other.id, installation_id)
            .await
            .is_err()
    );

    // Suspension removes the installation from authorized lookups/submissions.
    set_installation_suspended(&pool, installation_id, true)
        .await
        .expect("suspend");
    assert!(list_user_authorized_repositories(&pool, &owner.id)
        .await
        .expect("list suspended")
        .is_empty());
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "api")
            .await
            .unwrap(),
        None
    );
    let summaries = list_user_installations(&pool, &owner.id)
        .await
        .expect("summaries");
    assert_eq!(summaries.len(), 1);
    assert!(summaries[0].suspended);

    set_installation_suspended(&pool, installation_id, false)
        .await
        .expect("unsuspend");
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "api")
            .await
            .unwrap(),
        Some((installation_id, 101))
    );

    // Webhook repository-removed event de-authorizes immediately.
    apply_installation_repo_event(
        &pool,
        installation_id,
        "removed",
        &[serde_json::json!({
            "id": 101,
            "name": "api",
            "full_name": "acme-org/api",
            "owner": {"login": "acme-org"},
            "private": true,
            "default_branch": "main"
        })],
    )
    .await
    .expect("apply removed event");
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "api")
            .await
            .unwrap(),
        None
    );

    // Webhook repository-added event restores authorization.
    apply_installation_repo_event(
        &pool,
        installation_id,
        "added",
        &[serde_json::json!({
            "id": 101,
            "name": "api",
            "full_name": "acme-org/api",
            "owner": {"login": "acme-org"},
            "private": true,
            "default_branch": "main"
        })],
    )
    .await
    .expect("apply added event");
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "api")
            .await
            .unwrap(),
        Some((installation_id, 101))
    );

    // Deleting the installation cascades repository access away.
    assert!(remove_installation(&pool, installation_id).await.unwrap());
    assert_eq!(
        find_authorized_repository(&pool, &owner.id, "acme-org", "api")
            .await
            .unwrap(),
        None
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn github_installation_routes_require_auth_and_never_leak_tokens(pool: PgPool) {
    let app = support::test_app(pool.clone()).await;

    // Unauthenticated requests are refused.
    let anon = app.get("/api/v1/github/installations").await;
    assert!(
        matches!(
            anon.status_code(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "unauthenticated installations list must be refused: {}",
        anon.status_code()
    );
    let anon_repos = app.get("/api/v1/github/repositories").await;
    assert!(matches!(
        anon_repos.status_code(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));

    let user = support::seed_user(&pool, "gh-route").await;
    let token = support::bearer_for(&pool, &user.id).await;

    let res = app
        .get("/api/v1/github/installations")
        .add_header("authorization", &token)
        .await;
    assert_eq!(res.status_code(), 200, "body: {}", res.text());
    let body: serde_json::Value = res.json();
    assert_eq!(body["status"], "not_connected");
    assert_eq!(body["install_path"], "/github/app/install");
    assert!(
        body.get("access_token").is_none() && body.get("private_key").is_none(),
        "route must not expose credentials"
    );

    let repos = app
        .get("/api/v1/github/repositories")
        .add_header("authorization", &token)
        .await;
    assert_eq!(repos.status_code(), 200);
    let body: serde_json::Value = repos.json();
    assert_eq!(body["status"], "not_connected");
    assert_eq!(body["repositories"].as_array().map(|a| a.len()), Some(0));

    // Cross-user installation access is denied (not found semantics).
    let other = support::seed_user(&pool, "gh-route-other").await;
    let other_token = support::bearer_for(&pool, &other.id).await;
    register_installation(&pool, 9101, 77, "octo", "User", &user.id)
        .await
        .expect("register");
    sync_installation_repositories(
        &pool,
        9101,
        &[repo(9101, 501, "octo/private-api", "octo", "private-api")],
    )
    .await
    .expect("sync");

    let other_view = app
        .get("/api/v1/github/installations/9101/repositories")
        .add_header("authorization", &other_token)
        .await;
    assert_eq!(other_view.status_code(), 404);

    let disconnect_other = app
        .delete("/api/v1/github/installations/9101")
        .add_header("authorization", &other_token)
        .await;
    assert_eq!(disconnect_other.status_code(), 404);

    // Owner sees only their own authorized repo and can disconnect.
    let owner_view = app
        .get("/api/v1/github/repositories")
        .add_header("authorization", &token)
        .await;
    assert_eq!(owner_view.status_code(), 200);
    let body: serde_json::Value = owner_view.json();
    assert_eq!(body["count"], 1);
    assert_eq!(body["repositories"][0]["full_name"], "octo/private-api");

    let disconnect = app
        .delete("/api/v1/github/installations/9101")
        .add_header("authorization", &token)
        .await;
    assert_eq!(disconnect.status_code(), 200);
    let after = app
        .get("/api/v1/github/repositories")
        .add_header("authorization", &token)
        .await;
    let body: serde_json::Value = after.json();
    assert_eq!(body["status"], "not_connected");
}

/// DEF-13 regression tests: personal and organization installation ownership
/// without broadening OAuth scopes beyond `read:user,user:email`.
#[sqlx::test(migrations = "./migrations")]
async fn def13_personal_and_org_installation_discovery_enforces_ownership(pool: PgPool) {
    let alice = support::seed_user(&pool, "def13-alice").await;
    let bob = support::seed_user(&pool, "def13-bob").await;

    let personal_info = GithubInstallationInfo {
        installation_id: 7001,
        account_id: 11111,
        account_login: "alice".to_string(),
        account_type: "User".to_string(),
        suspended: false,
    };
    let org_info = GithubInstallationInfo {
        installation_id: 7002,
        account_id: 22222,
        account_login: "acme-sec".to_string(),
        account_type: "Organization".to_string(),
        suspended: false,
    };

    // Classic identity-only OAuth token (`gho_...`):
    // 1. Personal installation succeeds ONLY when account.id == users.github_id.
    let proof = verify_installation_access_for_user(
        &pool,
        "http://127.0.0.1:9",
        &alice.id,
        Some(11111),
        "gho_identity_only_token",
        &personal_info,
    )
    .await
    .expect("personal account id match must succeed");
    assert_eq!(proof, InstallationAccessProof::PersonalAccountId);

    let mismatch = verify_installation_access_for_user(
        &pool,
        "http://127.0.0.1:9",
        &bob.id,
        Some(99999),
        "gho_identity_only_token",
        &personal_info,
    )
    .await;
    assert!(mismatch.is_err(), "personal account id mismatch must fail");

    // 2. Org installation without signed webhook provenance MUST be rejected.
    let unverified_org = verify_installation_access_for_user(
        &pool,
        "http://127.0.0.1:9",
        &alice.id,
        Some(11111),
        "gho_identity_only_token",
        &org_info,
    )
    .await;
    assert!(
        unverified_org.is_err(),
        "attacker must not claim an org installation by ID alone"
    );

    // 3. Once GitHub's signed installation webhook binds the org to Alice,
    // Alice can complete linking while Bob is still rejected.
    register_installation(&pool, 7002, 22222, "acme-sec", "Organization", &alice.id)
        .await
        .expect("webhook-bound org installation");
    let webhook_proof = verify_installation_access_for_user(
        &pool,
        "http://127.0.0.1:9",
        &alice.id,
        Some(11111),
        "gho_identity_only_token",
        &org_info,
    )
    .await
    .expect("webhook-proven org owner must succeed");
    assert_eq!(
        webhook_proof,
        InstallationAccessProof::SignedWebhookOwnership
    );

    let bob_org = verify_installation_access_for_user(
        &pool,
        "http://127.0.0.1:9",
        &bob.id,
        Some(99999),
        "gho_identity_only_token",
        &org_info,
    )
    .await;
    assert!(
        bob_org.is_err(),
        "other user must not claim Alice's webhook-bound org installation"
    );

    // 4. GitHub App user-to-server token (`ghu_...`): GET /user/installations
    // proves live org membership when present, and rejects when absent.
    let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock github");
    let addr = app_listener.local_addr().expect("addr");
    let mock_router = axum::Router::new().route(
        "/user/installations",
        axum::routing::get(|headers: axum::http::HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer ghu_member_token" {
                (
                    axum::http::StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "total_count": 1,
                        "installations": [{ "id": 7002 }]
                    })),
                )
            } else if auth == "Bearer ghu_nonmember_token" {
                (
                    axum::http::StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "total_count": 0,
                        "installations": []
                    })),
                )
            } else {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "message": "You must authenticate with an access token authorized to a GitHub App"
                    })),
                )
            }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(app_listener, mock_router).await;
    });
    let base = format!("http://{addr}");

    let member_proof = verify_installation_access_for_user(
        &pool,
        &base,
        &bob.id,
        Some(99999),
        "ghu_member_token",
        &org_info,
    )
    .await
    .expect("live member with ghu token must succeed");
    assert_eq!(member_proof, InstallationAccessProof::UserInstallationsApi);

    let nonmember = verify_installation_access_for_user(
        &pool,
        &base,
        &bob.id,
        Some(99999),
        "ghu_nonmember_token",
        &org_info,
    )
    .await;
    assert!(
        nonmember.is_err(),
        "non-member with ghu token must be rejected"
    );

    // Classic token returning 403 "authorized to a GitHub App" still rejects Bob for Alice's org.
    let app_token_403_bob = verify_installation_access_for_user(
        &pool,
        &base,
        &bob.id,
        Some(99999),
        "legacy_token_without_prefix",
        &org_info,
    )
    .await;
    assert!(
        app_token_403_bob.is_err(),
        "403 fallback must never allow claiming another user's org"
    );

    server.abort();
}

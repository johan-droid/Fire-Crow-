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
    GithubRepoInfo,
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

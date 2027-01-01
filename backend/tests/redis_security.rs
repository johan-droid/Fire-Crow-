//! Live Redis security qualification tests.
//!
//! Runs against an isolated Redis instance specified by `TEST_REDIS_URL`
//! (never connects to production Redis). Exercises:
//! 1. Normal Redis revocation & `consume_jti_once` single-use behavior.
//! 2. Concurrent `consume_jti_once` single-winner atomicity.
//! 3. Split-brain protection: a DB-only revocation is STILL rejected even when
//!    Redis is healthy and reports a cache miss.
//! 4. Cache-loss survival: deleting the Redis revocation keys (simulating
//!    restart/FLUSHDB) never resurrects a revoked token because PostgreSQL
//!    `token_revocations` remains authoritative.
//! 5. Redis outage failover: connecting to a dead Redis port still enforces
//!    DB-backed revocation and `consume_jti_once` without failing open.
//! 6. `revoke_token_family` immediate enforcement in Redis + DB.
//!
//! Skips gracefully when `TEST_REDIS_URL` is unset (CI/unit runs without Redis).

mod support;

use firecrow_backend::services::auth::{
    consume_jti_once, create_access_token, revoke_token_family, revoke_token_in_db,
    revoke_token_jti, validate_access_token,
};
use redis::aio::MultiplexedConnection;
use sqlx::PgPool;

async fn connect_test_redis() -> Option<MultiplexedConnection> {
    let url = support::test_redis_url()?;
    let client = redis::Client::open(url).expect("valid TEST_REDIS_URL");
    let conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect to TEST_REDIS_URL");
    Some(conn)
}

async fn connect_dead_redis() -> Option<MultiplexedConnection> {
    // Port 1 on loopback refuses connections immediately; redis-rs MultiplexedConnection
    // requires an initial TCP handshake, so we verify behavior when `None` OR when
    // commands fail on a closed connection below.
    let client = redis::Client::open("redis://127.0.0.1:1").ok()?;
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        client.get_multiplexed_async_connection(),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
}

#[sqlx::test(migrations = "./migrations")]
async fn redis_revocation_and_jti_single_use(pool: PgPool) {
    let Some(mut redis) = connect_test_redis().await else {
        eprintln!("skipping redis_revocation_and_jti_single_use: TEST_REDIS_URL unset");
        return;
    };

    let family = format!("fam-{}", uuid::Uuid::new_v4());
    let (token, jti) = create_access_token(
        "user-redis-1",
        "redis-user",
        support::TEST_SECRET_KEY,
        "tenant-1",
        &family,
        15,
    )
    .expect("mint access token");

    // Cleanly valid before revocation.
    validate_access_token(&token, support::TEST_SECRET_KEY, Some(&redis), &pool)
        .await
        .expect("token valid initially");

    // Revoke only in DB (simulating Redis write failure / split-brain).
    revoke_token_in_db(&pool, &jti, &family, 300)
        .await
        .expect("revoke in db");

    // Even with a healthy Redis reporting cache miss, DB must reject the token.
    let res = validate_access_token(&token, support::TEST_SECRET_KEY, Some(&redis), &pool).await;
    assert!(
        res.is_err(),
        "DB-only revocation must be rejected even when Redis is healthy"
    );

    // Mirror into Redis too, then delete Redis keys (simulating Redis restart/FLUSHDB).
    revoke_token_jti(&redis, &jti, 300)
        .await
        .expect("revoke jti in redis");
    revoke_token_family(&redis, &family, 300)
        .await
        .expect("revoke family in redis");

    let _: () = redis::cmd("DEL")
        .arg(format!("firecrow:revoked_jti:{jti}"))
        .arg(format!("firecrow:revoked_family:{family}"))
        .query_async(&mut redis)
        .await
        .expect("delete redis keys");

    let res_after_loss =
        validate_access_token(&token, support::TEST_SECRET_KEY, Some(&redis), &pool).await;
    assert!(
        res_after_loss.is_err(),
        "revoked token must stay dead after Redis key eviction/FLUSHDB"
    );

    // Family revocation in Redis immediately blocks a sibling token in the same family.
    let family2 = format!("fam-{}", uuid::Uuid::new_v4());
    let (sibling, _sjti) = create_access_token(
        "user-redis-1",
        "redis-user",
        support::TEST_SECRET_KEY,
        "tenant-1",
        &family2,
        15,
    )
    .expect("mint sibling token");
    revoke_token_family(&redis, &family2, 300)
        .await
        .expect("revoke family2 in redis");
    let res_fam =
        validate_access_token(&sibling, support::TEST_SECRET_KEY, Some(&redis), &pool).await;
    assert!(
        res_fam.is_err(),
        "sibling token in revoked Redis family must be rejected"
    );

    // Cleanup test keys.
    let _: () = redis::cmd("DEL")
        .arg(format!("firecrow:revoked_family:{family2}"))
        .query_async(&mut redis)
        .await
        .expect("cleanup family2");
}

#[sqlx::test(migrations = "./migrations")]
async fn redis_consume_jti_once_concurrent_single_winner(pool: PgPool) {
    let Some(mut redis) = connect_test_redis().await else {
        eprintln!("skipping redis_consume_jti_once_concurrent_single_winner: TEST_REDIS_URL unset");
        return;
    };

    let jti = format!("jti-conc-{}", uuid::Uuid::new_v4());
    let family = format!("fam-conc-{}", uuid::Uuid::new_v4());

    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = redis.clone();
        let p = pool.clone();
        let j = jti.clone();
        let f = family.clone();
        handles.push(tokio::spawn(async move {
            consume_jti_once(Some(&r), &p, &j, &f, 300).await
        }));
    }

    let mut winners = 0usize;
    for h in handles {
        let ok = h.await.expect("join").expect("consume_jti_once succeeds");
        if ok {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "concurrent consume_jti_once must yield exactly 1 winner, got {winners}"
    );

    // Re-presenting after Redis key eviction must still return false (DB authority).
    let _: () = redis::cmd("DEL")
        .arg(format!("firecrow:revoked_jti:{jti}"))
        .query_async(&mut redis)
        .await
        .expect("evict redis key");
    let replay = consume_jti_once(Some(&redis), &pool, &jti, &family, 300)
        .await
        .expect("replay check succeeds");
    assert!(
        !replay,
        "consumed JTI must remain rejected after Redis key loss"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn redis_pre_revoked_jti_blocks_consume_even_without_db_row(pool: PgPool) {
    let Some(mut redis) = connect_test_redis().await else {
        eprintln!(
            "skipping redis_pre_revoked_jti_blocks_consume_even_without_db_row: TEST_REDIS_URL unset"
        );
        return;
    };

    let jti = format!("jti-pre-{}", uuid::Uuid::new_v4());
    let family = format!("fam-pre-{}", uuid::Uuid::new_v4());
    revoke_token_jti(&redis, &jti, 300)
        .await
        .expect("pre-revoke in redis");

    let claimed = consume_jti_once(Some(&redis), &pool, &jti, &family, 300)
        .await
        .expect("consume_jti_once completes");
    assert!(
        !claimed,
        "a JTI already revoked in Redis must not be claimed even if DB row was absent"
    );

    let _: () = redis::cmd("DEL")
        .arg(format!("firecrow:revoked_jti:{jti}"))
        .query_async(&mut redis)
        .await
        .expect("cleanup redis key");
}

#[sqlx::test(migrations = "./migrations")]
async fn redis_unavailable_fails_closed_via_db(pool: PgPool) {
    let dead = connect_dead_redis().await;
    let family = format!("fam-down-{}", uuid::Uuid::new_v4());
    let (token, jti) = create_access_token(
        "user-redis-down",
        "down-user",
        support::TEST_SECRET_KEY,
        "tenant-1",
        &family,
        15,
    )
    .expect("mint token");

    assert!(
        consume_jti_once(dead.as_ref(), &pool, &jti, &family, 300)
            .await
            .expect("first consume"),
        "first consume succeeds via DB when Redis is down"
    );
    assert!(
        !consume_jti_once(dead.as_ref(), &pool, &jti, &family, 300)
            .await
            .expect("replay consume"),
        "replay consume rejected via DB when Redis is down"
    );
    let res = validate_access_token(&token, support::TEST_SECRET_KEY, dead.as_ref(), &pool).await;
    assert!(
        res.is_err(),
        "revoked token must be rejected via DB when Redis is down"
    );
}

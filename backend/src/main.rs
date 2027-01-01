#![allow(dead_code, unused_variables, unused_imports, deprecated)]

//! Fire Crow Backend — main entry point.

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};

mod agents;
mod api;
mod app;
mod blackbox;
mod config;
mod error;
mod middleware;
mod models;
mod orchestrator;
mod scanners;
mod schemas;
mod services;
mod state;
mod utils;
mod workers;

use config::Settings;
use services::telemetry::init_registry;
use sqlx::postgres::PgPoolOptions;
pub use state::AppState;
use workers::WorkerPool;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // HIGH-15 hardening: prevent same-UID subprocesses (e.g., Docker-free native
    // scanners) from inspecting /proc/<pid>/environ or attaching via ptrace.
    // Fail closed in cloud production or native scanner mode.
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            let err = std::io::Error::last_os_error();
            let fail_closed = ["RENDER", "FLY_APP_NAME", "RAILWAY_ENVIRONMENT", "K_SERVICE"]
                .iter()
                .any(|k| std::env::var_os(k).is_some())
                || std::env::var("SCANNER_EXECUTION_MODE")
                    .is_ok_and(|v| v.eq_ignore_ascii_case("native"));
            if fail_closed {
                anyhow::bail!("refusing to start: PR_SET_DUMPABLE=0 failed: {err}");
            }
            eprintln!("warning: failed to set PR_SET_DUMPABLE=0: {err}");
        }
    }
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,firecrow_backend=info,tower_http=info")),
        )
        .init();
    info!("Fire Crow Backend starting...");

    let settings = Settings::new().map_err(|e| {
        error!("Configuration error: {}", e);
        anyhow::anyhow!(e)
    })?;

    config::ensure_workspace_dirs(&settings)?;

    info!(
        "Environment: {} | Debug: {}",
        if settings.debug {
            "development"
        } else {
            "production"
        },
        settings.debug
    );

    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("DATABASE_URL environment variable is required"))?;

    let clean_database_url = database_url
        .replace("&channel_binding=require", "")
        .replace("?channel_binding=require&", "?")
        .replace("?channel_binding=require", "");
    if clean_database_url != database_url {
        tracing::warn!(
            "Stripping channel_binding=require from DATABASE_URL for sqlx compatibility; \
             TLS encryption remains controlled by sslmode."
        );
    }

    // security: a malformed DATABASE_URL previously fell back to
    // PgConnectOptions::default(), which silently pointed the pool at the local
    // default socket instead of failing. That turned a configuration mistake into
    // a confusing runtime error, or worse, a connection to the wrong database.
    // The error deliberately omits the URL so no credential can reach the log.
    let mut connect_options: sqlx::postgres::PgConnectOptions =
        std::str::FromStr::from_str(&clean_database_url)
            .map(|opts: sqlx::postgres::PgConnectOptions| opts.statement_cache_capacity(0))
            .map_err(|e| {
                anyhow::anyhow!("DATABASE_URL is not a valid PostgreSQL connection URL: {e}")
            })?;
    // Render Blueprint `fromDatabase` injects internal `dpg-*` URLs without an
    // explicit `?sslmode=require` query parameter. Upgrade to mandatory TLS
    // (fail-closed if the server refuses TLS) so Render Blueprints boot cleanly
    // without ever downgrading to plaintext.
    if std::env::var_os("RENDER").is_some()
        && crate::config::Settings::is_render_internal_postgres_url_without_sslmode(
            &clean_database_url,
        )
    {
        info!("Enforcing sslmode=require for Render internal PostgreSQL URL");
        connect_options = connect_options.ssl_mode(sqlx::postgres::PgSslMode::Require);
    }

    let pool = PgPoolOptions::new()
        .max_connections(settings.database_pool_size)
        .min_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(15))
        .idle_timeout(std::time::Duration::from_secs(300))
        .max_lifetime(std::time::Duration::from_secs(1800))
        .connect_lazy_with(connect_options);

    // Initialize metrics
    init_registry();

    // Initialize storage
    // Initialize Redis
    let redis_conn = if !settings.redis_url.is_empty() {
        match redis::Client::open(settings.redis_url.as_str()) {
            Ok(client) => match client.get_multiplexed_async_connection().await {
                Ok(conn) => {
                    info!("Redis connected");
                    Some(Arc::new(conn))
                }
                Err(e) => {
                    tracing::warn!("Redis connection failed: {} — continuing without cache", e);
                    None
                }
            },
            Err(e) => {
                tracing::warn!("Redis client creation failed: {}", e);
                None
            }
        }
    } else {
        None
    };

    // ---- REQUIRED dependency gates -----------------------------------------
    // Startup order is now: configuration -> database reachable -> schema
    // migrated -> HTTP listener. Previously the migration ran in a detached
    // tokio::spawn whose failure was only logged, and the listener was bound
    // before it finished. The process therefore came up "healthy" while serving
    // requests against an incomplete or unmigrated schema, and /health only
    // runs `SELECT 1` so it reported the database as connected regardless.

    // 1. Database must actually be reachable before anything depends on it.
    // Bounded retry handles transient Postgres wake-up during Render cold starts
    // without masking real connectivity or credential errors.
    let mut last_db_err = None;
    for attempt in 1..=5u32 {
        match sqlx::query("SELECT 1").execute(&pool).await {
            Ok(_) => {
                last_db_err = None;
                break;
            }
            Err(e) => {
                last_db_err = Some(e);
                if attempt < 5 {
                    let delay_secs = (1u64 << (attempt - 1)).min(5);
                    tracing::warn!(
                        attempt,
                        delay_secs,
                        "Database not yet reachable at startup; retrying"
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                }
            }
        }
    }
    if let Some(e) = last_db_err {
        error!("Database unreachable at startup after 5 attempts: {}", e);
        return Err(anyhow::anyhow!(
            "cannot reach PostgreSQL using DATABASE_URL: {}",
            e
        ));
    }

    // 2. Schema must be fully migrated. Awaited, not detached, and fatal.
    info!("Running database migrations...");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| {
            error!("Database migrations failed: {}", e);
            anyhow::anyhow!("database migration failed, refusing to start: {}", e)
        })?;
    info!("Database migrations applied successfully");

    // Surface any invariants skipped by guarded migrations loudly at startup
    // (readiness probe /api/v1/health/ready also returns 503 until resolved).
    match crate::api::routes_health::missing_required_db_invariants(&pool).await {
        Ok(missing) if !missing.is_empty() => {
            error!(
                "Database security invariants are incomplete or unvalidated: {:?}. Readiness probe will return 503 until repaired via scripts/db/.",
                missing
            );
        }
        Err(e) => {
            error!(
                "Failed to verify required database invariants at startup: {}",
                e
            );
        }
        Ok(_) => info!("All required database security invariants verified"),
    }

    let state = crate::app::build_state(settings.clone(), pool, redis_conn).await?;

    let app = crate::app::build_app(state.clone(), true);

    let addr = SocketAddr::new(settings.host.parse()?, settings.port);
    info!("Server listening on http://{}", addr);

    let listener = TcpListener::bind(addr).await?;

    let worker_pool = WorkerPool::new(state.pool().clone(), settings.clone());
    worker_pool
        .start(settings.max_concurrent_scans.max(1))
        .await;

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        // F-G2-01: honor both SIGINT (operator ctrl_c) and SIGTERM (compose
        // stop, swarm/k8s, Render). As container PID 1 the process must handle
        // SIGTERM explicitly or the signal is discarded and the container is
        // force-killed without draining the worker pool.
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
        info!("Shutdown signal received");
        worker_pool.stop().await;
    })
    .await?;

    info!("Server stopped");
    Ok(())
}

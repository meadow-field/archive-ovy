pub mod error;
pub mod users;
pub mod web;

use std::sync::Arc;

use anyhow::Context as _;
use argon2::PasswordHasher as _;
use axum::{Router, http::StatusCode};
use axum_login::{login_required, tower_sessions::ExpiredDeletion as _};
use sqlx::SqlitePool;
use tower::ServiceBuilder;
use tower_sessions_sqlx_store::SqliteStore;
use tracing::instrument;
use tracing_subscriber::{layer::SubscriberExt as _, util::SubscriberInitExt as _};

use axum::response::Html;

use crate::users::UserBackend;

const DATABASE_URL_ENV: &str = "DATABASE_URL";
const DEFAULT_DATABASE: &str = "sqlite://archive-ovy.db";

const PORT_ENV: &str = "PORT";
const DEFAULT_PORT: u16 = 80;

#[derive(Clone)]
pub struct AppState {
    // SqlitePool is effectively an Arc, so it's cheap to clone
    pool: SqlitePool,
}

async fn not_found() -> (StatusCode, Html<&'static str>) {
    (
        StatusCode::NOT_FOUND,
        Html("<h1>404 - The page cannot be found.</h1>"),
    )
}

#[instrument]
async fn build_router(pool: SqlitePool) -> anyhow::Result<Router> {
    let session_store = SqliteStore::new(pool.clone());

    session_store
        .migrate()
        .await
        .context("migrating session store")?;

    // TODO: possibly delete expired cookies continously
    session_store.delete_expired().await.context("deleting expired sessions")?;
    
    let key = tower_sessions::cookie::Key::generate();

    let session_layer = tower_sessions::SessionManagerLayer::new(session_store)
        .with_secure(false)
        .with_expiry(axum_login::tower_sessions::Expiry::OnInactivity(
            tower_sessions::cookie::time::Duration::days(30),
        ))
        .with_signed(key);

    let backend = users::UserBackend {
        db: pool.clone(),
        dummy_password: Arc::new(
            argon2::Argon2::default()
                .hash_password(b"timing-attack-protection-dummy")
                .context("hashing initial password")?
                .to_string(),
        ),
    };

    let auth_layer = axum_login::AuthManagerLayerBuilder::new(backend, session_layer).build();

    let state = AppState { pool };

    Ok(Router::<AppState>::new()
        .merge(web::router())
        .layer(
            ServiceBuilder::new()
                .layer(axum::error_handling::HandleErrorLayer::new(|_| async {
                    StatusCode::REQUEST_TIMEOUT
                }))
                .layer(tower::timeout::TimeoutLayer::new(
                    std::time::Duration::from_secs(10),
                ))
                .layer(tower_http::trace::TraceLayer::new_for_http()),
        )
        .route_layer(login_required!(UserBackend, login_url = "/login"))
        .merge(web::auth::router())
        .layer(axum_messages::MessagesManagerLayer)
        .layer(auth_layer)
        .with_state(state)
        .fallback(not_found))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // axum logs rejections from built-in extractors with the `axum::rejection`
                // target, at `TRACE` level. `axum::rejection=trace` enables showing those events
                format!(
                    "{}=debug,tower_http=debug,axum::rejection=trace",
                    env!("CARGO_CRATE_NAME")
                )
                .into()
            }),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let db = std::env::var(DATABASE_URL_ENV);
    let database_url = db.as_deref().unwrap_or_else(|_| {
        tracing::info!(
            "DATABASE_URL env not set, using default URL {}",
            DEFAULT_DATABASE
        );
        DEFAULT_DATABASE
    });

    let pool = SqlitePool::connect(database_url)
        .await
        .context("starting database")?;

    sqlx::migrate!()
        .run(&pool)
        .await
        .context("running database migrations")?;

    let port = match std::env::var(PORT_ENV) {
        Ok(value) => value.trim().parse().unwrap_or_else(|_| {
            tracing::warn!(
                "PORT env was not a valid u16, using default port {}",
                DEFAULT_PORT
            );
            DEFAULT_PORT
        }),
        Err(_) => {
            tracing::info!("PORT env not set, using default port {}", DEFAULT_PORT);
            DEFAULT_PORT
        }
    };

    let router = build_router(pool.clone())
        .await
        .context("building router")?;

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .context("starting TCP server")?;

    // Axum never throws an error on axum::serve
    tracing::info!("Archive-ovy server started 🐟");

    axum::serve(listener, router)
        .await
        .context("serving axum server")?;

    Ok(())
}

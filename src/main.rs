pub mod error;
pub mod users;
pub mod utils;
pub mod web;
pub mod worker;

use std::{
    env::VarError::{NotPresent, NotUnicode},
    fmt::Display,
    sync::Arc,
};

use anyhow::Context as _;
use argon2::PasswordHasher as _;
use axum::{Router, http::StatusCode};
use axum_login::{login_required, tower_sessions::ExpiredDeletion as _};
use sqlx::SqlitePool;
use tokio::sync::Notify;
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

const WORKER_COUNT_ENV: &str = "WORKER_COUNT";
const DEFAULT_WORKER_COUNT: u32 = 3;

#[derive(Clone, Debug)]
pub struct AppState {
    // SqlitePool is effectively an Arc, so it's cheap to clone
    pool: SqlitePool,
    sender: async_channel::Sender<()>,
}

async fn not_found() -> (StatusCode, Html<&'static str>) {
    (
        StatusCode::NOT_FOUND,
        Html("<h1>404 - The page cannot be found.</h1>"),
    )
}

#[instrument]
pub(crate) async fn build_router(pool: SqlitePool, sender: async_channel::Sender<()>) -> anyhow::Result<Router> {
    let session_store = SqliteStore::new(pool.clone());

    session_store
        .migrate()
        .await
        .context("migrating session store")?;

    // TODO: possibly delete expired cookies continously
    session_store
        .delete_expired()
        .await
        .context("deleting expired sessions")?;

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

    let state = AppState { 
        pool,
        sender,
    };

    Ok(Router::<AppState>::new()
        .merge(web::router())
        .route_layer(login_required!(UserBackend, login_url = "/login"))
        .merge(web::auth::router())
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
        .layer(axum_messages::MessagesManagerLayer)
        .layer(auth_layer)
        .with_state(state)
        .fallback(not_found))
}

async fn display_setup_message(pool: &SqlitePool) -> anyhow::Result<()> {
    if !crate::users::admin_user_exists(pool).await? {
        println!(
            "No admin user has been registered yet. Navigate to the site to create one to start archiving websites."
        )
    }

    Ok(())
}

fn read_env_default<T: std::str::FromStr>(name: &'static str, default: impl Into<T> + Display) -> T {
    let env = std::env::var(name);

    let result = env.map(|x| x.parse::<T>().ok());

    match result {
        Ok(Some(res)) => res,
        Ok(None) => {
            tracing::warn!("{} env is invalid, using default {}", name, default);

            default.into()
        }
        Err(NotUnicode(_)) => {
            tracing::warn!(
                "{} env is not valid unicode, using default {}",
                name,
                default
            );

            default.into()
        }
        Err(NotPresent) => {
            tracing::info!("{} env not set, using default {}", name, default);

            default.into()
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                format!(
                    "{}=debug,tower_http=debug,axum::rejection=trace",
                    env!("CARGO_CRATE_NAME")
                )
                .into()
            }),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url: String = read_env_default(DATABASE_URL_ENV, DEFAULT_DATABASE);

    let pool = SqlitePool::connect(&database_url)
        .await
        .context("starting database")?;

    sqlx::migrate!()
        .run(&pool)
        .await
        .context("running database migrations")?;

    let port: u16 = read_env_default(PORT_ENV, DEFAULT_PORT);

    let worker_count = read_env_default(WORKER_COUNT_ENV, DEFAULT_WORKER_COUNT);

    let (tx, rx): (async_channel::Sender<()>, async_channel::Receiver<()>) = async_channel::unbounded();

    worker::spawn_workers(worker_count, &pool, rx).await?;

    let router = build_router(pool.clone(), tx)
        .await
        .context("building router")?;

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .context("starting TCP server")?;

    display_setup_message(&pool)
        .await
        .context("trying to display setup message")?;

    tracing::info!("Archive-ovy server started 🐟");

    println!("Archive-ovy server started 🐟");

    axum::serve(listener, router)
        .await
        .context("serving axum server")?;

    Ok(())
}

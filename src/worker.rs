use std::sync::Arc;

use sqlx::{Decode, Encode, Sqlite, SqlitePool, pool, prelude::FromRow};
use tokio::sync::Notify;

use crate::AppState;

#[derive(Debug, Clone, Copy, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
enum Status {
    Pending,
    Active,
    Completed,
    Canceled,
    Errored,
}

#[derive(FromRow)]
struct Job {
    id: i64,
    url: String,
}

async fn fetch_available(pool: &SqlitePool) -> anyhow::Result<Option<Job>> {
    Ok(sqlx::query_as!(
        Job,
        r#"
        UPDATE jobs
        SET status = 'active',
            started_at = CURRENT_TIMESTAMP
        WHERE id = (
            SELECT id
            FROM jobs
            WHERE status = 'pending'
            ORDER BY created_at ASC, id ASC
            LIMIT 1
        )
        RETURNING id, url
        "#
    )
    .fetch_optional(pool)
    .await?)
}

async fn run_job() -> anyhow::Result<()> {
    Ok(())
}

async fn handle_job(pool: &SqlitePool, job: Job) -> anyhow::Result<()> {
    match run_job().await {
        Ok(()) => {
            sqlx::query!(
                r#"
                UPDATE jobs
                SET status = 'completed',
                    completed_at = CURRENT_TIMESTAMP
                WHERE id = $1
                "#,
                job.id
            )
            .execute(pool)
            .await?;

            Ok(())
        }
        Err(e) => {
            let error_text = e.to_string();

            sqlx::query!(
                r#"
                UPDATE jobs
                SET status = 'errored',
                    error = $1
                WHERE id = $1
                "#,
                error_text
            )
            .execute(pool)
            .await?;

            Ok(())
        }
    }
}

async fn worker(pool: SqlitePool, receiver: async_channel::Receiver<()>) {
    while let Ok(Some(job)) = fetch_available(&pool).await {
        if let Err(e) = handle_job(&pool, job).await {
            tracing::error!(error = ?e, "error picking up old job");
        }
    }

    while let Ok(()) = receiver.recv().await {
        if let Ok(Some(job)) = fetch_available(&pool).await {
            if let Err(e) = handle_job(&pool, job).await {
                tracing::error!(error = ?e, "error running job");
            }
        }
    }
}

pub async fn spawn_workers(
    num: u32,
    pool: &SqlitePool,
    receiver: async_channel::Receiver<()>,
) -> anyhow::Result<()> {
    sqlx::query_scalar!(
        r"UPDATE jobs 
        SET status = 'pending'
        WHERE status = 'active'
        "
    )
    .execute(pool)
    .await?;

    for _ in 0..num {
        tokio::spawn(worker(pool.clone(), receiver.clone()));
    }

    Ok(())
}

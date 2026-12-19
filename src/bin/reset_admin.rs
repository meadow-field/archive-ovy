#[tokio::main]
async fn main() {
    let db = std::env::var(archive_ovy::DATABASE_URL_ENV);
    let database_url = db.as_deref().unwrap_or(archive_ovy::DEFAULT_DATABASE);

    let Ok(pool) = sqlx::SqlitePool::connect(&format!("{}?mode=rw", database_url)).await else {
        panic!("Could not connect to the pool.")
    };

    println!("Successfully connected to the database.");

    let Ok(result) = sqlx::query!(
        r"
        DELETE FROM users
        WHERE is_admin = 1
        ",
    )
    .execute(&pool)
    .await
    else {
        panic!("Could not delete the user.")
    };

    if result.rows_affected() >= 1 {
        println!("Successfully deleted the admin user. You can now navigate back to the site to register a new admin user.")
    } else {
        panic!("No admin user to delete.");
    }
}

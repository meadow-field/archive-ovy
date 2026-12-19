use std::sync::Arc;

use anyhow::Context as _;
use argon2::{Argon2, PasswordHasher as _, PasswordVerifier as _};
use axum_login::{AuthUser, AuthnBackend};
use secrecy::{ExposeSecret as _, SecretString};
use sqlx::SqlitePool;
use thiserror::Error;

use crate::AppState;

pub const USERNAME_MAX_LENGTH: usize = 32;

pub const PASSWORD_MIN_LENGTH: usize = 8;

pub const PASSWORD_MAX_LENGTH: usize = 128;

#[derive(serde::Deserialize, Clone, Debug, sqlx::prelude::FromRow)]
pub struct UserInfo {
    id: i64,
    pub username: String,
    // May be slightly unnecessary to turn this into a SecretString, but
    // there's little reason to not do so
    password_hash: secrecy::SecretString,
    pub is_admin: bool,
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct UserCredentials {
    pub username: String,
    pub password: secrecy::SecretString,
    pub next: Option<String>,
}

impl AuthUser for UserInfo {
    type Id = i64;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn session_auth_hash(&self) -> &[u8] {
        self.password_hash.expose_secret().as_bytes()
    }
}

async fn user_from_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<UserInfo>, sqlx::Error> {
    sqlx::query_as!(
        UserInfo,
        r#"
        SELECT id, username, password_hash, is_admin as "is_admin: bool" 
        FROM users 
        WHERE username = ?
        "#,
        username
    )
    .fetch_optional(pool)
    .await
}

async fn user_from_id(pool: &SqlitePool, id: i64) -> Result<Option<UserInfo>, sqlx::Error> {
    sqlx::query_as!(
        UserInfo,
        r#"
        SELECT id, username, password_hash, is_admin as "is_admin: bool" 
        FROM users 
        WHERE id = ?
        "#,
        id
    )
    .fetch_optional(pool)
    .await
}

#[derive(Clone)]
pub struct UserBackend {
    pub db: sqlx::SqlitePool,
    pub dummy_password: Arc<String>,
}

impl AuthnBackend for UserBackend {
    type User = UserInfo;
    type Credentials = UserCredentials;
    type Error = BackendError;

    async fn authenticate(
        &self,
        creds: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        let user = user_from_username(&self.db, &creds.username)
            .await
            .map_err(anyhow::Error::from)
            .context("getting user from username")?;

        let argon2 = Argon2::default();
        let dummy_arc = self.dummy_password.clone();

        tokio::task::spawn_blocking(move || {
            let target_hash = user
                .as_ref()
                .map(|x| x.password_hash.expose_secret())
                .unwrap_or(dummy_arc.as_str());

            match argon2.verify_password(creds.password.expose_secret().as_bytes(), target_hash) {
                Ok(()) if user.is_some() => Ok(user),
                Ok(()) | Err(argon2::password_hash::Error::PasswordInvalid) => {
                    Err(BackendError::InvalidCredentials)
                }
                Err(e) => Err(BackendError::Internal(
                    anyhow::Error::from(e).context("verifying password"),
                )),
            }
        })
        .await
        .context("password verification task failed")?
    }

    async fn get_user(
        &self,
        user_id: &axum_login::UserId<Self>,
    ) -> Result<Option<Self::User>, Self::Error> {
        Ok(user_from_id(&self.db, *user_id)
            .await
            .context("getting user from id")?)
    }
}

// Checks if a string is a valid password.
pub fn is_valid_password(password: &str) -> bool {
    let count = password.len(); // in bytes

    (PASSWORD_MIN_LENGTH..=PASSWORD_MAX_LENGTH).contains(&count)
}

/// Checks if a string is a valid username. Does not check for availability.
pub fn is_valid_username(username: &str) -> bool {
    username.chars().all(|c| char::is_ascii_alphanumeric(&c))
        && !username.is_empty()
        && username.len() <= USERNAME_MAX_LENGTH
}

pub fn validate_user(creds: &UserCredentials) -> bool {
    is_valid_password(&creds.password.expose_secret()) && is_valid_username(&creds.username)
}

pub async fn admin_user_exists(pool: &SqlitePool) -> anyhow::Result<bool> {
    let result: i64 = sqlx::query_scalar!(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM users
            WHERE is_admin = 1
        )
        "#
    )
    .fetch_one(pool)
    .await?;

    Ok(result == 1)
}

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

#[derive(Debug, Error)]
pub enum RegisterError {
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("username already taken")]
    UsernameTaken,

    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

pub async fn register_user(
    state: &AppState,
    creds: UserCredentials,
    is_admin: bool,
) -> Result<UserInfo, RegisterError> {
    if !validate_user(&creds) {
        return Err(RegisterError::InvalidCredentials);
    }

    let argon2 = Argon2::default();

    let password_hash = tokio::task::spawn_blocking(move || {
        Ok::<String, anyhow::Error>(
            argon2
                .hash_password(creds.password.expose_secret().as_bytes())?
                .to_string(),
        )
    })
    .await
    .context("hashing passsword with argon2")?
    .context("running password hashing task")?;

    let user = sqlx::query_as!(
        UserInfo,
        r#"
        INSERT INTO users (username, password_hash, is_admin)
        VALUES (?, ?, ?)
        ON CONFLICT(username) DO NOTHING
        RETURNING id, username, password_hash, is_admin as "is_admin: bool"
        "#,
        creds.username,
        password_hash,
        is_admin,
    )
    .fetch_optional(&state.pool)
    .await
    .context("creating user")?;

    debug_assert!(user.as_ref().is_none_or(|u| u.username == creds.username));

    user.ok_or(RegisterError::UsernameTaken)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::connect_info::MockConnectInfo,
        http::{self, Request, StatusCode},
    };
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use tower::{Service, ServiceExt}; // for `call`, `oneshot`, and `ready`

    #[tokio::test]
    async fn test_password_verification() {
        assert_eq!(is_valid_password(&"a".repeat(PASSWORD_MAX_LENGTH + 1)), false);
        assert_eq!(is_valid_password(&"a".repeat(PASSWORD_MAX_LENGTH)), true);
    }

    #[tokio::test]
    async fn test_username_verification() {
        assert_eq!(is_valid_username(&"a".repeat(USERNAME_MAX_LENGTH + 1)), false);
        assert_eq!(is_valid_username(&""), false);
        assert_eq!(is_valid_username(&"a".repeat(USERNAME_MAX_LENGTH)), true);

        assert_eq!(is_valid_username("aaaa$$aaa"), false);
    }
}
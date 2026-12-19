use std::f64::consts::E;

use anyhow::Context as _;
use askama::Template;
use axum::{
    Form, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
};
use axum_login::AuthSession;
use serde::Deserialize;

use axum_messages::{Message, Messages};
use url::Url;

use crate::{
    AppState,
    error::AppError,
    users::{
        BackendError, PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, USERNAME_MAX_LENGTH, UserBackend,
        UserCredentials,
    },
    utils::generate_query,
};

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate<'a> {
    username_max_length: usize,
    password_max_length: usize,
    password_min_length: usize,
    message: Option<&'a str>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", post(login_post))
        .route("/login", get(login_get))
        .route("/logout", get(logout))
        .route("/setup", get(setup))
        .route("/register_admin", post(register_admin))
}

async fn setup(State(state): State<AppState>) -> Result<impl IntoResponse, AppError> {
    if crate::users::admin_user_exists(&state.pool)
        .await
        .context("checking for existing admin user")?
    {
        return Ok(Redirect::to("/").into_response());
    }

    Ok(render_admin_template(None)?.into_response())
}

/// Registers a single admin.
async fn register_admin(
    mut auth_session: axum_login::AuthSession<UserBackend>,
    messages: Messages,
    State(state): State<AppState>,
    Form(creds): Form<UserCredentials>,
) -> Result<impl IntoResponse, AppError> {
    // Check that there isn't an admin user again, otherwise
    // a user could make a post request to /register_admin without
    // going through /setup and make an admin account
    if crate::users::admin_user_exists(&state.pool)
        .await
        .context("checking for existing admin user")?
    {
        return Ok(Redirect::to("/").into_response());
    }

    let user = match crate::users::register_user(&state, creds, true).await {
        Err(crate::users::RegisterError::Internal(e)) => Err(e.context("registering admin user"))?,
        Err(_) => {
            messages.error("Username is already taken.");

            return Ok(Redirect::to("/register_admin").into_response());
        }
        Ok(u) => u,
    };

    tracing::debug!("created admin user");

    match auth_session.login(&user).await {
        // TODO: reduce redundacy
        Err(e) => Err(anyhow::Error::from(e).context("logging in admin user"))?,
        Ok(_) => Ok(Redirect::to("/").into_response()),
    }
}

fn render_admin_template(message: Option<&str>) -> anyhow::Result<Html<String>> {
    Ok(Html(
        SetupTemplate {
            username_max_length: USERNAME_MAX_LENGTH,
            password_max_length: PASSWORD_MAX_LENGTH,
            password_min_length: PASSWORD_MIN_LENGTH,
            message,
        }
            .render()
            .context("rendering login template")?,
    ))
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    message: Option<&'a str>,
    next: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
pub struct LoginInfo {
    next: Option<String>,
}

fn get_status_text(code: StatusCode) -> &'static str {
    match code {
        StatusCode::UNAUTHORIZED => "Invalid username or password.",
        _ => "An internal server error occured.",
    }
}

pub async fn login_post(
    mut auth_session: AuthSession<UserBackend>,
    Form(creds): Form<UserCredentials>,
) -> Result<impl IntoResponse, AppError> {
    let user = match auth_session.authenticate(creds.clone()).await {
        Ok(Some(user)) => user,
        other @ _ => {
            // TODO: redesign this
            let status_code = match other {
                Err(axum_login::Error::Backend(BackendError::InvalidCredentials)) | Ok(None) => {
                    tracing::info!("invalid login for {}", creds.username);
                    StatusCode::UNAUTHORIZED
                }
                Err(e) => {
                    tracing::error!(error = ?e, "error logging in user");
                    StatusCode::INTERNAL_SERVER_ERROR
                }
                // Covered by above
                _ => unreachable!(),
            };

            return Ok((
                status_code,
                render_login_message(creds.next.as_deref(), Some(get_status_text(status_code)))?,
            )
                .into_response());
        }
    };

    match auth_session.login(&user).await {
        Err(e) => Err(anyhow::Error::from(e).context("logging in user"))?,
        _ => {
            tracing::debug!("logged in user {}", &user.username);

            Ok(if let Some(ref next) = creds.next {
                Redirect::to(next)
            } else {
                Redirect::to("/")
            }
            .into_response())
        }
    }
}

pub async fn login_get(
    State(state): State<AppState>,
    auth_session: AuthSession<UserBackend>,
    Query(LoginInfo { next }): Query<LoginInfo>,
) -> Result<impl IntoResponse, AppError> {
    if !crate::users::admin_user_exists(&state.pool).await? {
        return Ok(Redirect::to("/setup").into_response());
    }

    if auth_session.user.is_some() {
        return Ok(Redirect::to(next.as_deref().unwrap_or("/")).into_response());
    }

    Ok(render_login_message(next.as_deref(), None)?.into_response())
}

fn render_login_message(next: Option<&str>, message: Option<&str>) -> anyhow::Result<Html<String>> {
    Ok(Html(
        LoginTemplate { message, next }
            .render()
            .context("rendering login template")?,
    ))
}

pub async fn logout(
    mut auth_session: AuthSession<UserBackend>,
) -> Result<impl IntoResponse, AppError> {
    match auth_session.logout().await {
        Err(e) => Err(AppError::Internal(
            anyhow::Error::from(e).context("logging out user"),
        )),
        Ok(user) => {
            let username = user
                .as_ref()
                .map(|x| x.username.as_str())
                .unwrap_or("(none)");

            tracing::debug!("logged out user {}", username);

            Ok(Redirect::to("/login").into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::connect_info::MockConnectInfo,
        http::{self, Request, StatusCode, header},
    };
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tower::{Service, ServiceExt};

    #[sqlx::test]
    async fn test_setup(pool: sqlx::SqlitePool) {
        let (sender, _): (async_channel::Sender<()>, async_channel::Receiver<()>) =
            async_channel::unbounded();

        let mut app = crate::build_router(pool.clone(), sender).await.unwrap();

        let request = Request::post("/register_admin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=testname&password=testpassword"))
            .unwrap();

        let response = app.call(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let exists = sqlx::query_scalar!(
            r"SELECT EXISTS (
                SELECT 1
                FROM users
                WHERE username = $1 AND is_admin = 1
            )",
            "testname"
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let _ = Request::post("/register_admin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=testname&password=testpassword"))
            .unwrap();

        assert_eq!(exists, 1);
    }
}

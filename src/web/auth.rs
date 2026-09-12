use anyhow::Context as _;
use askama::Template;
use axum::{
    Form, Router,
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
};
use axum_login::AuthSession;
use serde::Deserialize;

use axum_messages::{Message, Messages};

use crate::{
    AppState,
    error::AppError,
    users::{
        PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, USERNAME_MAX_LENGTH, UserBackend, UserCredentials,
    },
};

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate {
    username_max_length: usize,
    password_max_length: usize,
    password_min_length: usize,
    message: Option<String>,
}

impl SetupTemplate {
    fn new(message: Option<String>) -> Self {
        SetupTemplate {
            username_max_length: USERNAME_MAX_LENGTH,
            password_max_length: PASSWORD_MAX_LENGTH,
            password_min_length: PASSWORD_MIN_LENGTH,
            message,
        }
    }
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
    if crate::users::admin_user_exists(&state).await.context("checking for existing admin user")? {
        return Ok(Redirect::to("/").into_response());
    }

    Ok(Html(
        SetupTemplate::new(None)
            .render()
            .context("rendering template")?,
    )
    .into_response())
}

/// Registers a single admin.
async fn register_admin(
    mut auth_session: axum_login::AuthSession<UserBackend>,
    State(state): State<AppState>,
    Form(creds): Form<UserCredentials>,
) -> Result<impl IntoResponse, AppError> {
    // Check that there isn't an admin user again, otherwise 
    // a user could make a post request to /register_admin without
    // going through /setup and make an admin account
    if crate::users::admin_user_exists(&state).await.context("checking for existing admin user")? {
        return Ok(Redirect::to("/").into_response());
    }

    let user = crate::users::register_user(&state, creds, true)
        .await
        .context("registering admin user")?;

    match auth_session.login(&user).await {
        // TODO: reduce redundacy
        Err(e) => Err(anyhow::Error::from(e).context("logging in admin user"))?,
        Ok(_) => Ok(Redirect::to("/").into_response()),
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    messages: Vec<Message>,
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NextUrl {
    next: Option<String>,
}

pub async fn login_post(
    mut auth_session: axum_login::AuthSession<UserBackend>,
    messages: Messages,
    Form(creds): Form<UserCredentials>,
) -> Result<impl IntoResponse, AppError> {
    let user = match auth_session.authenticate(creds.clone()).await {
        Ok(Some(user)) => user,
        _ => {
            messages.error("Invalid username or password.");

            let mut login_url = "/login".to_string();
            if let Some(next) = creds.next {
                login_url = format!("{login_url}?next={next}");
            };

            return Ok(Redirect::to(&login_url).into_response());
        }
    };

    match auth_session.login(&user).await {
        Err(e) => Err(anyhow::Error::from(e).context("logging in user"))?,
        _ => {
            messages.success(format!("Successfully logged in as {}", &user.username));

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
    messages: Messages,
    Query(NextUrl { next }): Query<NextUrl>,
) -> Result<impl IntoResponse, AppError> {
    if !crate::users::admin_user_exists(&state).await? {
        return Ok(Redirect::to("/setup").into_response());
    }

    Ok(Html(
        LoginTemplate {
            messages: messages.into_iter().collect(),
            next,
        }
        .render()
        .context("rendering login template")?,
    )
    .into_response())
}

pub async fn logout(
    mut auth_session: AuthSession<UserBackend>,
) -> Result<impl IntoResponse, AppError> {
    match auth_session.logout().await {
        Err(e) => Err(AppError::Internal(
            anyhow::Error::from(e).context("logging out user"),
        )),
        Ok(_) => Ok(Redirect::to("/login").into_response()),
    }
}


use askama::Template;
use axum::{
    Router,
    response::{Html, IntoResponse},
    routing::get,
};

use crate::AppState;

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {}

pub fn router() -> Router<AppState> {
    Router::new().route("/", get(index))
}

pub async fn index() -> impl axum::response::IntoResponse {
    Html(IndexTemplate {}.render().unwrap()).into_response()
}

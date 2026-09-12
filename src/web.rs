pub mod auth;
pub mod index;
pub mod templates;

use axum::Router;

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new().merge(index::router())
}
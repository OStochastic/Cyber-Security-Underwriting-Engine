pub mod error;
pub mod routes;
pub mod state;

use axum::routing::{get, post};
use axum::Router;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(routes::health::health))
        .route("/v1/ruleset", get(routes::health::ruleset))
        .route("/v1/scans/external", post(routes::scans::create_scan))
        .route("/v1/scans/{scan_id}", get(routes::scans::get_scan))
        .route(
            "/v1/assessments",
            post(routes::assessments::create_assessment)
                .get(routes::assessments::list_assessments),
        )
        .route(
            "/v1/assessments/{assessment_id}",
            get(routes::assessments::get_assessment),
        )
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

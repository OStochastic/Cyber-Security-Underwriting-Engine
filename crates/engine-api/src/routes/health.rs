use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub database: &'static str,
    pub ruleset_version: String,
    pub ruleset_hash: String,
}

pub async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    state.repository.health_check().await?;
    Ok(Json(HealthResponse {
        status: "ok",
        database: "ok",
        ruleset_version: state.risk_engine.ruleset_version().to_string(),
        ruleset_hash: state.risk_engine.ruleset_hash().to_string(),
    }))
}

#[derive(Debug, Serialize)]
pub struct RulesetResponse {
    pub ruleset_version: String,
    pub ruleset_hash: String,
    pub config: engine_core::RiskModelConfig,
}

pub async fn ruleset(State(state): State<AppState>) -> Json<RulesetResponse> {
    let loaded = state.risk_engine.config();
    Json(RulesetResponse {
        ruleset_version: loaded.config.ruleset_version.clone(),
        ruleset_hash: loaded.sha256_hash.clone(),
        config: loaded.config.clone(),
    })
}

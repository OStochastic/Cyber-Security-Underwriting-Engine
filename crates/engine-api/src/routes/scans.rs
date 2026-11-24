use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use engine_core::{EngineError, ExternalAttackSurface};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct CreateScanRequest {
    pub domain: String,
}

pub async fn create_scan(
    State(state): State<AppState>,
    Json(payload): Json<CreateScanRequest>,
) -> Result<(StatusCode, Json<ExternalAttackSurface>), ApiError> {
    let surface = state.collector.collect(&payload.domain).await?;
    state.repository.save_scan(&surface).await?;
    Ok((StatusCode::CREATED, Json(surface)))
}

pub async fn get_scan(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
) -> Result<Json<ExternalAttackSurface>, ApiError> {
    let scan = state
        .repository
        .get_scan(scan_id)
        .await?
        .ok_or_else(|| EngineError::NotFound(format!("scan '{scan_id}' not found")))?;
    Ok(Json(scan))
}

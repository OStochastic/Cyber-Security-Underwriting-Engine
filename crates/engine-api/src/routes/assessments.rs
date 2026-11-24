use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use engine_core::{
    DecisionStatus, EngineError, ExternalAttackSurface, UnderwritingApplication,
    UnderwritingDecision,
};
use engine_storage::{AssessmentFilter, AssessmentRecord, AssessmentSummary};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct CreateAssessmentRequest {
    pub application: UnderwritingApplication,
    /// Optional existing scan ID to reuse instead of launching a fresh passive scan.
    #[serde(default)]
    pub scan_id: Option<Uuid>,
    /// Optional pre-collected external attack surface snapshot (useful for replay / what-if analysis).
    #[serde(default)]
    pub external_surface_override: Option<ExternalAttackSurface>,
}

pub async fn create_assessment(
    State(state): State<AppState>,
    Json(payload): Json<CreateAssessmentRequest>,
) -> Result<(StatusCode, Json<UnderwritingDecision>), ApiError> {
    payload.application.validate()?;

    let surface = if let Some(override_surface) = payload.external_surface_override {
        state.repository.save_scan(&override_surface).await?;
        override_surface
    } else if let Some(existing_scan_id) = payload.scan_id {
        state
            .repository
            .get_scan(existing_scan_id)
            .await?
            .ok_or_else(|| EngineError::NotFound(format!("scan '{existing_scan_id}' not found")))?
    } else {
        let domain = payload.application.normalized_primary_domain();
        let fresh = state.collector.collect(&domain).await?;
        state.repository.save_scan(&fresh).await?;
        fresh
    };

    let decision = state.risk_engine.evaluate(&payload.application, &surface)?;
    state
        .repository
        .save_assessment(&payload.application, &decision)
        .await?;

    Ok((StatusCode::CREATED, Json(decision)))
}

pub async fn get_assessment(
    State(state): State<AppState>,
    Path(assessment_id): Path<Uuid>,
) -> Result<Json<AssessmentRecord>, ApiError> {
    let record = state
        .repository
        .get_assessment(assessment_id)
        .await?
        .ok_or_else(|| {
            EngineError::NotFound(format!("assessment '{assessment_id}' not found"))
        })?;
    Ok(Json(record))
}

#[derive(Debug, Deserialize)]
pub struct ListAssessmentsQuery {
    pub domain: Option<String>,
    pub decision_status: Option<DecisionStatus>,
    pub limit: Option<u32>,
}

pub async fn list_assessments(
    State(state): State<AppState>,
    Query(q): Query<ListAssessmentsQuery>,
) -> Result<Json<Vec<AssessmentSummary>>, ApiError> {
    let filter = AssessmentFilter {
        domain: q.domain.map(|d| engine_core::normalize_domain(&d)),
        decision_status: q.decision_status,
        limit: q.limit,
    };
    let items = state.repository.list_assessments(&filter).await?;
    Ok(Json(items))
}

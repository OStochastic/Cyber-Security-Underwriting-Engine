use async_trait::async_trait;
use chrono::{DateTime, Utc};
use engine_core::{
    Currency, DecisionStatus, EngineResult, ExternalAttackSurface, RiskTier,
    UnderwritingApplication, UnderwritingDecision,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentSummary {
    pub assessment_id: Uuid,
    pub scan_id: Uuid,
    pub company_name: String,
    pub target_domain: String,
    pub ruleset_version: String,
    pub decision_status: DecisionStatus,
    pub risk_tier: RiskTier,
    pub combined_risk_score: f64,
    pub indicative_annual_premium: Option<Decimal>,
    pub currency: Option<Currency>,
    pub assessed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentRecord {
    pub application: UnderwritingApplication,
    pub external_surface: ExternalAttackSurface,
    pub decision: UnderwritingDecision,
}

#[derive(Debug, Clone, Default)]
pub struct AssessmentFilter {
    pub domain: Option<String>,
    pub decision_status: Option<DecisionStatus>,
    pub limit: Option<u32>,
}

#[async_trait]
pub trait AssessmentRepository: Send + Sync {
    async fn save_scan(&self, scan: &ExternalAttackSurface) -> EngineResult<()>;
    async fn get_scan(&self, scan_id: Uuid) -> EngineResult<Option<ExternalAttackSurface>>;

    async fn save_assessment(
        &self,
        application: &UnderwritingApplication,
        decision: &UnderwritingDecision,
    ) -> EngineResult<()>;

    async fn get_assessment(&self, assessment_id: Uuid) -> EngineResult<Option<AssessmentRecord>>;

    async fn list_assessments(
        &self,
        filter: &AssessmentFilter,
    ) -> EngineResult<Vec<AssessmentSummary>>;

    async fn health_check(&self) -> EngineResult<()>;
}

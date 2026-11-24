use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::attack_surface::CollectionWarning;
use crate::domain::questionnaire::Currency;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnderwritingDecision {
    pub assessment_id: Uuid,
    pub scan_id: Uuid,
    pub assessed_at: DateTime<Utc>,
    pub ruleset_version: String,
    pub ruleset_hash: String,
    pub company_name: String,
    pub target_domain: String,
    pub decision_status: DecisionStatus,
    pub risk_tier: RiskTier,
    pub scores: ScoreBreakdown,
    #[serde(default)]
    pub hard_stops: Vec<HardStopTrigger>,
    #[serde(default)]
    pub discrepancies: Vec<ControlDiscrepancy>,
    #[serde(default)]
    pub risk_factors: Vec<RiskFactorEvaluation>,
    pub pricing: Option<IndicativePricing>,
    #[serde(default)]
    pub collection_warnings: Vec<CollectionWarning>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    AutoApprove,
    ReferToUnderwriter,
    DeclineHardStop,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    TierA,
    TierB,
    TierC,
    TierD,
    Declined,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScoreBreakdown {
    pub technical_score: f64,
    pub controls_score: f64,
    pub discrepancy_penalty: f64,
    pub combined_risk_score: f64,
    pub technical_weight: f64,
    pub controls_weight: f64,
    pub technical_subscores: TechnicalSubscores,
    pub control_subscores: ControlSubscores,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TechnicalSubscores {
    pub network_exposure: f64,
    pub vulnerabilities_and_headers: f64,
    pub dns_email: f64,
    pub tls: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlSubscores {
    pub identity: f64,
    pub endpoint: f64,
    pub backups: f64,
    pub patching_and_governance: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HardStopAction {
    Decline,
    Refer,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FactorSource {
    Technical,
    Questionnaire,
    CrossCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardStopTrigger {
    pub rule_id: String,
    pub title: String,
    pub action: HardStopAction,
    pub source: FactorSource,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlDiscrepancy {
    pub discrepancy_id: String,
    pub title: String,
    pub claimed_control: String,
    pub observed_finding: String,
    pub penalty_points: f64,
    pub underwriter_note: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    DnsEmail,
    Tls,
    HttpHeaders,
    NetworkExposure,
    Vulnerabilities,
    Identity,
    Endpoint,
    Backups,
    PatchingGovernance,
    Discrepancy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Positive,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskFactorEvaluation {
    pub factor_id: String,
    pub category: RiskCategory,
    pub source: FactorSource,
    pub title: String,
    pub severity: FindingSeverity,
    /// Risk point contribution within its subcategory (0..=100) or discrepancy penalty.
    pub impact_points: f64,
    pub rationale: String,
    pub evidence: String,
    pub recommendation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndicativePricing {
    pub currency: Currency,
    pub base_premium: Decimal,
    pub industry_multiplier: Decimal,
    pub risk_score_multiplier: Decimal,
    pub limit_factor: Decimal,
    pub deductible_factor: Decimal,
    pub indicative_annual_premium: Decimal,
    #[serde(default)]
    pub pricing_notes: Vec<String>,
}

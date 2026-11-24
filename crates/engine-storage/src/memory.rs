use std::collections::HashMap;

use async_trait::async_trait;
use engine_core::{
    EngineResult, ExternalAttackSurface, UnderwritingApplication, UnderwritingDecision,
};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::repository::{
    AssessmentFilter, AssessmentRecord, AssessmentRepository, AssessmentSummary,
};

#[derive(Default)]
pub struct InMemoryRepository {
    scans: RwLock<HashMap<Uuid, ExternalAttackSurface>>,
    assessments: RwLock<HashMap<Uuid, (UnderwritingApplication, UnderwritingDecision)>>,
}

#[async_trait]
impl AssessmentRepository for InMemoryRepository {
    async fn save_scan(&self, scan: &ExternalAttackSurface) -> EngineResult<()> {
        self.scans.write().await.insert(scan.scan_id, scan.clone());
        Ok(())
    }

    async fn get_scan(&self, scan_id: Uuid) -> EngineResult<Option<ExternalAttackSurface>> {
        Ok(self.scans.read().await.get(&scan_id).cloned())
    }

    async fn save_assessment(
        &self,
        application: &UnderwritingApplication,
        decision: &UnderwritingDecision,
    ) -> EngineResult<()> {
        self.assessments.write().await.insert(
            decision.assessment_id,
            (application.clone(), decision.clone()),
        );
        Ok(())
    }

    async fn get_assessment(&self, assessment_id: Uuid) -> EngineResult<Option<AssessmentRecord>> {
        let assessments = self.assessments.read().await;
        let scans = self.scans.read().await;
        if let Some((app, dec)) = assessments.get(&assessment_id) {
            if let Some(scan) = scans.get(&dec.scan_id) {
                return Ok(Some(AssessmentRecord {
                    application: app.clone(),
                    external_surface: scan.clone(),
                    decision: dec.clone(),
                }));
            }
        }
        Ok(None)
    }

    async fn list_assessments(
        &self,
        filter: &AssessmentFilter,
    ) -> EngineResult<Vec<AssessmentSummary>> {
        let assessments = self.assessments.read().await;
        let mut list: Vec<AssessmentSummary> = assessments
            .values()
            .filter(|(_, dec)| {
                filter
                    .domain
                    .as_deref()
                    .map(|d| d == dec.target_domain)
                    .unwrap_or(true)
            })
            .filter(|(_, dec)| {
                filter
                    .decision_status
                    .map(|s| s == dec.decision_status)
                    .unwrap_or(true)
            })
            .map(|(_, dec)| AssessmentSummary {
                assessment_id: dec.assessment_id,
                scan_id: dec.scan_id,
                company_name: dec.company_name.clone(),
                target_domain: dec.target_domain.clone(),
                ruleset_version: dec.ruleset_version.clone(),
                decision_status: dec.decision_status,
                risk_tier: dec.risk_tier,
                combined_risk_score: dec.scores.combined_risk_score,
                indicative_annual_premium: dec
                    .pricing
                    .as_ref()
                    .map(|p| p.indicative_annual_premium),
                currency: dec.pricing.as_ref().map(|p| p.currency),
                assessed_at: dec.assessed_at,
            })
            .collect();

        list.sort_by(|a, b| b.assessed_at.cmp(&a.assessed_at));
        if let Some(limit) = filter.limit {
            list.truncate(limit as usize);
        }
        Ok(list)
    }

    async fn health_check(&self) -> EngineResult<()> {
        Ok(())
    }
}

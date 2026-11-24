use std::sync::Arc;

use engine_ingest::AttackSurfaceCollector;
use engine_rules::RiskEngine;
use engine_storage::AssessmentRepository;

#[derive(Clone)]
pub struct AppState {
    pub risk_engine: Arc<RiskEngine>,
    pub collector: Arc<AttackSurfaceCollector>,
    pub repository: Arc<dyn AssessmentRepository>,
}

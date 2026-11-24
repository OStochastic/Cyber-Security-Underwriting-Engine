use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_api::build_router;
use engine_api::state::AppState;
use engine_core::{
    DecisionStatus, ExternalAttackSurface, LoadedRiskModelConfig, RiskTier, UnderwritingDecision,
};
use engine_ingest::mocks::{
    MockCveProvider, MockDnsProvider, MockExposureProvider, MockHttpHeaderInspector,
    MockTlsInspector,
};
use engine_ingest::{AttackSurfaceCollector, IpExposureRecord};
use engine_rules::RiskEngine;
use engine_storage::{AssessmentRecord, AssessmentSummary, SqliteRepository};
use serde_json::json;
use tower::ServiceExt;

async fn test_app(exposure: MockExposureProvider) -> axum::Router {
    let cfg_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/risk_model.v1.yaml");
    let loaded = LoadedRiskModelConfig::from_file(cfg_path).expect("load risk model");
    let risk_engine = Arc::new(RiskEngine::new(loaded));
    let repository = Arc::new(SqliteRepository::in_memory().await.expect("sqlite memory"));
    let collector = Arc::new(AttackSurfaceCollector::new(
        Arc::new(MockDnsProvider::default()),
        Arc::new(MockTlsInspector::default()),
        Arc::new(MockHttpHeaderInspector::default()),
        Arc::new(exposure),
        Arc::new(MockCveProvider::default()),
        Duration::from_secs(2),
    ));

    build_router(AppState {
        risk_engine,
        collector,
        repository,
    })
}

fn sample_application_json(mfa_admin: bool) -> serde_json::Value {
    json!({
        "company": {
            "company_name": "Nordic Fintech AB",
            "primary_domain": "nordicfintech.se",
            "additional_domains": [],
            "industry": "finance",
            "nace_code": "64.19",
            "annual_revenue": "120000000",
            "currency": "SEK",
            "employee_count": 110,
            "country_code": "SE"
        },
        "controls": {
            "identity": {
                "mfa_on_email": true,
                "mfa_on_vpn_remote": true,
                "mfa_on_privileged_admin": mfa_admin,
                "sso_enforced": true,
                "pam_deployed": true
            },
            "endpoint": {
                "edr_deployed": true,
                "edr_coverage_pct": 97,
                "mdm_enforced": true
            },
            "backups": {
                "has_backups": true,
                "offline_or_immutable_backups": true,
                "restore_test_frequency": "quarterly",
                "rto_hours": 12
            },
            "patching": {
                "critical_patch_cadence": "within7d",
                "automated_vuln_scanning": true,
                "eol_systems_in_production": false
            },
            "governance": {
                "incident_response_plan": true,
                "annual_security_training": true,
                "cyber_claims_last_3_years": 0
            }
        },
        "coverage": {
            "requested_limit": "20000000",
            "requested_deductible": "200000"
        }
    })
}

#[tokio::test]
async fn full_assessment_lifecycle_persisted_in_sqlite() {
    let app = test_app(MockExposureProvider::clean_https()).await;

    // 1. Health check
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Run external scan
    let scan_req = Request::builder()
        .method("POST")
        .uri("/v1/scans/external")
        .header("content-type", "application/json")
        .body(Body::from(json!({"domain": "nordicfintech.se"}).to_string()))
        .unwrap();
    let scan_resp = app.clone().oneshot(scan_req).await.unwrap();
    assert_eq!(scan_resp.status(), StatusCode::CREATED);
    let scan_bytes = axum::body::to_bytes(scan_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let scan: ExternalAttackSurface = serde_json::from_slice(&scan_bytes).unwrap();
    assert_eq!(scan.target_domain, "nordicfintech.se");

    // 3. Create assessment reusing scan_id
    let assess_body = json!({
        "application": sample_application_json(true),
        "scan_id": scan.scan_id
    });
    let assess_req = Request::builder()
        .method("POST")
        .uri("/v1/assessments")
        .header("content-type", "application/json")
        .body(Body::from(assess_body.to_string()))
        .unwrap();
    let assess_resp = app.clone().oneshot(assess_req).await.unwrap();
    assert_eq!(assess_resp.status(), StatusCode::CREATED);
    let assess_bytes = axum::body::to_bytes(assess_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let decision: UnderwritingDecision = serde_json::from_slice(&assess_bytes).unwrap();
    assert_eq!(decision.decision_status, DecisionStatus::AutoApprove);
    assert_eq!(decision.risk_tier, RiskTier::TierA);
    assert!(decision.pricing.is_some());

    // 4. Retrieve stored assessment record
    let get_req = Request::builder()
        .uri(format!("/v1/assessments/{}", decision.assessment_id))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let rec_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rec: AssessmentRecord = serde_json::from_slice(&rec_bytes).unwrap();
    assert_eq!(rec.decision.assessment_id, decision.assessment_id);
    assert_eq!(rec.external_surface.scan_id, scan.scan_id);

    // 5. List assessments filtered by domain
    let list_req = Request::builder()
        .uri("/v1/assessments?domain=nordicfintech.se")
        .body(Body::empty())
        .unwrap();
    let list_resp = app.oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let summaries: Vec<AssessmentSummary> = serde_json::from_slice(&list_bytes).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].assessment_id, decision.assessment_id);
}

#[tokio::test]
async fn exposed_rdp_from_mock_provider_declines_assessment() {
    let mut exposure = MockExposureProvider::clean_https();
    exposure.default_record = IpExposureRecord {
        ip: None,
        ports: vec![443, 3389],
        cpes: vec![],
        vulns: vec![],
        hostnames: vec![],
    };
    let app = test_app(exposure).await;

    let assess_body = json!({
        "application": sample_application_json(true)
    });
    let req = Request::builder()
        .method("POST")
        .uri("/v1/assessments")
        .header("content-type", "application/json")
        .body(Body::from(assess_body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let decision: UnderwritingDecision = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decision.decision_status, DecisionStatus::DeclineHardStop);
    assert_eq!(decision.risk_tier, RiskTier::Declined);
    assert!(decision.pricing.is_none());
    assert!(decision.hard_stops.iter().any(|h| h.rule_id == "HS-002"));
}

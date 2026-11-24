use chrono::{DateTime, Utc};
use engine_core::{
    DecisionStatus, EngineResult, ExternalAttackSurface, HardStopAction, LoadedRiskModelConfig,
    RiskTier, UnderwritingApplication, UnderwritingDecision,
};
use uuid::Uuid;

use crate::hard_stops::evaluate_hard_stops;
use crate::pricing::calculate_indicative_pricing;
use crate::scoring::compute_scores;

#[derive(Debug, Clone)]
pub struct RiskEngine {
    loaded_config: LoadedRiskModelConfig,
}

impl RiskEngine {
    pub fn new(loaded_config: LoadedRiskModelConfig) -> Self {
        Self { loaded_config }
    }

    pub fn ruleset_version(&self) -> &str {
        &self.loaded_config.config.ruleset_version
    }

    pub fn ruleset_hash(&self) -> &str {
        &self.loaded_config.sha256_hash
    }

    pub fn config(&self) -> &LoadedRiskModelConfig {
        &self.loaded_config
    }

    pub fn evaluate(
        &self,
        app: &UnderwritingApplication,
        surface: &ExternalAttackSurface,
    ) -> EngineResult<UnderwritingDecision> {
        self.evaluate_with_metadata(app, surface, Uuid::new_v4(), Utc::now())
    }

    /// Deterministic evaluation entrypoint with explicit ID and timestamp for reproducible tests.
    pub fn evaluate_with_metadata(
        &self,
        app: &UnderwritingApplication,
        surface: &ExternalAttackSurface,
        assessment_id: Uuid,
        assessed_at: DateTime<Utc>,
    ) -> EngineResult<UnderwritingDecision> {
        app.validate()?;

        let cfg = &self.loaded_config.config;
        let hard_stops = evaluate_hard_stops(app, surface, &cfg.hard_stops);
        let scoring = compute_scores(app, surface, cfg);

        let has_decline_hard_stop = hard_stops
            .iter()
            .any(|h| h.action == HardStopAction::Decline);
        let has_refer_hard_stop = hard_stops
            .iter()
            .any(|h| h.action == HardStopAction::Refer);
        let has_critical_collection_warning =
            surface.warnings.iter().any(|w| w.critical_source);

        let score = scoring.scores.combined_risk_score;
        let auto_decline_by_score = cfg
            .tier_thresholds
            .auto_decline_above
            .map(|limit| score > limit)
            .unwrap_or(false);

        let (decision_status, risk_tier) = if has_decline_hard_stop || auto_decline_by_score {
            (DecisionStatus::DeclineHardStop, RiskTier::Declined)
        } else {
            let tier = if score <= cfg.tier_thresholds.tier_a_max {
                RiskTier::TierA
            } else if score <= cfg.tier_thresholds.tier_b_max {
                RiskTier::TierB
            } else if score <= cfg.tier_thresholds.tier_c_max {
                RiskTier::TierC
            } else {
                RiskTier::TierD
            };

            let status = if has_refer_hard_stop
                || has_critical_collection_warning
                || matches!(tier, RiskTier::TierC | RiskTier::TierD)
                || !scoring.discrepancies.is_empty()
            {
                DecisionStatus::ReferToUnderwriter
            } else {
                DecisionStatus::AutoApprove
            };

            (status, tier)
        };

        let pricing = if decision_status == DecisionStatus::DeclineHardStop {
            None
        } else {
            Some(calculate_indicative_pricing(app, score, cfg))
        };

        Ok(UnderwritingDecision {
            assessment_id,
            scan_id: surface.scan_id,
            assessed_at,
            ruleset_version: cfg.ruleset_version.clone(),
            ruleset_hash: self.loaded_config.sha256_hash.clone(),
            company_name: app.company.company_name.clone(),
            target_domain: app.normalized_primary_domain(),
            decision_status,
            risk_tier,
            scores: scoring.scores,
            hard_stops,
            discrepancies: scoring.discrepancies,
            risk_factors: scoring.risk_factors,
            pricing,
            collection_warnings: surface.warnings.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use engine_core::*;
    use rust_decimal::prelude::FromPrimitive;
    use rust_decimal::Decimal;

    fn load_engine() -> RiskEngine {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/risk_model.v1.yaml");
        let cfg = LoadedRiskModelConfig::from_file(path).expect("load v1 config");
        RiskEngine::new(cfg)
    }

    fn strong_application() -> UnderwritingApplication {
        UnderwritingApplication {
            company: CompanyProfile {
                company_name: "Svea Secure AB".into(),
                primary_domain: "sveasecure.se".into(),
                additional_domains: vec![],
                industry: IndustrySector::Technology,
                nace_code: Some("62.01".into()),
                annual_revenue: Decimal::from_u64(80_000_000).unwrap(),
                currency: Currency::Sek,
                employee_count: 90,
                country_code: "SE".into(),
            },
            controls: SecurityControls {
                identity: IdentityControls {
                    mfa_on_email: true,
                    mfa_on_vpn_remote: true,
                    mfa_on_privileged_admin: true,
                    sso_enforced: true,
                    pam_deployed: true,
                },
                endpoint: EndpointControls {
                    edr_deployed: true,
                    edr_coverage_pct: 98,
                    mdm_enforced: true,
                },
                backups: BackupControls {
                    has_backups: true,
                    offline_or_immutable_backups: true,
                    restore_test_frequency: TestFrequency::Monthly,
                    rto_hours: Some(6),
                },
                patching: PatchingControls {
                    critical_patch_cadence: PatchCadence::Within72h,
                    automated_vuln_scanning: true,
                    eol_systems_in_production: false,
                },
                governance: GovernanceControls {
                    incident_response_plan: true,
                    annual_security_training: true,
                    cyber_claims_last_3_years: 0,
                },
            },
            coverage: CoverageRequest {
                requested_limit: Decimal::from_u64(10_000_000).unwrap(),
                requested_deductible: Decimal::from_u64(100_000).unwrap(),
            },
        }
    }

    fn clean_surface() -> ExternalAttackSurface {
        ExternalAttackSurface {
            scan_id: Uuid::nil(),
            target_domain: "sveasecure.se".into(),
            resolved_ips: vec!["93.184.216.34".parse::<IpAddr>().unwrap()],
            collected_at: Utc::now(),
            dns_email: DnsEmailPosture {
                has_spf: true,
                spf_policy: SpfPolicy::HardFail,
                spf_record: Some("v=spf1 include:_spf.example.se -all".into()),
                has_dmarc: true,
                dmarc_policy: DmarcPolicy::Reject,
                dmarc_pct: Some(100),
                dmarc_record: Some("v=DMARC1; p=reject; pct=100".into()),
                dnssec_enabled: true,
                mx_records: vec!["mail.sveasecure.se".into()],
            },
            tls: TlsPosture {
                checked_host: "sveasecure.se".into(),
                tls_reachable: true,
                negotiated_version: Some(TlsVersion::Tls13),
                supports_deprecated_tls: false,
                cert_valid: true,
                cert_self_signed: false,
                cert_days_until_expiry: Some(120),
                cert_issuer: Some("Let's Encrypt".into()),
            },
            http_headers: HttpSecurityHeaders {
                endpoint_reachable: true,
                status_code: Some(200),
                hsts_present: true,
                hsts_max_age: Some(31536000),
                csp_present: true,
                x_frame_options_present: true,
                x_content_type_options_nosniff: true,
                server_header: Some("cloudflare".into()),
            },
            network_exposure: NetworkExposure {
                exposed_services: vec![ExposedService {
                    ip: "93.184.216.34".parse().unwrap(),
                    port: 443,
                    protocol: "tcp".into(),
                    service_name: Some("https".into()),
                    is_high_risk: false,
                }],
                exposed_rdp: false,
                exposed_smb: false,
                exposed_databases: vec![],
                exposed_insecure_remote: vec![],
                cpes: vec![],
            },
            vulnerabilities: VulnerabilitySummary::default(),
            warnings: vec![],
        }
    }

    #[test]
    fn strong_profile_auto_approves_in_tier_a_with_pricing() {
        let engine = load_engine();
        let decision = engine
            .evaluate(&strong_application(), &clean_surface())
            .expect("evaluation succeeds");

        assert_eq!(decision.decision_status, DecisionStatus::AutoApprove);
        assert_eq!(decision.risk_tier, RiskTier::TierA);
        assert_eq!(decision.scores.combined_risk_score, 0.0);
        assert!(decision.hard_stops.is_empty());
        assert!(decision.discrepancies.is_empty());

        let pricing = decision.pricing.expect("pricing present");
        // Base 65,000 SEK * 1.15 (technology) * 0.80 (min risk mult) * 1.0 (limit) * 1.0 (deductible) = 59,800.00
        assert_eq!(pricing.indicative_annual_premium, Decimal::new(5980000, 2));
    }

    #[test]
    fn missing_admin_mfa_triggers_decline_hard_stop() {
        let engine = load_engine();
        let mut app = strong_application();
        app.controls.identity.mfa_on_privileged_admin = false;

        let decision = engine.evaluate(&app, &clean_surface()).unwrap();
        assert_eq!(decision.decision_status, DecisionStatus::DeclineHardStop);
        assert_eq!(decision.risk_tier, RiskTier::Declined);
        assert!(decision.pricing.is_none());
        assert!(decision.hard_stops.iter().any(|h| h.rule_id == "HS-001"));
    }

    #[test]
    fn exposed_rdp_triggers_decline_and_discrepancy() {
        let engine = load_engine();
        let mut surface = clean_surface();
        surface.network_exposure.exposed_rdp = true;

        let decision = engine.evaluate(&strong_application(), &surface).unwrap();
        assert_eq!(decision.decision_status, DecisionStatus::DeclineHardStop);
        assert!(decision.hard_stops.iter().any(|h| h.rule_id == "HS-002"));
        assert!(decision
            .discrepancies
            .iter()
            .any(|d| d.discrepancy_id == "DISC-003"));
    }

    #[test]
    fn kev_vulnerability_triggers_refer_and_patch_discrepancy() {
        let engine = load_engine();
        let mut surface = clean_surface();
        surface.vulnerabilities = VulnerabilitySummary::from_findings(vec![CveFinding {
            cve_id: "CVE-2024-21762".into(),
            cvss_v3: Some(9.8),
            severity: CveSeverity::Critical,
            is_kev: true,
            affected_cpe: Some("cpe:2.3:o:fortinet:fortios:7.2.5".into()),
            summary: Some("Out-of-bounds write".into()),
            source: "osv".into(),
        }]);

        let decision = engine.evaluate(&strong_application(), &surface).unwrap();
        assert_eq!(decision.decision_status, DecisionStatus::ReferToUnderwriter);
        assert!(decision.hard_stops.iter().any(|h| h.rule_id == "HS-004"));
        assert!(decision
            .discrepancies
            .iter()
            .any(|d| d.discrepancy_id == "DISC-001"));
        assert!(decision.pricing.is_some());
    }

    #[test]
    fn critical_collection_warning_downgrades_auto_approve_to_refer() {
        let engine = load_engine();
        let mut surface = clean_surface();
        surface.warnings.push(CollectionWarning {
            provider: "shodan_internetdb".into(),
            message: "request timed out".into(),
            critical_source: true,
        });

        let decision = engine.evaluate(&strong_application(), &surface).unwrap();
        assert_eq!(decision.decision_status, DecisionStatus::ReferToUnderwriter);
    }

    #[test]
    fn evaluation_is_strictly_deterministic() {
        let engine = load_engine();
        let app = strong_application();
        let surface = clean_surface();
        let id = Uuid::nil();
        let ts = DateTime::from_timestamp(1_700_000_000, 0).unwrap();

        let d1 = engine.evaluate_with_metadata(&app, &surface, id, ts).unwrap();
        let d2 = engine.evaluate_with_metadata(&app, &surface, id, ts).unwrap();
        assert_eq!(d1, d2);
    }
}

use std::collections::HashMap;
use std::path::Path;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::{Currency, HardStopAction, IndustrySector};
use crate::error::{EngineError, EngineResult};

#[derive(Debug, Clone)]
pub struct LoadedRiskModelConfig {
    pub config: RiskModelConfig,
    pub sha256_hash: String,
}

impl LoadedRiskModelConfig {
    pub fn from_yaml_str(raw: &str) -> EngineResult<Self> {
        let config: RiskModelConfig = serde_yaml::from_str(raw)
            .map_err(|e| EngineError::Config(format!("failed to parse risk model YAML: {e}")))?;
        config.validate()?;
        let mut hasher = Sha256::new();
        hasher.update(raw.as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        Ok(Self {
            config,
            sha256_hash: hash,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> EngineResult<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            EngineError::Config(format!(
                "failed to read risk model config '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        Self::from_yaml_str(&raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskModelConfig {
    pub ruleset_version: String,
    pub default_currency: Currency,
    pub weights: TopLevelWeights,
    pub technical_subweights: TechnicalSubweights,
    pub control_subweights: ControlSubweights,
    pub tier_thresholds: TierThresholds,
    pub hard_stops: HardStopConfig,
    pub pricing: PricingConfig,
}

impl RiskModelConfig {
    pub fn validate(&self) -> EngineResult<()> {
        if self.ruleset_version.trim().is_empty() {
            return Err(EngineError::Config("ruleset_version must not be empty".into()));
        }
        assert_weight_sum(
            "weights",
            &[self.weights.technical, self.weights.controls],
        )?;
        assert_weight_sum(
            "technical_subweights",
            &[
                self.technical_subweights.network_exposure,
                self.technical_subweights.vulnerabilities_and_headers,
                self.technical_subweights.dns_email,
                self.technical_subweights.tls,
            ],
        )?;
        assert_weight_sum(
            "control_subweights",
            &[
                self.control_subweights.identity,
                self.control_subweights.endpoint,
                self.control_subweights.backups,
                self.control_subweights.patching_and_governance,
            ],
        )?;
        if self.tier_thresholds.tier_a_max >= self.tier_thresholds.tier_b_max
            || self.tier_thresholds.tier_b_max >= self.tier_thresholds.tier_c_max
        {
            return Err(EngineError::Config(
                "tier_thresholds must be strictly increasing (tier_a_max < tier_b_max < tier_c_max)"
                    .into(),
            ));
        }
        if self.pricing.revenue_bands_sek.is_empty() {
            return Err(EngineError::Config(
                "pricing.revenue_bands_sek must contain at least one band".into(),
            ));
        }
        if self.pricing.risk_score_multiplier_min <= Decimal::ZERO
            || self.pricing.risk_score_multiplier_max < self.pricing.risk_score_multiplier_min
        {
            return Err(EngineError::Config(
                "pricing risk_score_multiplier bounds are invalid".into(),
            ));
        }
        Ok(())
    }

    pub fn industry_multiplier(&self, sector: IndustrySector) -> Decimal {
        let key = match sector {
            IndustrySector::Finance => "finance",
            IndustrySector::Healthcare => "healthcare",
            IndustrySector::Technology => "technology",
            IndustrySector::EnergyUtilities => "energy_utilities",
            IndustrySector::Retail => "retail",
            IndustrySector::ProfessionalServices => "professional_services",
            IndustrySector::Manufacturing => "manufacturing",
            IndustrySector::PublicSector => "public_sector",
            IndustrySector::Other => "other",
        };
        self.pricing
            .industry_multipliers
            .get(key)
            .copied()
            .unwrap_or(Decimal::ONE)
    }

    pub fn fx_to_sek(&self, currency: Currency) -> Decimal {
        let key = match currency {
            Currency::Sek => "sek",
            Currency::Eur => "eur",
            Currency::Usd => "usd",
        };
        self.pricing
            .fx_to_sek
            .get(key)
            .copied()
            .unwrap_or(Decimal::ONE)
    }
}

fn assert_weight_sum(label: &str, values: &[f64]) -> EngineResult<()> {
    if values.iter().any(|v| *v < 0.0 || *v > 1.0) {
        return Err(EngineError::Config(format!(
            "{label} contains a weight outside [0.0, 1.0]"
        )));
    }
    let sum: f64 = values.iter().sum();
    if (sum - 1.0).abs() > 1e-6 {
        return Err(EngineError::Config(format!(
            "{label} weights must sum to 1.0 (got {sum:.4})"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopLevelWeights {
    pub technical: f64,
    pub controls: f64,
    pub max_discrepancy_penalty: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechnicalSubweights {
    pub network_exposure: f64,
    pub vulnerabilities_and_headers: f64,
    pub dns_email: f64,
    pub tls: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlSubweights {
    pub identity: f64,
    pub endpoint: f64,
    pub backups: f64,
    pub patching_and_governance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierThresholds {
    pub tier_a_max: f64,
    pub tier_b_max: f64,
    pub tier_c_max: f64,
    pub auto_decline_above: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardStopConfig {
    pub no_mfa_admin_or_vpn: HardStopAction,
    pub exposed_rdp_or_smb: HardStopAction,
    pub no_offline_backups_and_no_edr: HardStopAction,
    pub exposed_kev_or_critical_cve: HardStopAction,
    pub eol_systems_with_exposure: HardStopAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingConfig {
    pub revenue_bands_sek: Vec<RevenueBand>,
    pub fx_to_sek: HashMap<String, Decimal>,
    pub industry_multipliers: HashMap<String, Decimal>,
    pub risk_score_multiplier_min: Decimal,
    pub risk_score_multiplier_max: Decimal,
    pub reference_limit_sek: Decimal,
    pub reference_deductible_sek: Decimal,
    pub min_limit_factor: Decimal,
    pub max_limit_factor: Decimal,
    pub min_deductible_factor: Decimal,
    pub max_deductible_factor: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevenueBand {
    pub max_revenue: Option<Decimal>,
    pub base_premium: Decimal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::*;
    use rust_decimal::prelude::FromPrimitive;

    #[test]
    fn loads_default_v1_yaml_and_computes_deterministic_hash() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/risk_model.v1.yaml");
        let loaded1 = LoadedRiskModelConfig::from_file(path).expect("valid v1 config");
        let loaded2 = LoadedRiskModelConfig::from_file(path).expect("valid v1 config");
        assert_eq!(loaded1.config.ruleset_version, "1.0.0");
        assert_eq!(loaded1.sha256_hash, loaded2.sha256_hash);
        assert_eq!(loaded1.sha256_hash.len(), 64);
    }

    #[test]
    fn rejects_invalid_weight_sum() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/risk_model.v1.yaml");
        let raw = std::fs::read_to_string(path).unwrap().replace("technical: 0.45", "technical: 0.60");
        let err = LoadedRiskModelConfig::from_yaml_str(&raw).unwrap_err();
        assert!(err.to_string().contains("weights must sum to 1.0"));
    }

    #[test]
    fn validates_questionnaire_invariants() {
        let mut app = UnderwritingApplication {
            company: CompanyProfile {
                company_name: "Nordic Cloud AB".into(),
                primary_domain: "https://NordicCloud.SE/".into(),
                additional_domains: vec![],
                industry: IndustrySector::Technology,
                nace_code: Some("62.01".into()),
                annual_revenue: Decimal::from_u64(80_000_000).unwrap(),
                currency: Currency::Sek,
                employee_count: 75,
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
                    edr_coverage_pct: 95,
                    mdm_enforced: true,
                },
                backups: BackupControls {
                    has_backups: true,
                    offline_or_immutable_backups: true,
                    restore_test_frequency: TestFrequency::Quarterly,
                    rto_hours: Some(8),
                },
                patching: PatchingControls {
                    critical_patch_cadence: PatchCadence::Within7d,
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
        };
        assert!(app.validate().is_ok());
        assert_eq!(app.normalized_primary_domain(), "nordiccloud.se");

        app.controls.endpoint.edr_coverage_pct = 105;
        assert!(app.validate().is_err());
    }
}

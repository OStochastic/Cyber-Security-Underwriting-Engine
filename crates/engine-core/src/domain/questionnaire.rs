use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, EngineResult};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnderwritingApplication {
    pub company: CompanyProfile,
    pub controls: SecurityControls,
    pub coverage: CoverageRequest,
}

impl UnderwritingApplication {
    /// Validates business invariants on the incoming underwriting questionnaire.
    pub fn validate(&self) -> EngineResult<()> {
        if self.company.company_name.trim().is_empty() {
            return Err(EngineError::Validation(
                "company.company_name must not be empty".into(),
            ));
        }
        validate_domain(&self.company.primary_domain)?;
        for extra in &self.company.additional_domains {
            validate_domain(extra)?;
        }
        if self.company.annual_revenue <= Decimal::ZERO {
            return Err(EngineError::Validation(
                "company.annual_revenue must be greater than zero".into(),
            ));
        }
        if self.company.employee_count == 0 {
            return Err(EngineError::Validation(
                "company.employee_count must be at least 1".into(),
            ));
        }
        if self.company.country_code.len() != 2
            || !self
                .company
                .country_code
                .chars()
                .all(|c| c.is_ascii_alphabetic())
        {
            return Err(EngineError::Validation(
                "company.country_code must be a 2-letter ISO 3166-1 alpha-2 code".into(),
            ));
        }
        if self.controls.endpoint.edr_coverage_pct > 100 {
            return Err(EngineError::Validation(
                "controls.endpoint.edr_coverage_pct must be between 0 and 100".into(),
            ));
        }
        if !self.controls.endpoint.edr_deployed && self.controls.endpoint.edr_coverage_pct > 0 {
            return Err(EngineError::Validation(
                "controls.endpoint.edr_coverage_pct must be 0 when edr_deployed is false".into(),
            ));
        }
        if !self.controls.backups.has_backups && self.controls.backups.offline_or_immutable_backups
        {
            return Err(EngineError::Validation(
                "controls.backups.offline_or_immutable_backups cannot be true when has_backups is false".into(),
            ));
        }
        if self.coverage.requested_limit <= Decimal::ZERO {
            return Err(EngineError::Validation(
                "coverage.requested_limit must be greater than zero".into(),
            ));
        }
        if self.coverage.requested_deductible < Decimal::ZERO {
            return Err(EngineError::Validation(
                "coverage.requested_deductible must be non-negative".into(),
            ));
        }
        if self.coverage.requested_deductible >= self.coverage.requested_limit {
            return Err(EngineError::Validation(
                "coverage.requested_deductible must be strictly less than requested_limit".into(),
            ));
        }
        Ok(())
    }

    pub fn normalized_primary_domain(&self) -> String {
        normalize_domain(&self.company.primary_domain)
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn validate_domain(raw: &str) -> EngineResult<()> {
    let domain = normalize_domain(raw);
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return Err(EngineError::Validation(format!(
            "invalid domain name: '{raw}'"
        )));
    }
    if domain.contains('/') || domain.contains(' ') || domain.contains(':') {
        return Err(EngineError::Validation(format!(
            "domain must be a bare hostname without path or port: '{raw}'"
        )));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(EngineError::Validation(format!(
                "invalid DNS label '{label}' in domain '{raw}'"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompanyProfile {
    pub company_name: String,
    pub primary_domain: String,
    #[serde(default)]
    pub additional_domains: Vec<String>,
    pub industry: IndustrySector,
    #[serde(default)]
    pub nace_code: Option<String>,
    pub annual_revenue: Decimal,
    pub currency: Currency,
    pub employee_count: u32,
    pub country_code: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IndustrySector {
    Finance,
    Healthcare,
    Technology,
    EnergyUtilities,
    Retail,
    ProfessionalServices,
    Manufacturing,
    PublicSector,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum Currency {
    Sek,
    Eur,
    Usd,
}

impl std::fmt::Display for Currency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Currency::Sek => write!(f, "SEK"),
            Currency::Eur => write!(f, "EUR"),
            Currency::Usd => write!(f, "USD"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityControls {
    pub identity: IdentityControls,
    pub endpoint: EndpointControls,
    pub backups: BackupControls,
    pub patching: PatchingControls,
    pub governance: GovernanceControls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityControls {
    pub mfa_on_email: bool,
    pub mfa_on_vpn_remote: bool,
    pub mfa_on_privileged_admin: bool,
    pub sso_enforced: bool,
    pub pam_deployed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointControls {
    pub edr_deployed: bool,
    pub edr_coverage_pct: u8,
    pub mdm_enforced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupControls {
    pub has_backups: bool,
    pub offline_or_immutable_backups: bool,
    pub restore_test_frequency: TestFrequency,
    #[serde(default)]
    pub rto_hours: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TestFrequency {
    Monthly,
    Quarterly,
    Annually,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchingControls {
    pub critical_patch_cadence: PatchCadence,
    pub automated_vuln_scanning: bool,
    pub eol_systems_in_production: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PatchCadence {
    Within72h,
    Within7d,
    Within30d,
    Over30d,
    AdHoc,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovernanceControls {
    pub incident_response_plan: bool,
    pub annual_security_training: bool,
    #[serde(default)]
    pub cyber_claims_last_3_years: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageRequest {
    pub requested_limit: Decimal,
    pub requested_deductible: Decimal,
}

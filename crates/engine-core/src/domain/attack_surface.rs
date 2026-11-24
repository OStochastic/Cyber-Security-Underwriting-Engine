use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExternalAttackSurface {
    pub scan_id: Uuid,
    pub target_domain: String,
    pub resolved_ips: Vec<IpAddr>,
    pub collected_at: DateTime<Utc>,
    pub dns_email: DnsEmailPosture,
    pub tls: TlsPosture,
    pub http_headers: HttpSecurityHeaders,
    pub network_exposure: NetworkExposure,
    pub vulnerabilities: VulnerabilitySummary,
    #[serde(default)]
    pub warnings: Vec<CollectionWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionWarning {
    pub provider: String,
    pub message: String,
    pub critical_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DnsEmailPosture {
    pub has_spf: bool,
    pub spf_policy: SpfPolicy,
    pub spf_record: Option<String>,
    pub has_dmarc: bool,
    pub dmarc_policy: DmarcPolicy,
    pub dmarc_pct: Option<u8>,
    pub dmarc_record: Option<String>,
    pub dnssec_enabled: bool,
    #[serde(default)]
    pub mx_records: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SpfPolicy {
    HardFail,
    SoftFail,
    Neutral,
    Permissive,
    #[default]
    Missing,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DmarcPolicy {
    Reject,
    Quarantine,
    None,
    #[default]
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TlsPosture {
    pub checked_host: String,
    pub tls_reachable: bool,
    pub negotiated_version: Option<TlsVersion>,
    pub supports_deprecated_tls: bool,
    pub cert_valid: bool,
    pub cert_self_signed: bool,
    pub cert_days_until_expiry: Option<i64>,
    pub cert_issuer: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HttpSecurityHeaders {
    pub endpoint_reachable: bool,
    pub status_code: Option<u16>,
    pub hsts_present: bool,
    pub hsts_max_age: Option<u64>,
    pub csp_present: bool,
    pub x_frame_options_present: bool,
    pub x_content_type_options_nosniff: bool,
    pub server_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkExposure {
    #[serde(default)]
    pub exposed_services: Vec<ExposedService>,
    pub exposed_rdp: bool,
    pub exposed_smb: bool,
    #[serde(default)]
    pub exposed_databases: Vec<u16>,
    #[serde(default)]
    pub exposed_insecure_remote: Vec<u16>,
    #[serde(default)]
    pub cpes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExposedService {
    pub ip: IpAddr,
    pub port: u16,
    pub protocol: String,
    pub service_name: Option<String>,
    pub is_high_risk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VulnerabilitySummary {
    #[serde(default)]
    pub findings: Vec<CveFinding>,
    pub critical_count: usize,
    pub high_count: usize,
    pub kev_count: usize,
}

impl VulnerabilitySummary {
    pub fn from_findings(findings: Vec<CveFinding>) -> Self {
        let critical_count = findings
            .iter()
            .filter(|c| c.severity == CveSeverity::Critical)
            .count();
        let high_count = findings
            .iter()
            .filter(|c| c.severity == CveSeverity::High)
            .count();
        let kev_count = findings.iter().filter(|c| c.is_kev).count();
        Self {
            findings,
            critical_count,
            high_count,
            kev_count,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CveFinding {
    pub cve_id: String,
    pub cvss_v3: Option<f64>,
    pub severity: CveSeverity,
    pub is_kev: bool,
    pub affected_cpe: Option<String>,
    pub summary: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CveSeverity {
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

impl CveSeverity {
    pub fn from_cvss(score: Option<f64>) -> Self {
        match score {
            Some(s) if s >= 9.0 => Self::Critical,
            Some(s) if s >= 7.0 => Self::High,
            Some(s) if s >= 4.0 => Self::Medium,
            Some(s) if s > 0.0 => Self::Low,
            _ => Self::Unknown,
        }
    }
}

use std::net::IpAddr;

use async_trait::async_trait;
use engine_core::{
    CveFinding, DnsEmailPosture, EngineResult, HttpSecurityHeaders, TlsPosture,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IpExposureRecord {
    pub ip: Option<IpAddr>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default)]
    pub vulns: Vec<String>,
    #[serde(default)]
    pub hostnames: Vec<String>,
}

/// Passive DNS resolution and email authentication posture provider.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    async fn resolve_ips(&self, domain: &str) -> EngineResult<Vec<IpAddr>>;
    async fn inspect_email_posture(&self, domain: &str) -> EngineResult<DnsEmailPosture>;
}

/// Passive TLS handshake & X.509 certificate inspector.
#[async_trait]
pub trait TlsInspector: Send + Sync {
    async fn inspect_tls(&self, host: &str, port: u16) -> EngineResult<TlsPosture>;
}

/// Passive HTTP security header inspector.
#[async_trait]
pub trait HttpHeaderInspector: Send + Sync {
    async fn inspect_headers(&self, domain: &str) -> EngineResult<HttpSecurityHeaders>;
}

/// Passive external port, CPE, and vulnerability exposure lookup by IP (e.g., Shodan InternetDB).
#[async_trait]
pub trait ExposureProvider: Send + Sync {
    async fn lookup_ip(&self, ip: IpAddr) -> EngineResult<IpExposureRecord>;
}

/// Public CVE metadata enrichment provider (e.g., OSV / NVD + CISA KEV).
#[async_trait]
pub trait CveProvider: Send + Sync {
    async fn enrich_cves(
        &self,
        cve_ids: &[String],
        cpes: &[String],
    ) -> EngineResult<Vec<CveFinding>>;
}

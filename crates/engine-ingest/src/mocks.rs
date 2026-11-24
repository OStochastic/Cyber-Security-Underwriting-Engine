use std::collections::HashMap;
use std::net::IpAddr;

use async_trait::async_trait;
use engine_core::{
    CveFinding, DmarcPolicy, DnsEmailPosture, EngineError, EngineResult, HttpSecurityHeaders,
    SpfPolicy, TlsPosture, TlsVersion,
};

use crate::traits::{
    CveProvider, DnsProvider, ExposureProvider, HttpHeaderInspector, IpExposureRecord,
    TlsInspector,
};

/// Deterministic in-memory DNS mock for offline unit and integration tests.
#[derive(Debug, Clone)]
pub struct MockDnsProvider {
    pub ips: HashMap<String, Vec<IpAddr>>,
    pub postures: HashMap<String, DnsEmailPosture>,
    pub default_ips: Vec<IpAddr>,
    pub default_posture: DnsEmailPosture,
    pub fail_with: Option<String>,
}

impl Default for MockDnsProvider {
    fn default() -> Self {
        Self {
            ips: HashMap::new(),
            postures: HashMap::new(),
            default_ips: vec!["93.184.216.34".parse().unwrap()],
            default_posture: DnsEmailPosture {
                has_spf: true,
                spf_policy: SpfPolicy::HardFail,
                spf_record: Some("v=spf1 include:_spf.example.se -all".into()),
                has_dmarc: true,
                dmarc_policy: DmarcPolicy::Reject,
                dmarc_pct: Some(100),
                dmarc_record: Some("v=DMARC1; p=reject; pct=100".into()),
                dnssec_enabled: true,
                mx_records: vec!["mail.example.se".into()],
            },
            fail_with: None,
        }
    }
}

#[async_trait]
impl DnsProvider for MockDnsProvider {
    async fn resolve_ips(&self, domain: &str) -> EngineResult<Vec<IpAddr>> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_dns".into(),
                message: err.clone(),
            });
        }
        Ok(self
            .ips
            .get(domain)
            .cloned()
            .unwrap_or_else(|| self.default_ips.clone()))
    }

    async fn inspect_email_posture(&self, domain: &str) -> EngineResult<DnsEmailPosture> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_dns".into(),
                message: err.clone(),
            });
        }
        Ok(self
            .postures
            .get(domain)
            .cloned()
            .unwrap_or_else(|| self.default_posture.clone()))
    }
}

#[derive(Debug, Clone)]
pub struct MockTlsInspector {
    pub posture: TlsPosture,
    pub fail_with: Option<String>,
}

impl Default for MockTlsInspector {
    fn default() -> Self {
        Self {
            posture: TlsPosture {
                checked_host: "example.se".into(),
                tls_reachable: true,
                negotiated_version: Some(TlsVersion::Tls13),
                supports_deprecated_tls: false,
                cert_valid: true,
                cert_self_signed: false,
                cert_days_until_expiry: Some(90),
                cert_issuer: Some("Let's Encrypt".into()),
            },
            fail_with: None,
        }
    }
}

#[async_trait]
impl TlsInspector for MockTlsInspector {
    async fn inspect_tls(&self, host: &str, _port: u16) -> EngineResult<TlsPosture> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_tls".into(),
                message: err.clone(),
            });
        }
        let mut p = self.posture.clone();
        p.checked_host = host.to_string();
        Ok(p)
    }
}

#[derive(Debug, Clone)]
pub struct MockHttpHeaderInspector {
    pub headers: HttpSecurityHeaders,
    pub fail_with: Option<String>,
}

impl Default for MockHttpHeaderInspector {
    fn default() -> Self {
        Self {
            headers: HttpSecurityHeaders {
                endpoint_reachable: true,
                status_code: Some(200),
                hsts_present: true,
                hsts_max_age: Some(31536000),
                csp_present: true,
                x_frame_options_present: true,
                x_content_type_options_nosniff: true,
                server_header: Some("cloudflare".into()),
            },
            fail_with: None,
        }
    }
}

#[async_trait]
impl HttpHeaderInspector for MockHttpHeaderInspector {
    async fn inspect_headers(&self, _domain: &str) -> EngineResult<HttpSecurityHeaders> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_http".into(),
                message: err.clone(),
            });
        }
        Ok(self.headers.clone())
    }
}

#[derive(Debug, Clone, Default)]
pub struct MockExposureProvider {
    pub records: HashMap<IpAddr, IpExposureRecord>,
    pub default_record: IpExposureRecord,
    pub fail_with: Option<String>,
}

impl MockExposureProvider {
    pub fn clean_https() -> Self {
        Self {
            records: HashMap::new(),
            default_record: IpExposureRecord {
                ip: None,
                ports: vec![443],
                cpes: vec![],
                vulns: vec![],
                hostnames: vec![],
            },
            fail_with: None,
        }
    }
}

#[async_trait]
impl ExposureProvider for MockExposureProvider {
    async fn lookup_ip(&self, ip: IpAddr) -> EngineResult<IpExposureRecord> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_exposure".into(),
                message: err.clone(),
            });
        }
        let mut rec = self
            .records
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| self.default_record.clone());
        rec.ip = Some(ip);
        Ok(rec)
    }
}

#[derive(Debug, Clone, Default)]
pub struct MockCveProvider {
    pub findings: Vec<CveFinding>,
    pub fail_with: Option<String>,
}

#[async_trait]
impl CveProvider for MockCveProvider {
    async fn enrich_cves(
        &self,
        cve_ids: &[String],
        _cpes: &[String],
    ) -> EngineResult<Vec<CveFinding>> {
        if let Some(err) = &self.fail_with {
            return Err(EngineError::Ingestion {
                provider: "mock_cve".into(),
                message: err.clone(),
            });
        }
        if cve_ids.is_empty() {
            return Ok(vec![]);
        }
        Ok(self
            .findings
            .iter()
            .filter(|f| cve_ids.iter().any(|id| id.eq_ignore_ascii_case(&f.cve_id)))
            .cloned()
            .collect())
    }
}

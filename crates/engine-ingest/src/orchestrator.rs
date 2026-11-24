use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use engine_core::{
    normalize_domain, validate_domain, CollectionWarning, DnsEmailPosture, EngineResult,
    ExposedService, ExternalAttackSurface, HttpSecurityHeaders, NetworkExposure, TlsPosture,
    VulnerabilitySummary,
};
use futures::future::join_all;
use tokio::time::timeout;
use uuid::Uuid;

use crate::adapters::{
    HickoryDnsProvider, OsvNvdCveProvider, ReqwestHttpHeaderInspector, RustlsTlsInspector,
    ShodanInternetDbProvider,
};
use crate::traits::{
    CveProvider, DnsProvider, ExposureProvider, HttpHeaderInspector, TlsInspector,
};

const DB_PORTS: &[u16] = &[1433, 3306, 5432, 6379, 9200, 27017];
const INSECURE_REMOTE_PORTS: &[u16] = &[21, 23, 5900];
const OTHER_HIGH_RISK_PORTS: &[u16] = &[22, 2375, 6443];

/// Orchestrates passive attack surface collection across modular, mockable providers.
#[derive(Clone)]
pub struct AttackSurfaceCollector {
    dns: Arc<dyn DnsProvider>,
    tls: Arc<dyn TlsInspector>,
    http: Arc<dyn HttpHeaderInspector>,
    exposure: Arc<dyn ExposureProvider>,
    cve: Arc<dyn CveProvider>,
    per_provider_timeout: Duration,
}

impl AttackSurfaceCollector {
    pub fn new(
        dns: Arc<dyn DnsProvider>,
        tls: Arc<dyn TlsInspector>,
        http: Arc<dyn HttpHeaderInspector>,
        exposure: Arc<dyn ExposureProvider>,
        cve: Arc<dyn CveProvider>,
        per_provider_timeout: Duration,
    ) -> Self {
        Self {
            dns,
            tls,
            http,
            exposure,
            cve,
            per_provider_timeout,
        }
    }

    /// Constructs the default production collector using keyless public data sources.
    pub fn default_live(per_provider_timeout: Duration) -> EngineResult<Self> {
        Ok(Self::new(
            Arc::new(HickoryDnsProvider::new()),
            Arc::new(RustlsTlsInspector::new()),
            Arc::new(ReqwestHttpHeaderInspector::new(per_provider_timeout)?),
            Arc::new(ShodanInternetDbProvider::new(per_provider_timeout)?),
            Arc::new(OsvNvdCveProvider::new(per_provider_timeout)?),
            per_provider_timeout,
        ))
    }

    /// Runs passive collection for `raw_domain`, degrading gracefully with warnings if a provider fails.
    pub async fn collect(&self, raw_domain: &str) -> EngineResult<ExternalAttackSurface> {
        validate_domain(raw_domain)?;
        let domain = normalize_domain(raw_domain);
        let mut warnings = Vec::new();

        // Step 1: Resolve target IP addresses (needed for IP-based exposure lookups).
        let resolved_ips = match timeout(self.per_provider_timeout, self.dns.resolve_ips(&domain))
            .await
        {
            Ok(Ok(ips)) => ips,
            Ok(Err(e)) => {
                warnings.push(CollectionWarning {
                    provider: "dns_resolve".into(),
                    message: e.to_string(),
                    critical_source: true,
                });
                vec![]
            }
            Err(_) => {
                warnings.push(CollectionWarning {
                    provider: "dns_resolve".into(),
                    message: "DNS IP resolution timed out".into(),
                    critical_source: true,
                });
                vec![]
            }
        };

        // Step 2: Execute independent passive checks in parallel.
        let dns_fut = timeout(
            self.per_provider_timeout,
            self.dns.inspect_email_posture(&domain),
        );
        let tls_fut = timeout(
            self.per_provider_timeout,
            self.tls.inspect_tls(&domain, 443),
        );
        let http_fut = timeout(
            self.per_provider_timeout,
            self.http.inspect_headers(&domain),
        );
        let exposure_futs = resolved_ips.iter().take(5).copied().map(|ip| {
            let exposure = Arc::clone(&self.exposure);
            let dur = self.per_provider_timeout;
            async move { (ip, timeout(dur, exposure.lookup_ip(ip)).await) }
        });

        let (dns_res, tls_res, http_res, exposure_results) =
            tokio::join!(dns_fut, tls_fut, http_fut, join_all(exposure_futs));

        let dns_email = match dns_res {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warnings.push(CollectionWarning {
                    provider: "dns_email".into(),
                    message: e.to_string(),
                    critical_source: false,
                });
                DnsEmailPosture::default()
            }
            Err(_) => {
                warnings.push(CollectionWarning {
                    provider: "dns_email".into(),
                    message: "DNS email posture inspection timed out".into(),
                    critical_source: false,
                });
                DnsEmailPosture::default()
            }
        };

        let tls = match tls_res {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warnings.push(CollectionWarning {
                    provider: "tls_inspector".into(),
                    message: e.to_string(),
                    critical_source: false,
                });
                TlsPosture {
                    checked_host: domain.clone(),
                    tls_reachable: false,
                    ..Default::default()
                }
            }
            Err(_) => {
                warnings.push(CollectionWarning {
                    provider: "tls_inspector".into(),
                    message: "TLS handshake inspection timed out".into(),
                    critical_source: false,
                });
                TlsPosture {
                    checked_host: domain.clone(),
                    tls_reachable: false,
                    ..Default::default()
                }
            }
        };

        let http_headers = match http_res {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warnings.push(CollectionWarning {
                    provider: "http_headers".into(),
                    message: e.to_string(),
                    critical_source: false,
                });
                HttpSecurityHeaders::default()
            }
            Err(_) => {
                warnings.push(CollectionWarning {
                    provider: "http_headers".into(),
                    message: "HTTP header inspection timed out".into(),
                    critical_source: false,
                });
                HttpSecurityHeaders::default()
            }
        };

        // Aggregate network exposure & raw CVE IDs across all resolved IPs.
        let mut exposed_services = Vec::new();
        let mut exposed_rdp = false;
        let mut exposed_smb = false;
        let mut exposed_databases = BTreeSet::new();
        let mut exposed_insecure_remote = BTreeSet::new();
        let mut cpes = BTreeSet::new();
        let mut raw_cves = BTreeSet::new();

        for (ip, res) in exposure_results {
            match res {
                Ok(Ok(rec)) => {
                    for port in rec.ports {
                        let (service_name, is_high_risk) = classify_port(port);
                        if port == 3389 {
                            exposed_rdp = true;
                        }
                        if port == 445 {
                            exposed_smb = true;
                        }
                        if DB_PORTS.contains(&port) {
                            exposed_databases.insert(port);
                        }
                        if INSECURE_REMOTE_PORTS.contains(&port) {
                            exposed_insecure_remote.insert(port);
                        }
                        exposed_services.push(ExposedService {
                            ip,
                            port,
                            protocol: "tcp".into(),
                            service_name: service_name.map(String::from),
                            is_high_risk,
                        });
                    }
                    for cpe in rec.cpes {
                        cpes.insert(cpe);
                    }
                    for cve in rec.vulns {
                        raw_cves.insert(cve);
                    }
                }
                Ok(Err(e)) => {
                    warnings.push(CollectionWarning {
                        provider: "exposure_provider".into(),
                        message: format!("IP {ip}: {e}"),
                        critical_source: true,
                    });
                }
                Err(_) => {
                    warnings.push(CollectionWarning {
                        provider: "exposure_provider".into(),
                        message: format!("IP {ip}: exposure lookup timed out"),
                        critical_source: true,
                    });
                }
            }
        }

        let cpe_vec: Vec<String> = cpes.into_iter().collect();
        let cve_vec: Vec<String> = raw_cves.into_iter().collect();

        // Step 3: Enrich discovered CVE IDs via CveProvider.
        let vulnerabilities = if cve_vec.is_empty() {
            VulnerabilitySummary::default()
        } else {
            match timeout(
                self.per_provider_timeout * 2,
                self.cve.enrich_cves(&cve_vec, &cpe_vec),
            )
            .await
            {
                Ok(Ok(findings)) => VulnerabilitySummary::from_findings(findings),
                Ok(Err(e)) => {
                    warnings.push(CollectionWarning {
                        provider: "cve_provider".into(),
                        message: e.to_string(),
                        critical_source: true,
                    });
                    VulnerabilitySummary::default()
                }
                Err(_) => {
                    warnings.push(CollectionWarning {
                        provider: "cve_provider".into(),
                        message: "CVE enrichment timed out".into(),
                        critical_source: true,
                    });
                    VulnerabilitySummary::default()
                }
            }
        };

        Ok(ExternalAttackSurface {
            scan_id: Uuid::new_v4(),
            target_domain: domain,
            resolved_ips,
            collected_at: Utc::now(),
            dns_email,
            tls,
            http_headers,
            network_exposure: NetworkExposure {
                exposed_services,
                exposed_rdp,
                exposed_smb,
                exposed_databases: exposed_databases.into_iter().collect(),
                exposed_insecure_remote: exposed_insecure_remote.into_iter().collect(),
                cpes: cpe_vec,
            },
            vulnerabilities,
            warnings,
        })
    }
}

fn classify_port(port: u16) -> (Option<&'static str>, bool) {
    match port {
        21 => (Some("ftp"), true),
        22 => (Some("ssh"), true),
        23 => (Some("telnet"), true),
        25 => (Some("smtp"), false),
        53 => (Some("dns"), false),
        80 => (Some("http"), false),
        443 => (Some("https"), false),
        445 => (Some("smb"), true),
        1433 => (Some("mssql"), true),
        2375 => (Some("docker_unencrypted"), true),
        3306 => (Some("mysql"), true),
        3389 => (Some("rdp"), true),
        5432 => (Some("postgresql"), true),
        5900 => (Some("vnc"), true),
        6379 => (Some("redis"), true),
        6443 => (Some("kubernetes_api"), true),
        9200 => (Some("elasticsearch"), true),
        27017 => (Some("mongodb"), true),
        _ => (None, OTHER_HIGH_RISK_PORTS.contains(&port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mocks::*;
    use engine_core::{CveFinding, CveSeverity};

    #[tokio::test]
    async fn collects_and_classifies_exposed_rdp_db_and_kev_offline() {
        let mut exposure = MockExposureProvider::clean_https();
        exposure.default_record = crate::traits::IpExposureRecord {
            ip: None,
            ports: vec![443, 3389, 5432, 23],
            cpes: vec!["cpe:2.3:o:fortinet:fortios:7.2.5".into()],
            vulns: vec!["CVE-2024-21762".into()],
            hostnames: vec!["vpn.acme.se".into()],
        };

        let cve = MockCveProvider {
            findings: vec![CveFinding {
                cve_id: "CVE-2024-21762".into(),
                cvss_v3: Some(9.8),
                severity: CveSeverity::Critical,
                is_kev: true,
                affected_cpe: Some("cpe:2.3:o:fortinet:fortios:7.2.5".into()),
                summary: Some("FortiOS SSL VPN RCE".into()),
                source: "mock".into(),
            }],
            fail_with: None,
        };

        let collector = AttackSurfaceCollector::new(
            Arc::new(MockDnsProvider::default()),
            Arc::new(MockTlsInspector::default()),
            Arc::new(MockHttpHeaderInspector::default()),
            Arc::new(exposure),
            Arc::new(cve),
            Duration::from_secs(2),
        );

        let surface = collector.collect("https://ACME.se/").await.unwrap();
        assert_eq!(surface.target_domain, "acme.se");
        assert!(surface.network_exposure.exposed_rdp);
        assert!(!surface.network_exposure.exposed_smb);
        assert_eq!(surface.network_exposure.exposed_databases, vec![5432]);
        assert_eq!(surface.network_exposure.exposed_insecure_remote, vec![23]);
        assert_eq!(surface.vulnerabilities.kev_count, 1);
        assert_eq!(surface.vulnerabilities.critical_count, 1);
        assert!(surface.warnings.is_empty());
    }

    #[tokio::test]
    async fn degrades_gracefully_with_warnings_when_exposure_provider_fails() {
        let mut exposure = MockExposureProvider::clean_https();
        exposure.fail_with = Some("simulated HTTP 503".into());

        let collector = AttackSurfaceCollector::new(
            Arc::new(MockDnsProvider::default()),
            Arc::new(MockTlsInspector::default()),
            Arc::new(MockHttpHeaderInspector::default()),
            Arc::new(exposure),
            Arc::new(MockCveProvider::default()),
            Duration::from_secs(2),
        );

        let surface = collector.collect("example.se").await.unwrap();
        assert_eq!(surface.warnings.len(), 1);
        assert_eq!(surface.warnings[0].provider, "exposure_provider");
        assert!(surface.warnings[0].critical_source);
        // Other passive checks still succeeded cleanly.
        assert!(surface.dns_email.has_spf);
        assert!(surface.tls.tls_reachable);
    }
}

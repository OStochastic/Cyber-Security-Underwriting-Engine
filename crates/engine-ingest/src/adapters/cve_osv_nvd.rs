use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use engine_core::{CveFinding, CveSeverity, EngineError, EngineResult};
use futures::stream::{self, StreamExt};
use reqwest::Client;
use serde::Deserialize;

use crate::traits::CveProvider;

const DEFAULT_OSV_BASE: &str = "https://api.osv.dev/v1/vulns";

/// Representative high-impact perimeter CVEs from the CISA KEV catalog used as a fast baseline
/// even when offline or when upstream KEV sync is unavailable.
const BASELINE_KEV_CVES: &[&str] = &[
    "CVE-2024-21762", // Fortinet FortiOS
    "CVE-2024-3400",  // PAN-OS GlobalProtect
    "CVE-2024-21887", // Ivanti Connect Secure
    "CVE-2023-4966",  // Citrix Bleed
    "CVE-2023-34362", // MOVEit Transfer
    "CVE-2023-20198", // Cisco IOS XE
    "CVE-2021-44228", // Log4Shell
    "CVE-2021-26855", // ProxyLogon
    "CVE-2019-19781", // Citrix ADC
];

/// Public keyless CVE enrichment via OSV API combined with KEV tagging.
pub struct OsvNvdCveProvider {
    client: Client,
    osv_base_url: String,
    kev_set: HashSet<String>,
    max_cves_per_scan: usize,
}

impl OsvNvdCveProvider {
    pub fn new(timeout: Duration) -> EngineResult<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("CyberUnderwritingEngine/0.1 (passive-assessment)")
            .build()
            .map_err(|e| EngineError::Config(format!("failed to build CVE HTTP client: {e}")))?;

        let kev_set = BASELINE_KEV_CVES
            .iter()
            .map(|s| s.to_ascii_uppercase())
            .collect();

        Ok(Self {
            client,
            osv_base_url: DEFAULT_OSV_BASE.to_string(),
            kev_set,
            max_cves_per_scan: 25,
        })
    }

    pub fn with_extra_kev_ids(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        for id in ids {
            self.kev_set.insert(id.to_ascii_uppercase());
        }
        self
    }

    async fn fetch_osv_vuln(&self, cve_id: &str) -> Option<OsvVulnResponse> {
        let url = format!("{}/{}", self.osv_base_url, cve_id);
        let resp = self.client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<OsvVulnResponse>().await.ok()
    }
}

#[derive(Debug, Deserialize)]
struct OsvVulnResponse {
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    sev_type: String,
    score: String,
}

#[async_trait]
impl CveProvider for OsvNvdCveProvider {
    async fn enrich_cves(
        &self,
        cve_ids: &[String],
        cpes: &[String],
    ) -> EngineResult<Vec<CveFinding>> {
        let default_cpe = cpes.first().cloned();
        let unique_ids: Vec<String> = cve_ids
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect::<HashSet<_>>()
            .into_iter()
            .take(self.max_cves_per_scan)
            .collect();

        let findings: Vec<CveFinding> = stream::iter(unique_ids)
            .map(|cve_id| {
                let cpe = default_cpe.clone();
                async move {
                    let is_kev = self.kev_set.contains(&cve_id);
                    if let Some(osv) = self.fetch_osv_vuln(&cve_id).await {
                        let cvss_v3 = extract_cvss_score(&osv);
                        let severity = if cvss_v3.is_some() {
                            CveSeverity::from_cvss(cvss_v3)
                        } else {
                            extract_db_severity(&osv)
                        };
                        CveFinding {
                            cve_id,
                            cvss_v3,
                            severity,
                            is_kev,
                            affected_cpe: cpe,
                            summary: osv.summary,
                            source: "osv".into(),
                        }
                    } else {
                        // Still preserve CVE presence with KEV tag if OSV does not index it.
                        let severity = if is_kev {
                            CveSeverity::Critical
                        } else {
                            CveSeverity::Unknown
                        };
                        CveFinding {
                            cve_id,
                            cvss_v3: None,
                            severity,
                            is_kev,
                            affected_cpe: cpe,
                            summary: None,
                            source: "passive_index".into(),
                        }
                    }
                }
            })
            .buffer_unordered(6)
            .collect()
            .await;

        Ok(findings)
    }
}

fn extract_cvss_score(osv: &OsvVulnResponse) -> Option<f64> {
    for s in &osv.severity {
        if s.sev_type.eq_ignore_ascii_case("CVSS_V3") {
            if let Ok(num) = s.score.parse::<f64>() {
                return Some(num);
            }
        }
    }
    None
}

fn extract_db_severity(osv: &OsvVulnResponse) -> CveSeverity {
    let raw = osv
        .database_specific
        .as_ref()
        .and_then(|v| v.get("severity"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match raw.to_ascii_uppercase().as_str() {
        "CRITICAL" => CveSeverity::Critical,
        "HIGH" => CveSeverity::High,
        "MODERATE" | "MEDIUM" => CveSeverity::Medium,
        "LOW" => CveSeverity::Low,
        _ => CveSeverity::Unknown,
    }
}

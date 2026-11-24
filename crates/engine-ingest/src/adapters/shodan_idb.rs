use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use engine_core::{EngineError, EngineResult};
use reqwest::{Client, StatusCode};
use serde::Deserialize;

use crate::traits::{ExposureProvider, IpExposureRecord};

const DEFAULT_INTERNETDB_BASE: &str = "https://internetdb.shodan.io";

/// Keyless passive port/CPE/CVE lookup via Shodan InternetDB.
pub struct ShodanInternetDbProvider {
    client: Client,
    base_url: String,
}

impl ShodanInternetDbProvider {
    pub fn new(timeout: Duration) -> EngineResult<Self> {
        Self::with_base_url(timeout, DEFAULT_INTERNETDB_BASE.to_string())
    }

    pub fn with_base_url(timeout: Duration, base_url: String) -> EngineResult<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("CyberUnderwritingEngine/0.1 (passive-assessment)")
            .build()
            .map_err(|e| EngineError::Config(format!("failed to build Shodan IDB client: {e}")))?;
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }
}

#[derive(Debug, Deserialize)]
struct InternetDbResponse {
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    cpes: Vec<String>,
    #[serde(default)]
    vulns: Vec<String>,
    #[serde(default)]
    hostnames: Vec<String>,
}

#[async_trait]
impl ExposureProvider for ShodanInternetDbProvider {
    async fn lookup_ip(&self, ip: IpAddr) -> EngineResult<IpExposureRecord> {
        let url = format!("{}/{}", self.base_url, ip);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| EngineError::Ingestion {
                provider: "shodan_internetdb".into(),
                message: format!("request to {url} failed: {e}"),
            })?;

        if resp.status() == StatusCode::NOT_FOUND {
            // Shodan InternetDB returns 404 when no open ports are indexed for the IP.
            return Ok(IpExposureRecord {
                ip: Some(ip),
                ..Default::default()
            });
        }

        if !resp.status().is_success() {
            return Err(EngineError::Ingestion {
                provider: "shodan_internetdb".into(),
                message: format!("unexpected HTTP status {} from {url}", resp.status()),
            });
        }

        let body: InternetDbResponse = resp.json().await.map_err(|e| EngineError::Ingestion {
            provider: "shodan_internetdb".into(),
            message: format!("failed to parse InternetDB JSON for {ip}: {e}"),
        })?;

        Ok(IpExposureRecord {
            ip: Some(ip),
            ports: body.ports,
            cpes: body.cpes,
            vulns: body.vulns,
            hostnames: body.hostnames,
        })
    }
}

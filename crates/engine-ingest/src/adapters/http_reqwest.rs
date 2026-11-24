use std::time::Duration;

use async_trait::async_trait;
use engine_core::{EngineError, EngineResult, HttpSecurityHeaders};
use reqwest::header::HeaderMap;
use reqwest::Client;

use crate::traits::HttpHeaderInspector;

pub struct ReqwestHttpHeaderInspector {
    client: Client,
}

impl ReqwestHttpHeaderInspector {
    pub fn new(timeout: Duration) -> EngineResult<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("CyberUnderwritingEngine/0.1 (passive-assessment)")
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .map_err(|e| EngineError::Config(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl HttpHeaderInspector for ReqwestHttpHeaderInspector {
    async fn inspect_headers(&self, domain: &str) -> EngineResult<HttpSecurityHeaders> {
        let url = format!("https://{domain}/");
        let resp = match self.client.head(&url).send().await {
            Ok(r) if r.status().as_u16() != 405 && r.status().as_u16() != 403 => r,
            _ => self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| EngineError::Ingestion {
                    provider: "http_reqwest".into(),
                    message: format!("HTTP request to {url} failed: {e}"),
                })?,
        };

        Ok(parse_security_headers(
            resp.status().as_u16(),
            resp.headers(),
        ))
    }
}

pub fn parse_security_headers(status_code: u16, headers: &HeaderMap) -> HttpSecurityHeaders {
    let hsts_raw = header_str(headers, "strict-transport-security");
    let hsts_max_age = hsts_raw.as_deref().and_then(parse_hsts_max_age);
    let csp_present = header_str(headers, "content-security-policy").is_some();
    let x_frame_options_present = header_str(headers, "x-frame-options").is_some();
    let x_content_type_options_nosniff = header_str(headers, "x-content-type-options")
        .map(|v| v.to_ascii_lowercase().contains("nosniff"))
        .unwrap_or(false);
    let server_header = header_str(headers, "server");

    HttpSecurityHeaders {
        endpoint_reachable: true,
        status_code: Some(status_code),
        hsts_present: hsts_raw.is_some(),
        hsts_max_age,
        csp_present,
        x_frame_options_present,
        x_content_type_options_nosniff,
        server_header,
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("max-age") {
                return v.trim().trim_matches('"').parse::<u64>().ok();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderName, HeaderValue};

    #[test]
    fn parses_http_security_headers() {
        let mut map = HeaderMap::new();
        map.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
        map.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'"),
        );
        map.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        map.insert(
            HeaderName::from_static("server"),
            HeaderValue::from_static("nginx/1.24.0"),
        );

        let parsed = parse_security_headers(200, &map);
        assert!(parsed.hsts_present);
        assert_eq!(parsed.hsts_max_age, Some(31536000));
        assert!(parsed.csp_present);
        assert!(!parsed.x_frame_options_present);
        assert!(parsed.x_content_type_options_nosniff);
        assert_eq!(parsed.server_header.as_deref(), Some("nginx/1.24.0"));
    }
}

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use engine_core::{EngineError, EngineResult, TlsPosture, TlsVersion};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::FromDer;

use crate::traits::TlsInspector;

pub struct RustlsTlsInspector {
    connector: TlsConnector,
}

impl RustlsTlsInspector {
    pub fn new() -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Self {
            connector: TlsConnector::from(Arc::new(config)),
        }
    }
}

impl Default for RustlsTlsInspector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TlsInspector for RustlsTlsInspector {
    async fn inspect_tls(&self, host: &str, port: u16) -> EngineResult<TlsPosture> {
        let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
            EngineError::Ingestion {
                provider: "tls_rustls".into(),
                message: format!("invalid TLS server name '{host}': {e}"),
            }
        })?;

        let tcp = match TcpStream::connect((host, port)).await {
            Ok(s) => s,
            Err(e) => {
                return Err(EngineError::Ingestion {
                    provider: "tls_rustls".into(),
                    message: format!("TCP connect to {host}:{port} failed: {e}"),
                });
            }
        };

        let tls_stream = match self.connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => {
                // Handshake failed (could be invalid/self-signed/expired cert or deprecated TLS).
                return Ok(TlsPosture {
                    checked_host: host.to_string(),
                    tls_reachable: true,
                    negotiated_version: None,
                    supports_deprecated_tls: false,
                    cert_valid: false,
                    cert_self_signed: e.to_string().to_ascii_lowercase().contains("self signed"),
                    cert_days_until_expiry: None,
                    cert_issuer: None,
                });
            }
        };

        let (_, conn) = tls_stream.get_ref();
        let negotiated_version = conn.protocol_version().map(|v| match v {
            ProtocolVersion::TLSv1_0 => TlsVersion::Tls10,
            ProtocolVersion::TLSv1_1 => TlsVersion::Tls11,
            ProtocolVersion::TLSv1_2 => TlsVersion::Tls12,
            ProtocolVersion::TLSv1_3 => TlsVersion::Tls13,
            _ => TlsVersion::Tls12,
        });

        let supports_deprecated_tls = matches!(
            negotiated_version,
            Some(TlsVersion::Tls10 | TlsVersion::Tls11)
        );

        let mut cert_days_until_expiry = None;
        let mut cert_issuer = None;
        let mut cert_self_signed = false;
        let mut cert_valid = true;

        if let Some(certs) = conn.peer_certificates() {
            if let Some(leaf) = certs.first() {
                if let Ok((_, parsed)) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()) {
                    cert_issuer = Some(parsed.issuer().to_string());
                    cert_self_signed = parsed.subject() == parsed.issuer();
                    let not_after = parsed.validity().not_after.timestamp();
                    let not_before = parsed.validity().not_before.timestamp();
                    let now = Utc::now().timestamp();
                    let days = (not_after - now) / 86_400;
                    cert_days_until_expiry = Some(days);
                    if now < not_before || now > not_after {
                        cert_valid = false;
                    }
                }
            }
        }

        Ok(TlsPosture {
            checked_host: host.to_string(),
            tls_reachable: true,
            negotiated_version,
            supports_deprecated_tls,
            cert_valid,
            cert_self_signed,
            cert_days_until_expiry,
            cert_issuer,
        })
    }
}

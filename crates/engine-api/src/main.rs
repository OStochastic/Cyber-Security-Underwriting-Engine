use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use engine_api::state::AppState;
use engine_api::build_router;
use engine_core::LoadedRiskModelConfig;
use engine_ingest::mocks::{
    MockCveProvider, MockDnsProvider, MockExposureProvider, MockHttpHeaderInspector,
    MockTlsInspector,
};
use engine_ingest::AttackSurfaceCollector;
use engine_rules::RiskEngine;
use engine_storage::SqliteRepository;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config_path = std::env::var("CONFIG_PATH")
        .unwrap_or_else(|_| "config/risk_model.v1.yaml".to_string());
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite://underwriting.db?mode=rwc".to_string());
    let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;
    let timeout_secs: u64 = std::env::var("INGEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let use_mock_ingest = matches!(
        std::env::var("USE_MOCK_INGEST").as_deref(),
        Ok("1" | "true" | "TRUE")
    );

    let loaded_config = LoadedRiskModelConfig::from_file(&config_path)?;
    tracing::info!(
        ruleset_version = %loaded_config.config.ruleset_version,
        ruleset_hash = %loaded_config.sha256_hash,
        "Loaded risk model configuration"
    );

    let risk_engine = Arc::new(RiskEngine::new(loaded_config));
    let repository = Arc::new(SqliteRepository::connect_and_migrate(&database_url).await?);

    let collector = if use_mock_ingest {
        tracing::warn!("USE_MOCK_INGEST enabled: using deterministic mock external providers");
        Arc::new(AttackSurfaceCollector::new(
            Arc::new(MockDnsProvider::default()),
            Arc::new(MockTlsInspector::default()),
            Arc::new(MockHttpHeaderInspector::default()),
            Arc::new(MockExposureProvider::clean_https()),
            Arc::new(MockCveProvider::default()),
            Duration::from_secs(timeout_secs),
        ))
    } else {
        Arc::new(AttackSurfaceCollector::default_live(Duration::from_secs(
            timeout_secs,
        ))?)
    };

    let state = AppState {
        risk_engine,
        collector,
        repository,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!(%bind_addr, "Cyber Security Underwriting Engine API listening");
    axum::serve(listener, app).await?;

    Ok(())
}

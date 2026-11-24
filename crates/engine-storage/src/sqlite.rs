use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use engine_core::{
    Currency, DecisionStatus, EngineError, EngineResult, ExternalAttackSurface, RiskTier,
    UnderwritingApplication, UnderwritingDecision,
};
use rust_decimal::Decimal;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::repository::{
    AssessmentFilter, AssessmentRecord, AssessmentRepository, AssessmentSummary,
};

#[derive(Clone)]
pub struct SqliteRepository {
    pool: SqlitePool,
}

impl SqliteRepository {
    pub async fn connect_and_migrate(database_url: &str) -> EngineResult<Self> {
        let opts = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| EngineError::Storage(format!("invalid SQLite URL '{database_url}': {e}")))?
            .create_if_missing(true)
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await
            .map_err(|e| EngineError::Storage(format!("failed to connect SQLite: {e}")))?;

        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .map_err(|e| EngineError::Storage(format!("failed to run SQLite migrations: {e}")))?;

        Ok(Self { pool })
    }

    pub async fn in_memory() -> EngineResult<Self> {
        Self::connect_and_migrate("sqlite::memory:").await
    }
}

#[async_trait]
impl AssessmentRepository for SqliteRepository {
    async fn save_scan(&self, scan: &ExternalAttackSurface) -> EngineResult<()> {
        let payload_json = serde_json::to_string(scan)
            .map_err(|e| EngineError::Storage(format!("serialize scan failed: {e}")))?;

        sqlx::query(
            r#"
            INSERT OR REPLACE INTO external_scans
                (id, target_domain, collected_at, warnings_count, payload_json)
            VALUES (?, ?, ?, ?, ?)
            "#,
        )
        .bind(scan.scan_id.to_string())
        .bind(&scan.target_domain)
        .bind(scan.collected_at.to_rfc3339())
        .bind(scan.warnings.len() as i64)
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(|e| EngineError::Storage(format!("insert external_scan failed: {e}")))?;

        Ok(())
    }

    async fn get_scan(&self, scan_id: Uuid) -> EngineResult<Option<ExternalAttackSurface>> {
        let row = sqlx::query("SELECT payload_json FROM external_scans WHERE id = ?")
            .bind(scan_id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| EngineError::Storage(format!("query external_scan failed: {e}")))?;

        match row {
            Some(r) => {
                let raw: String = r.try_get("payload_json").map_err(map_sqlx)?;
                let scan = serde_json::from_str(&raw)
                    .map_err(|e| EngineError::Storage(format!("deserialize scan failed: {e}")))?;
                Ok(Some(scan))
            }
            None => Ok(None),
        }
    }

    async fn save_assessment(
        &self,
        application: &UnderwritingApplication,
        decision: &UnderwritingDecision,
    ) -> EngineResult<()> {
        let app_json = serde_json::to_string(application)
            .map_err(|e| EngineError::Storage(format!("serialize application failed: {e}")))?;
        let dec_json = serde_json::to_string(decision)
            .map_err(|e| EngineError::Storage(format!("serialize decision failed: {e}")))?;

        let status_str = serialize_enum_variant(&decision.decision_status)?;
        let tier_str = serialize_enum_variant(&decision.risk_tier)?;
        let premium_str = decision
            .pricing
            .as_ref()
            .map(|p| p.indicative_annual_premium.to_string());
        let currency_str = decision.pricing.as_ref().map(|p| p.currency.to_string());

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| EngineError::Storage(format!("begin tx failed: {e}")))?;

        sqlx::query(
            r#"
            INSERT INTO assessments (
                id, scan_id, company_name, target_domain, ruleset_version, ruleset_hash,
                decision_status, risk_tier, combined_risk_score, indicative_premium, currency,
                application_json, decision_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(decision.assessment_id.to_string())
        .bind(decision.scan_id.to_string())
        .bind(&decision.company_name)
        .bind(&decision.target_domain)
        .bind(&decision.ruleset_version)
        .bind(&decision.ruleset_hash)
        .bind(&status_str)
        .bind(&tier_str)
        .bind(decision.scores.combined_risk_score)
        .bind(premium_str)
        .bind(currency_str)
        .bind(app_json)
        .bind(dec_json)
        .bind(decision.assessed_at.to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(|e| EngineError::Storage(format!("insert assessment failed: {e}")))?;

        let audit_details = serde_json::json!({
            "decision_status": status_str,
            "risk_tier": tier_str,
            "combined_risk_score": decision.scores.combined_risk_score,
            "hard_stops_count": decision.hard_stops.len(),
            "discrepancies_count": decision.discrepancies.len(),
            "ruleset_version": decision.ruleset_version,
            "ruleset_hash": decision.ruleset_hash,
        })
        .to_string();

        sqlx::query(
            r#"
            INSERT INTO assessment_audit_log (assessment_id, event_type, details_json, created_at)
            VALUES (?, ?, ?, ?)
            "#,
        )
        .bind(decision.assessment_id.to_string())
        .bind("ASSESSMENT_CREATED")
        .bind(audit_details)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(|e| EngineError::Storage(format!("insert audit log failed: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| EngineError::Storage(format!("commit tx failed: {e}")))?;

        Ok(())
    }

    async fn get_assessment(&self, assessment_id: Uuid) -> EngineResult<Option<AssessmentRecord>> {
        let row = sqlx::query(
            r#"
            SELECT a.application_json, a.decision_json, s.payload_json
            FROM assessments a
            JOIN external_scans s ON s.id = a.scan_id
            WHERE a.id = ?
            "#,
        )
        .bind(assessment_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| EngineError::Storage(format!("query assessment failed: {e}")))?;

        match row {
            Some(r) => {
                let app_raw: String = r.try_get("application_json").map_err(map_sqlx)?;
                let dec_raw: String = r.try_get("decision_json").map_err(map_sqlx)?;
                let scan_raw: String = r.try_get("payload_json").map_err(map_sqlx)?;

                let application = serde_json::from_str(&app_raw)
                    .map_err(|e| EngineError::Storage(format!("deserialize app: {e}")))?;
                let decision = serde_json::from_str(&dec_raw)
                    .map_err(|e| EngineError::Storage(format!("deserialize decision: {e}")))?;
                let external_surface = serde_json::from_str(&scan_raw)
                    .map_err(|e| EngineError::Storage(format!("deserialize scan: {e}")))?;

                Ok(Some(AssessmentRecord {
                    application,
                    external_surface,
                    decision,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_assessments(
        &self,
        filter: &AssessmentFilter,
    ) -> EngineResult<Vec<AssessmentSummary>> {
        let limit = filter.limit.unwrap_or(50).min(200) as i64;
        let status_filter = match filter.decision_status {
            Some(s) => Some(serialize_enum_variant(&s)?),
            None => None,
        };

        let rows = sqlx::query(
            r#"
            SELECT id, scan_id, company_name, target_domain, ruleset_version,
                   decision_status, risk_tier, combined_risk_score,
                   indicative_premium, currency, created_at
            FROM assessments
            WHERE (? IS NULL OR target_domain = ?)
              AND (? IS NULL OR decision_status = ?)
            ORDER BY created_at DESC
            LIMIT ?
            "#,
        )
        .bind(filter.domain.as_deref())
        .bind(filter.domain.as_deref())
        .bind(status_filter.as_deref())
        .bind(status_filter.as_deref())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| EngineError::Storage(format!("list assessments failed: {e}")))?;

        let mut results = Vec::with_capacity(rows.len());
        for r in rows {
            let id_str: String = r.try_get("id").map_err(map_sqlx)?;
            let scan_str: String = r.try_get("scan_id").map_err(map_sqlx)?;
            let status_str: String = r.try_get("decision_status").map_err(map_sqlx)?;
            let tier_str: String = r.try_get("risk_tier").map_err(map_sqlx)?;
            let prem_str: Option<String> = r.try_get("indicative_premium").map_err(map_sqlx)?;
            let curr_str: Option<String> = r.try_get("currency").map_err(map_sqlx)?;
            let created_str: String = r.try_get("created_at").map_err(map_sqlx)?;

            let assessment_id = Uuid::parse_str(&id_str)
                .map_err(|e| EngineError::Storage(format!("parse uuid: {e}")))?;
            let scan_id = Uuid::parse_str(&scan_str)
                .map_err(|e| EngineError::Storage(format!("parse scan_id: {e}")))?;
            let decision_status: DecisionStatus = deserialize_enum_variant(&status_str)?;
            let risk_tier: RiskTier = deserialize_enum_variant(&tier_str)?;
            let indicative_annual_premium = prem_str
                .as_deref()
                .map(Decimal::from_str)
                .transpose()
                .map_err(|e| EngineError::Storage(format!("parse premium decimal: {e}")))?;
            let currency = curr_str
                .as_deref()
                .map(deserialize_enum_variant::<Currency>)
                .transpose()?;
            let assessed_at = DateTime::parse_from_rfc3339(&created_str)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| EngineError::Storage(format!("parse timestamp: {e}")))?;

            results.push(AssessmentSummary {
                assessment_id,
                scan_id,
                company_name: r.try_get("company_name").map_err(map_sqlx)?,
                target_domain: r.try_get("target_domain").map_err(map_sqlx)?,
                ruleset_version: r.try_get("ruleset_version").map_err(map_sqlx)?,
                decision_status,
                risk_tier,
                combined_risk_score: r.try_get("combined_risk_score").map_err(map_sqlx)?,
                indicative_annual_premium,
                currency,
                assessed_at,
            });
        }

        Ok(results)
    }

    async fn health_check(&self) -> EngineResult<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| EngineError::Storage(format!("SQLite health check failed: {e}")))?;
        Ok(())
    }
}

fn map_sqlx(e: sqlx::Error) -> EngineError {
    EngineError::Storage(e.to_string())
}

fn serialize_enum_variant<T: serde::Serialize>(val: &T) -> EngineResult<String> {
    let v = serde_json::to_value(val)
        .map_err(|e| EngineError::Storage(format!("serialize enum: {e}")))?;
    v.as_str()
        .map(String::from)
        .ok_or_else(|| EngineError::Storage("enum did not serialize to string".into()))
}

fn deserialize_enum_variant<T: serde::de::DeserializeOwned>(raw: &str) -> EngineResult<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_string()))
        .map_err(|e| EngineError::Storage(format!("deserialize enum '{raw}': {e}")))
}

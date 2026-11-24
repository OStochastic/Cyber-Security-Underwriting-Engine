CREATE TABLE IF NOT EXISTS external_scans (
    id TEXT PRIMARY KEY NOT NULL,
    target_domain TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    warnings_count INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_external_scans_domain_time
    ON external_scans (target_domain, collected_at DESC);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY NOT NULL,
    scan_id TEXT NOT NULL,
    company_name TEXT NOT NULL,
    target_domain TEXT NOT NULL,
    ruleset_version TEXT NOT NULL,
    ruleset_hash TEXT NOT NULL,
    decision_status TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    combined_risk_score REAL NOT NULL,
    indicative_premium TEXT,
    currency TEXT,
    application_json TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES external_scans(id)
);

CREATE INDEX IF NOT EXISTS idx_assessments_domain_created
    ON assessments (target_domain, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_assessments_status
    ON assessments (decision_status);

CREATE TABLE IF NOT EXISTS assessment_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id)
);

CREATE INDEX IF NOT EXISTS idx_audit_assessment
    ON assessment_audit_log (assessment_id, created_at DESC);

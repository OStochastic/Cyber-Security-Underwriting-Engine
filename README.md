# Cyber Security Underwriting Engine (v1)

A modular, deterministic Cyber Security Underwriting Engine combining a high-performance **Rust** core (`tokio`, `serde`, `reqwest`, `axum`, `sqlx`) with a thin **Python** analytics, reporting, and CLI layer (`Pydantic v2`, `httpx`, `Jinja2`, `Typer`).

## Architecture

- **`crates/engine-core`** — Shared domain models (`UnderwritingApplication`, `ExternalAttackSurface`, `UnderwritingDecision`), input validation, and versioned YAML risk-model loader with SHA-256 hashing.
- **`crates/engine-ingest`** — Passive external attack surface ingestion behind 5 mockable async traits (`DnsProvider`, `TlsInspector`, `HttpHeaderInspector`, `ExposureProvider`, `CveProvider`). Ships with keyless v1 adapters (Hickory DNS, Rustls/X.509, Reqwest HTTP headers, Shodan InternetDB, OSV + baseline CISA KEV) and deterministic offline mocks.
- **`crates/engine-rules`** — 100% pure, I/O-free deterministic underwriting engine: knock-out hard stops (`HS-001`..`HS-005`), weighted technical (45%) & internal controls (55%) scoring, questionnaire-vs-telemetry discrepancy detection, and `Decimal`-exact indicative base premium calculation.
- **`crates/engine-storage`** — SQLite persistence (`sqlx`) with automatic migrations and immutable audit logging behind an `AssessmentRepository` trait.
- **`crates/engine-api`** — `axum` REST API exposing external scans, underwriting assessments, history listing, and ruleset metadata.
- **`python/`** — Thin Python package (`underwriting-client` / `uw-cli`) mirroring API contracts in Pydantic v2, generating structured JSON and Markdown underwriting reports with rationale per risk factor, plus portfolio batch analysis.

## Quickstart

### 1. Run Rust Tests (100% offline via mocks & in-memory SQLite)

```bash
cargo test --workspace
```

### 2. Start the Rust Underwriting API

```bash
# Live keyless passive scanning mode:
cargo run -p engine-api

# Offline deterministic mock mode for local demos:
USE_MOCK_INGEST=1 cargo run -p engine-api
```

Environment variables:
- `CONFIG_PATH` (default: `config/risk_model.v1.yaml`)
- `DATABASE_URL` (default: `sqlite://underwriting.db?mode=rwc`)
- `BIND_ADDR` (default: `127.0.0.1:8080`)
- `INGEST_TIMEOUT_SECS` (default: `5`)
- `USE_MOCK_INGEST` (`1` / `true` to use mock external providers)

### 3. Run the Python Analytics & Reporting Layer

```bash
cd python
uv venv && uv pip install -e ".[dev]"

# Run Python unit tests (offline via httpx.MockTransport)
.venv/bin/pytest -v

# Assess an example questionnaire and output JSON + Markdown reports
.venv/bin/uw-cli assess ../examples/questionnaire_low_risk.json \
  --out-json ../reports/sveasecure.json \
  --out-md ../reports/sveasecure.md

# Batch-assess all questionnaires in examples/ and generate a portfolio summary
.venv/bin/uw-cli batch ../examples --out-dir ../reports
```

## REST API Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Health check (SQLite status + active ruleset version & SHA-256 hash) |
| `GET /v1/ruleset` | Active risk model configuration, version, and hash |
| `POST /v1/scans/external` | Run passive external attack surface scan for `{ "domain": "..." }` |
| `GET /v1/scans/{scan_id}` | Fetch stored external scan snapshot |
| `POST /v1/assessments` | Run full underwriting assessment (fresh scan, `scan_id`, or `external_surface_override`) |
| `GET /v1/assessments/{id}` | Fetch stored assessment record (application + external surface + decision) |
| `GET /v1/assessments` | List assessments (filterable by `domain`, `decision_status`, `limit`) |

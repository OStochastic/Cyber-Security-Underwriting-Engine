from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, Field, model_validator


class IndustrySector(StrEnum):
    FINANCE = "finance"
    HEALTHCARE = "healthcare"
    TECHNOLOGY = "technology"
    ENERGY_UTILITIES = "energy_utilities"
    RETAIL = "retail"
    PROFESSIONAL_SERVICES = "professional_services"
    MANUFACTURING = "manufacturing"
    PUBLIC_SECTOR = "public_sector"
    OTHER = "other"


class Currency(StrEnum):
    SEK = "SEK"
    EUR = "EUR"
    USD = "USD"


class TestFrequency(StrEnum):
    MONTHLY = "monthly"
    QUARTERLY = "quarterly"
    ANNUALLY = "annually"
    NEVER = "never"


class PatchCadence(StrEnum):
    WITHIN_72H = "within72h"
    WITHIN_7D = "within7d"
    WITHIN_30D = "within30d"
    OVER_30D = "over30d"
    AD_HOC = "ad_hoc"


class CompanyProfile(BaseModel):
    company_name: str = Field(min_length=1)
    primary_domain: str = Field(min_length=3)
    additional_domains: list[str] = Field(default_factory=list)
    industry: IndustrySector
    nace_code: Optional[str] = None
    annual_revenue: Decimal = Field(gt=0)
    currency: Currency = Currency.SEK
    employee_count: int = Field(ge=1)
    country_code: str = Field(min_length=2, max_length=2)


class IdentityControls(BaseModel):
    mfa_on_email: bool
    mfa_on_vpn_remote: bool
    mfa_on_privileged_admin: bool
    sso_enforced: bool
    pam_deployed: bool


class EndpointControls(BaseModel):
    edr_deployed: bool
    edr_coverage_pct: int = Field(ge=0, le=100)
    mdm_enforced: bool

    @model_validator(mode="after")
    def _validate_edr_coverage(self) -> EndpointControls:
        if not self.edr_deployed and self.edr_coverage_pct > 0:
            raise ValueError("edr_coverage_pct must be 0 when edr_deployed is False")
        return self


class BackupControls(BaseModel):
    has_backups: bool
    offline_or_immutable_backups: bool
    restore_test_frequency: TestFrequency
    rto_hours: Optional[int] = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _validate_backups(self) -> BackupControls:
        if not self.has_backups and self.offline_or_immutable_backups:
            raise ValueError("offline_or_immutable_backups cannot be True when has_backups is False")
        return self


class PatchingControls(BaseModel):
    critical_patch_cadence: PatchCadence
    automated_vuln_scanning: bool
    eol_systems_in_production: bool


class GovernanceControls(BaseModel):
    incident_response_plan: bool
    annual_security_training: bool
    cyber_claims_last_3_years: int = Field(default=0, ge=0)


class SecurityControls(BaseModel):
    identity: IdentityControls
    endpoint: EndpointControls
    backups: BackupControls
    patching: PatchingControls
    governance: GovernanceControls


class CoverageRequest(BaseModel):
    requested_limit: Decimal = Field(gt=0)
    requested_deductible: Decimal = Field(ge=0)

    @model_validator(mode="after")
    def _validate_deductible(self) -> CoverageRequest:
        if self.requested_deductible >= self.requested_limit:
            raise ValueError("requested_deductible must be strictly less than requested_limit")
        return self


class UnderwritingApplication(BaseModel):
    company: CompanyProfile
    controls: SecurityControls
    coverage: CoverageRequest


# --- External Attack Surface Models ---


class CollectionWarning(BaseModel):
    provider: str
    message: str
    critical_source: bool


class SpfPolicy(StrEnum):
    HARD_FAIL = "hard_fail"
    SOFT_FAIL = "soft_fail"
    NEUTRAL = "neutral"
    PERMISSIVE = "permissive"
    MISSING = "missing"


class DmarcPolicy(StrEnum):
    REJECT = "reject"
    QUARANTINE = "quarantine"
    NONE = "none"
    MISSING = "missing"


class DnsEmailPosture(BaseModel):
    has_spf: bool
    spf_policy: SpfPolicy
    spf_record: Optional[str] = None
    has_dmarc: bool
    dmarc_policy: DmarcPolicy
    dmarc_pct: Optional[int] = None
    dmarc_record: Optional[str] = None
    dnssec_enabled: bool
    mx_records: list[str] = Field(default_factory=list)


class TlsVersion(StrEnum):
    TLS_10 = "tls10"
    TLS_11 = "tls11"
    TLS_12 = "tls12"
    TLS_13 = "tls13"


class TlsPosture(BaseModel):
    checked_host: str
    tls_reachable: bool
    negotiated_version: Optional[TlsVersion] = None
    supports_deprecated_tls: bool
    cert_valid: bool
    cert_self_signed: bool
    cert_days_until_expiry: Optional[int] = None
    cert_issuer: Optional[str] = None


class HttpSecurityHeaders(BaseModel):
    endpoint_reachable: bool
    status_code: Optional[int] = None
    hsts_present: bool
    hsts_max_age: Optional[int] = None
    csp_present: bool
    x_frame_options_present: bool
    x_content_type_options_nosniff: bool
    server_header: Optional[str] = None


class ExposedService(BaseModel):
    ip: str
    port: int
    protocol: str
    service_name: Optional[str] = None
    is_high_risk: bool


class NetworkExposure(BaseModel):
    exposed_services: list[ExposedService] = Field(default_factory=list)
    exposed_rdp: bool
    exposed_smb: bool
    exposed_databases: list[int] = Field(default_factory=list)
    exposed_insecure_remote: list[int] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)


class CveSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class CveFinding(BaseModel):
    cve_id: str
    cvss_v3: Optional[float] = None
    severity: CveSeverity
    is_kev: bool
    affected_cpe: Optional[str] = None
    summary: Optional[str] = None
    source: str


class VulnerabilitySummary(BaseModel):
    findings: list[CveFinding] = Field(default_factory=list)
    critical_count: int = 0
    high_count: int = 0
    kev_count: int = 0


class ExternalAttackSurface(BaseModel):
    scan_id: UUID
    target_domain: str
    resolved_ips: list[str] = Field(default_factory=list)
    collected_at: datetime
    dns_email: DnsEmailPosture
    tls: TlsPosture
    http_headers: HttpSecurityHeaders
    network_exposure: NetworkExposure
    vulnerabilities: VulnerabilitySummary
    warnings: list[CollectionWarning] = Field(default_factory=list)


# --- Assessment & Decision Models ---


class DecisionStatus(StrEnum):
    AUTO_APPROVE = "auto_approve"
    REFER_TO_UNDERWRITER = "refer_to_underwriter"
    DECLINE_HARD_STOP = "decline_hard_stop"


class RiskTier(StrEnum):
    TIER_A = "tier_a"
    TIER_B = "tier_b"
    TIER_C = "tier_c"
    TIER_D = "tier_d"
    DECLINED = "declined"


class TechnicalSubscores(BaseModel):
    network_exposure: float
    vulnerabilities_and_headers: float
    dns_email: float
    tls: float


class ControlSubscores(BaseModel):
    identity: float
    endpoint: float
    backups: float
    patching_and_governance: float


class ScoreBreakdown(BaseModel):
    technical_score: float
    controls_score: float
    discrepancy_penalty: float
    combined_risk_score: float
    technical_weight: float
    controls_weight: float
    technical_subscores: TechnicalSubscores
    control_subscores: ControlSubscores


class HardStopAction(StrEnum):
    DECLINE = "decline"
    REFER = "refer"


class FactorSource(StrEnum):
    TECHNICAL = "technical"
    QUESTIONNAIRE = "questionnaire"
    CROSS_CHECK = "cross_check"


class HardStopTrigger(BaseModel):
    rule_id: str
    title: str
    action: HardStopAction
    source: FactorSource
    evidence: str
    remediation: str


class ControlDiscrepancy(BaseModel):
    discrepancy_id: str
    title: str
    claimed_control: str
    observed_finding: str
    penalty_points: float
    underwriter_note: str


class RiskCategory(StrEnum):
    DNS_EMAIL = "dns_email"
    TLS = "tls"
    HTTP_HEADERS = "http_headers"
    NETWORK_EXPOSURE = "network_exposure"
    VULNERABILITIES = "vulnerabilities"
    IDENTITY = "identity"
    ENDPOINT = "endpoint"
    BACKUPS = "backups"
    PATCHING_GOVERNANCE = "patching_governance"
    DISCREPANCY = "discrepancy"


class FindingSeverity(StrEnum):
    POSITIVE = "positive"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskFactorEvaluation(BaseModel):
    factor_id: str
    category: RiskCategory
    source: FactorSource
    title: str
    severity: FindingSeverity
    impact_points: float
    rationale: str
    evidence: str
    recommendation: Optional[str] = None


class IndicativePricing(BaseModel):
    currency: Currency
    base_premium: Decimal
    industry_multiplier: Decimal
    risk_score_multiplier: Decimal
    limit_factor: Decimal
    deductible_factor: Decimal
    indicative_annual_premium: Decimal
    pricing_notes: list[str] = Field(default_factory=list)


class UnderwritingDecision(BaseModel):
    assessment_id: UUID
    scan_id: UUID
    assessed_at: datetime
    ruleset_version: str
    ruleset_hash: str
    company_name: str
    target_domain: str
    decision_status: DecisionStatus
    risk_tier: RiskTier
    scores: ScoreBreakdown
    hard_stops: list[HardStopTrigger] = Field(default_factory=list)
    discrepancies: list[ControlDiscrepancy] = Field(default_factory=list)
    risk_factors: list[RiskFactorEvaluation] = Field(default_factory=list)
    pricing: Optional[IndicativePricing] = None
    collection_warnings: list[CollectionWarning] = Field(default_factory=list)


class AssessmentSummary(BaseModel):
    assessment_id: UUID
    scan_id: UUID
    company_name: str
    target_domain: str
    ruleset_version: str
    decision_status: DecisionStatus
    risk_tier: RiskTier
    combined_risk_score: float
    indicative_annual_premium: Optional[Decimal] = None
    currency: Optional[Currency] = None
    assessed_at: datetime


class AssessmentRecord(BaseModel):
    application: UnderwritingApplication
    external_surface: ExternalAttackSurface
    decision: UnderwritingDecision

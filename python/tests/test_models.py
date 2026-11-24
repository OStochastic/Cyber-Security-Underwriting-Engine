from decimal import Decimal
import pytest
from pydantic import ValidationError

from underwriting_client.models import (
    BackupControls,
    CompanyProfile,
    CoverageRequest,
    Currency,
    EndpointControls,
    GovernanceControls,
    IdentityControls,
    IndustrySector,
    PatchCadence,
    PatchingControls,
    SecurityControls,
    TestFrequency,
    UnderwritingApplication,
)


def _valid_application() -> UnderwritingApplication:
    return UnderwritingApplication(
        company=CompanyProfile(
            company_name="Nordic Cloud AB",
            primary_domain="nordiccloud.se",
            industry=IndustrySector.TECHNOLOGY,
            nace_code="62.01",
            annual_revenue=Decimal("85000000"),
            currency=Currency.SEK,
            employee_count=80,
            country_code="SE",
        ),
        controls=SecurityControls(
            identity=IdentityControls(
                mfa_on_email=True,
                mfa_on_vpn_remote=True,
                mfa_on_privileged_admin=True,
                sso_enforced=True,
                pam_deployed=True,
            ),
            endpoint=EndpointControls(
                edr_deployed=True,
                edr_coverage_pct=96,
                mdm_enforced=True,
            ),
            backups=BackupControls(
                has_backups=True,
                offline_or_immutable_backups=True,
                restore_test_frequency=TestFrequency.QUARTERLY,
                rto_hours=8,
            ),
            patching=PatchingControls(
                critical_patch_cadence=PatchCadence.WITHIN_7D,
                automated_vuln_scanning=True,
                eol_systems_in_production=False,
            ),
            governance=GovernanceControls(
                incident_response_plan=True,
                annual_security_training=True,
                cyber_claims_last_3_years=0,
            ),
        ),
        coverage=CoverageRequest(
            requested_limit=Decimal("10000000"),
            requested_deductible=Decimal("100000"),
        ),
    )


def test_valid_application_roundtrip() -> None:
    app = _valid_application()
    dumped = app.model_dump(mode="json")
    restored = UnderwritingApplication.model_validate(dumped)
    assert restored == app


def test_rejects_inconsistent_edr_and_deductible() -> None:
    with pytest.raises(ValidationError):
        EndpointControls(edr_deployed=False, edr_coverage_pct=50, mdm_enforced=True)

    with pytest.raises(ValidationError):
        CoverageRequest(
            requested_limit=Decimal("1000000"),
            requested_deductible=Decimal("1000000"),
        )

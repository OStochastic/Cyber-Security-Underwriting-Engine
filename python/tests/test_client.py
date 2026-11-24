import json
from uuid import uuid4

import httpx
import pytest

from underwriting_client.client import UnderwritingApiError, UnderwritingClient
from underwriting_client.models import DecisionStatus, RiskTier
from test_models import _valid_application


def _sample_decision_payload(assessment_id: str, scan_id: str) -> dict:
    return {
        "assessment_id": assessment_id,
        "scan_id": scan_id,
        "assessed_at": "2026-11-24T10:00:00Z",
        "ruleset_version": "1.0.0",
        "ruleset_hash": "a" * 64,
        "company_name": "Nordic Cloud AB",
        "target_domain": "nordiccloud.se",
        "decision_status": "auto_approve",
        "risk_tier": "tier_a",
        "scores": {
            "technical_score": 4.0,
            "controls_score": 5.0,
            "discrepancy_penalty": 0.0,
            "combined_risk_score": 4.55,
            "technical_weight": 0.45,
            "controls_weight": 0.55,
            "technical_subscores": {
                "network_exposure": 0.0,
                "vulnerabilities_and_headers": 8.0,
                "dns_email": 10.0,
                "tls": 0.0,
            },
            "control_subscores": {
                "identity": 0.0,
                "endpoint": 0.0,
                "backups": 4.0,
                "patching_and_governance": 5.0,
            },
        },
        "hard_stops": [],
        "discrepancies": [],
        "risk_factors": [
            {
                "factor_id": "TECH-DNS-SPF",
                "category": "dns_email",
                "source": "technical",
                "title": "Weak or Missing SPF Policy",
                "severity": "low",
                "impact_points": 10.0,
                "rationale": "SoftFail SPF increases spoofing risk.",
                "evidence": "SPF uses SoftFail (~all)",
                "recommendation": "Use -all",
            }
        ],
        "pricing": {
            "currency": "SEK",
            "base_premium": "65000.00",
            "industry_multiplier": "1.15",
            "risk_score_multiplier": "0.8592",
            "limit_factor": "1.0000",
            "deductible_factor": "1.0000",
            "indicative_annual_premium": "64225.20",
            "pricing_notes": ["Revenue band matched at 85000000 SEK equivalent."],
        },
        "collection_warnings": [],
    }


def test_client_create_assessment_with_mock_transport() -> None:
    aid = str(uuid4())
    sid = str(uuid4())

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/v1/assessments"
        body = json.loads(request.content)
        assert body["application"]["company"]["company_name"] == "Nordic Cloud AB"
        return httpx.Response(201, json=_sample_decision_payload(aid, sid))

    transport = httpx.MockTransport(handler)
    with UnderwritingClient("http://mock-engine", transport=transport) as client:
        decision = client.create_assessment(_valid_application())

    assert str(decision.assessment_id) == aid
    assert decision.decision_status == DecisionStatus.AUTO_APPROVE
    assert decision.risk_tier == RiskTier.TIER_A
    assert decision.pricing is not None
    assert str(decision.pricing.indicative_annual_premium) == "64225.20"


def test_client_raises_structured_api_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"code": "validation_error", "message": "bad domain"})

    transport = httpx.MockTransport(handler)
    with UnderwritingClient("http://mock-engine", transport=transport) as client:
        with pytest.raises(UnderwritingApiError) as exc:
            client.run_external_scan("invalid")
    assert exc.value.status_code == 400
    assert "bad domain" in exc.value.message

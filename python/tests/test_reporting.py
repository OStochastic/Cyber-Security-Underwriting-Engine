import json
from uuid import uuid4

from underwriting_client.models import UnderwritingDecision
from underwriting_client.reporting import ReportRenderer
from test_client import _sample_decision_payload


def test_renders_markdown_and_json_reports() -> None:
    payload = _sample_decision_payload(str(uuid4()), str(uuid4()))
    decision = UnderwritingDecision.model_validate(payload)

    renderer = ReportRenderer()
    md = renderer.render_markdown(decision)
    js = renderer.render_json(decision)

    assert "# Cyber Underwriting Report — Nordic Cloud AB" in md
    assert "AUTO-APPROVE" in md
    assert "Tier A — Low Risk" in md
    assert "TECH-DNS-SPF" in md
    assert "64,225.20 SEK" in md

    parsed = json.loads(js)
    assert parsed["report_schema_version"] == "1.0"
    assert parsed["summary"]["decision_status"] == "auto_approve"
    assert parsed["summary"]["indicative_annual_premium"] == "64225.20"

    portfolio_md = renderer.render_portfolio_summary_markdown([decision])
    assert "Nordic Cloud AB" in portfolio_md
    assert "nordiccloud.se" in portfolio_md

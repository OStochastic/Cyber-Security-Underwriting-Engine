from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import (
    DecisionStatus,
    FindingSeverity,
    RiskTier,
    UnderwritingDecision,
)

_SEVERITY_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.POSITIVE: 4,
}

_DECISION_LABELS = {
    DecisionStatus.AUTO_APPROVE: "AUTO-APPROVE",
    DecisionStatus.REFER_TO_UNDERWRITER: "REFER TO UNDERWRITER",
    DecisionStatus.DECLINE_HARD_STOP: "DECLINE (HARD STOP)",
}

_TIER_LABELS = {
    RiskTier.TIER_A: "Tier A — Low Risk",
    RiskTier.TIER_B: "Tier B — Moderate Risk",
    RiskTier.TIER_C: "Tier C — Elevated Risk",
    RiskTier.TIER_D: "Tier D — High Risk",
    RiskTier.DECLINED: "Declined",
}


class ReportRenderer:
    """Renders structured JSON and human-readable Markdown underwriting reports."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=PackageLoader("underwriting_client", "templates"),
            autoescape=select_autoescape(enabled_extensions=()),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def render_markdown(self, decision: UnderwritingDecision) -> str:
        template = self._env.get_template("report.md.j2")
        sorted_factors = sorted(
            decision.risk_factors,
            key=lambda f: (_SEVERITY_ORDER[f.severity], -f.impact_points, f.factor_id),
        )
        return template.render(
            decision=decision,
            decision_label=_DECISION_LABELS[decision.decision_status],
            tier_label=_TIER_LABELS[decision.risk_tier],
            sorted_factors=sorted_factors,
        )

    def render_json(self, decision: UnderwritingDecision, indent: int = 2) -> str:
        payload = {
            "report_schema_version": "1.0",
            "summary": {
                "company_name": decision.company_name,
                "target_domain": decision.target_domain,
                "decision_status": decision.decision_status.value,
                "risk_tier": decision.risk_tier.value,
                "combined_risk_score": decision.scores.combined_risk_score,
                "hard_stop_count": len(decision.hard_stops),
                "discrepancy_count": len(decision.discrepancies),
                "indicative_annual_premium": (
                    str(decision.pricing.indicative_annual_premium)
                    if decision.pricing
                    else None
                ),
                "currency": (
                    decision.pricing.currency.value if decision.pricing else None
                ),
            },
            "decision": decision.model_dump(mode="json"),
        }
        return json.dumps(payload, indent=indent, ensure_ascii=False)

    def render_portfolio_summary_markdown(
        self, decisions: Iterable[UnderwritingDecision]
    ) -> str:
        items = list(decisions)
        lines = [
            "# Cyber Underwriting Portfolio Summary",
            "",
            "| Company | Domain | Decision | Risk Tier | Risk Score | Hard Stops | Indicative Premium |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
        ]
        for d in sorted(items, key=lambda x: x.scores.combined_risk_score):
            prem = (
                f"{d.pricing.indicative_annual_premium:,.2f} {d.pricing.currency.value}"
                if d.pricing
                else "Declined"
            )
            lines.append(
                f"| {d.company_name} | `{d.target_domain}` | "
                f"{_DECISION_LABELS[d.decision_status]} | {_TIER_LABELS[d.risk_tier]} | "
                f"{d.scores.combined_risk_score:.2f} | {len(d.hard_stops)} | {prem} |"
            )
        return "\n".join(lines) + "\n"

    def write_reports(
        self,
        decision: UnderwritingDecision,
        out_json: Path | None = None,
        out_md: Path | None = None,
    ) -> None:
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(self.render_json(decision), encoding="utf-8")
        if out_md is not None:
            out_md.parent.mkdir(parents=True, exist_ok=True)
            out_md.write_text(self.render_markdown(decision), encoding="utf-8")

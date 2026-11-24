from __future__ import annotations

import json
from pathlib import Path
from typing import Optional
from uuid import UUID

import typer

from .client import UnderwritingClient
from .models import UnderwritingApplication
from .reporting import ReportRenderer

app = typer.Typer(
    name="uw-cli",
    help="Cyber Security Underwriting Engine CLI (Python analytics & reporting layer).",
)


@app.command()
def assess(
    questionnaire: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to JSON questionnaire file."
    ),
    api_url: str = typer.Option(
        "http://127.0.0.1:8080", "--api-url", help="Base URL of Rust engine-api."
    ),
    scan_id: Optional[UUID] = typer.Option(
        None, "--scan-id", help="Reuse an existing external scan ID."
    ),
    out_json: Optional[Path] = typer.Option(
        None, "--out-json", help="Write structured JSON report to this path."
    ),
    out_md: Optional[Path] = typer.Option(
        None, "--out-md", help="Write Markdown underwriting summary to this path."
    ),
) -> None:
    """Validate a questionnaire, run underwriting via engine-api, and output JSON/Markdown."""
    raw = json.loads(questionnaire.read_text(encoding="utf-8"))
    application = UnderwritingApplication.model_validate(raw)

    with UnderwritingClient(base_url=api_url) as client:
        decision = client.create_assessment(application, scan_id=scan_id)

    renderer = ReportRenderer()
    renderer.write_reports(decision, out_json=out_json, out_md=out_md)

    if out_md is None and out_json is None:
        typer.echo(renderer.render_markdown(decision))
    else:
        typer.echo(
            f"Assessment {decision.assessment_id}: "
            f"status={decision.decision_status.value}, "
            f"tier={decision.risk_tier.value}, "
            f"score={decision.scores.combined_risk_score:.2f}"
        )


@app.command()
def report(
    assessment_id: UUID = typer.Argument(..., help="Stored assessment UUID."),
    api_url: str = typer.Option("http://127.0.0.1:8080", "--api-url"),
    out_json: Optional[Path] = typer.Option(None, "--out-json"),
    out_md: Optional[Path] = typer.Option(None, "--out-md"),
) -> None:
    """Fetch a stored assessment by ID and render JSON/Markdown reports."""
    with UnderwritingClient(base_url=api_url) as client:
        record = client.get_assessment(assessment_id)

    renderer = ReportRenderer()
    renderer.write_reports(record.decision, out_json=out_json, out_md=out_md)
    if out_md is None and out_json is None:
        typer.echo(renderer.render_markdown(record.decision))


@app.command()
def batch(
    directory: Path = typer.Argument(
        ..., exists=True, file_okay=False, help="Directory containing *.json questionnaires."
    ),
    api_url: str = typer.Option("http://127.0.0.1:8080", "--api-url"),
    out_dir: Path = typer.Option(Path("reports"), "--out-dir"),
) -> None:
    """Assess all JSON questionnaires in a directory and produce a portfolio summary."""
    renderer = ReportRenderer()
    decisions = []

    with UnderwritingClient(base_url=api_url) as client:
        for path in sorted(directory.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            application = UnderwritingApplication.model_validate(raw)
            decision = client.create_assessment(application)
            decisions.append(decision)
            stem = path.stem
            renderer.write_reports(
                decision,
                out_json=out_dir / f"{stem}.report.json",
                out_md=out_dir / f"{stem}.report.md",
            )

    summary_path = out_dir / "portfolio_summary.md"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_md = renderer.render_portfolio_summary_markdown(decisions)
    summary_path.write_text(summary_md, encoding="utf-8")
    typer.echo(summary_md)

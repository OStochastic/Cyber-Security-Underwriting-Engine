from __future__ import annotations

from typing import Optional
from uuid import UUID

import httpx

from .models import (
    AssessmentRecord,
    AssessmentSummary,
    DecisionStatus,
    ExternalAttackSurface,
    UnderwritingApplication,
    UnderwritingDecision,
)


class UnderwritingApiError(RuntimeError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"API error {status_code}: {message}")
        self.status_code = status_code
        self.message = message


class UnderwritingClient:
    """Thin HTTP client for the Rust Cyber Security Underwriting Engine REST API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        timeout: float = 30.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> UnderwritingClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _handle_response(self, resp: httpx.Response) -> dict | list:
        if resp.status_code >= 400:
            try:
                body = resp.json()
                msg = body.get("message", resp.text)
            except ValueError:
                msg = resp.text
            raise UnderwritingApiError(resp.status_code, msg)
        return resp.json()

    def health(self) -> dict:
        resp = self._client.get("/health")
        data = self._handle_response(resp)
        assert isinstance(data, dict)
        return data

    def run_external_scan(self, domain: str) -> ExternalAttackSurface:
        resp = self._client.post("/v1/scans/external", json={"domain": domain})
        return ExternalAttackSurface.model_validate(self._handle_response(resp))

    def get_external_scan(self, scan_id: UUID) -> ExternalAttackSurface:
        resp = self._client.get(f"/v1/scans/{scan_id}")
        return ExternalAttackSurface.model_validate(self._handle_response(resp))

    def create_assessment(
        self,
        application: UnderwritingApplication,
        scan_id: Optional[UUID] = None,
        external_surface_override: Optional[ExternalAttackSurface] = None,
    ) -> UnderwritingDecision:
        payload: dict = {"application": application.model_dump(mode="json")}
        if scan_id is not None:
            payload["scan_id"] = str(scan_id)
        if external_surface_override is not None:
            payload["external_surface_override"] = external_surface_override.model_dump(
                mode="json"
            )
        resp = self._client.post("/v1/assessments", json=payload)
        return UnderwritingDecision.model_validate(self._handle_response(resp))

    def get_assessment(self, assessment_id: UUID) -> AssessmentRecord:
        resp = self._client.get(f"/v1/assessments/{assessment_id}")
        return AssessmentRecord.model_validate(self._handle_response(resp))

    def list_assessments(
        self,
        domain: Optional[str] = None,
        decision_status: Optional[DecisionStatus] = None,
        limit: Optional[int] = None,
    ) -> list[AssessmentSummary]:
        params: dict[str, str | int] = {}
        if domain:
            params["domain"] = domain
        if decision_status:
            params["decision_status"] = decision_status.value
        if limit is not None:
            params["limit"] = limit
        resp = self._client.get("/v1/assessments", params=params)
        data = self._handle_response(resp)
        assert isinstance(data, list)
        return [AssessmentSummary.model_validate(item) for item in data]

"""실측 실행 버튼의 요청·응답(2026-12-01 사용자 결정: GitHub 워크플로 경유)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class MeasurementDispatch(BaseModel):
    request_id: str
    requested_at: str
    estimated_usd: str
    workflow: str
    ref: str


class MeasurementSettings(BaseModel):
    available: bool
    can_execute: bool
    unavailable_reason: str | None = None
    instance_type: str | None = None
    hourly_usd: str | None = None
    expected_hours: str | None = None
    estimated_usd: str | None = None
    budget_usd: str | None = None
    last_dispatch: MeasurementDispatch | None = None


class MeasurementRequest(BaseModel):
    """확인 화면에 보인 추정 비용을 그대로 돌려보내야 실행한다."""
    model_config = ConfigDict(extra="forbid")

    confirmed_estimate_usd: str = Field(min_length=1, max_length=32)

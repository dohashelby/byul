"""대시보드 요약과 연결 상태."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request

from ..auth import is_evidence_exporter
from ..viewer_projection import viewer_source

from ..models import Meta, Overview
from ..sources.runtime import RuntimeInvalidResponse, RuntimeUnauthorized, RuntimeUnavailable
from ..state import AppState, get_state, partition
from . import runtime as runtime_routes
from .verification import engine_identity, latest_result

router = APIRouter(prefix="/api", tags=["overview"])


def _error(error: Exception) -> dict[str, str]:
    if isinstance(error, RuntimeInvalidResponse):
        return {"code": "RUNTIME_RESPONSE_INVALID", "message": "런타임 조회 응답의 형식을 확인하세요."}
    if isinstance(error, RuntimeUnauthorized):
        return {"code": "RUNTIME_UNAUTHORIZED", "message": "runtime이 조회 토큰을 거부했습니다"}
    return {"code": "RUNTIME_UNREACHABLE", "message": "runtime에 연결하지 못했습니다"}


@router.get("/meta", response_model=Meta)
def meta(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    sources = state.source_infos()
    if not is_evidence_exporter(request):
        sources = [viewer_source(source) if source["name"] in {"runtime", "evidence", "store"} else source
                   for source in sources]
    return {
        "contracts_version": state.contracts.version,
        "example_mode": any(source["mode"] == "example" for source in sources),
        "sources": sources,
        "runtime_connection": state.runtime.ping(),
    }


@router.get("/overview", response_model=Overview)
def overview(request: Request, environment_id: str | None = None, state: AppState = Depends(get_state)) -> dict[str, Any]:
    out: dict[str, Any] = {"requests": None, "status": None, "open_revalidation": None}
    try:
        out["requests"] = runtime_routes.summary(state)
        if not is_evidence_exporter(request):
            out["requests"]["source"] = viewer_source(out["requests"]["source"])
    except (RuntimeUnavailable, RuntimeUnauthorized) as error:
        out["requests_error"] = _error(error)
    try:
        out["status"] = runtime_routes.status(request, state)
    except (RuntimeUnavailable, RuntimeUnauthorized) as error:
        out["status_error"] = _error(error)
    try:
        valid, _ = partition(state.contracts, "revalidation-request", state.runtime.revalidation())
        out["open_revalidation"] = sum(1 for r in valid if r["status"] == "open")
    except (RuntimeUnavailable, RuntimeUnauthorized) as error:
        out["revalidation_error"] = _error(error)
    status = (out["status"] or {}).get("item") or {}
    binding = status.get("update_verification") or {}
    engine = binding.get("engine")
    if environment_id is not None:
        from ..store import InvalidDocId
        try:
            revisions = state.environments.revisions(environment_id)
        except InvalidDocId:
            revisions = []
        engine = engine_identity(revisions[-1].document["target"]["engine"]) if revisions else None
    try:
        report = latest_result(state, engine) if engine is not None else None
    except (OSError, ValueError, RecursionError):
        out["latest_verification"] = None
        out["verification_error"] = {
            "code": "VERIFICATION_SOURCE_UNAVAILABLE",
            "message": "검증 결과 자료원을 읽을 수 없습니다.",
        }
        return out
    out["latest_verification"] = report
    if engine is not None and (report is None or (
        binding.get("engine") == engine and binding.get("state") == "unverified_allowed"
    )):
        out["update_verification_label"] = "업데이트 미검증 판본"
    return out

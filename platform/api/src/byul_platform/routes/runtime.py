"""runtime 조회 결과(요청 내역·사건·상태). 전부 읽기 전용."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from fastapi.responses import Response

from ..auth import is_evidence_exporter
from ..models import (
    LabReportResponse,
    PhaseTimelineResponse,
    RequestDetail,
    RequestList,
    RequestSummary,
    RuntimeEventList,
    RuntimeStatusResponse,
)
from ..sources.runtime import RuntimeNotFound, RuntimeUnauthorized, RuntimeWindowIncomplete, request_row
from ..tetragon_models import TetragonSnapshot, TetragonStatusResponse
from ..gpu_models import GpuSnapshot, GpuStatusResponse
from pydantic import ValidationError
from ..state import AppState, get_state, invalid_one, partition
from .evidence import evidence_for_refs
from ..viewer_projection import (
    viewer_event, viewer_invalid, viewer_lab_report, viewer_request_detail, viewer_source, viewer_status,
    viewer_tetragon_status,
)
from ..coverage_models import RuntimeCheckCoverage
from ..sources.checklist_links import coverage

from .route_audit import router as route_audit_router

router = APIRouter(prefix="/api/runtime", tags=["runtime"])
router.include_router(route_audit_router)


@router.get("/checks", response_model=RuntimeCheckCoverage)
def checks(state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    batch = state.runtime.events()
    valid, _invalid = partition(state.contracts, "runtime-event", batch.candidates)
    return {**coverage(valid), "truncated": batch.truncated, "source_windows": batch.source_windows,
            "source": viewer_source(state.source("runtime")) if request is not None and _summary_view(request, state) else state.source("runtime")}


def _sorted_events(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda e: (e.get("recorded_at") or "", e.get("event_id") or ""), reverse=True)


@router.get("/events", response_model=RuntimeEventList)
def events(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    exporter = _can_read_runtime_evidence(request, state)
    evidence_events = getattr(state.runtime, "evidence_events", None)
    try:
        batch = evidence_events() if exporter and evidence_events else state.runtime.events()
    except (RuntimeUnauthorized, RuntimeNotFound):
        if not exporter or evidence_events is None:
            raise
        exporter = False
        batch = state.runtime.events()
    valid, invalid = partition(state.contracts, "runtime-event", batch.candidates)
    return {"items": _sorted_events(valid if exporter else [viewer_event(row) for row in valid]),
            "invalid": invalid if exporter else [viewer_invalid(row) for row in invalid],
            "source": state.source("runtime") if exporter else viewer_source(state.source("runtime")), "truncated": batch.truncated, "source_windows": batch.source_windows}


@router.get("/requests", response_model=RequestList)
def requests(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    batch = state.runtime.events()
    gateway = [c for c in batch.candidates if not isinstance(c, dict) or c.get("source") in ("gateway", None)]
    valid, invalid = partition(state.contracts, "runtime-event", gateway)
    rows = [request_row(e) for e in _sorted_events(valid) if e["source"] == "gateway"]
    if not is_evidence_exporter(request):
        rows = [{**row, "observation_session_id": None} for row in rows]
        invalid = [viewer_invalid(row) for row in invalid]
    source = state.source("runtime")
    return {"items": rows, "invalid": invalid, "source": source if is_evidence_exporter(request) else viewer_source(source), "truncated": batch.source_windows.get("gateway", {}).get("truncated", batch.truncated)}


def _export_protected(state: AppState) -> bool:
    return bool(state.settings.runtime_base_url or state.settings.protect_evidence_export)


def _can_read_runtime_evidence(request: Request, state: AppState) -> bool:
    return is_evidence_exporter(request) and (
        not _export_protected(state) or state.settings.evidence_export_configured
    )


@router.get("/requests/{request_id}", response_model=RequestDetail)
def request_detail(request_id: str, request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    try:
        exporter = _can_read_runtime_evidence(request, state)
        evidence_detail = getattr(state.runtime, "evidence_detail", None)
        try:
            result = evidence_detail(request_id) if exporter and evidence_detail else state.runtime.request_detail(request_id)
        except (RuntimeUnauthorized, RuntimeNotFound):
            if not exporter or evidence_detail is None:
                raise
            exporter = False
            result = state.runtime.request_detail(request_id)
    except RuntimeWindowIncomplete:
        raise HTTPException(503,detail={"code":"REQUEST_WINDOW_INCOMPLETE","message":"제한된 검색 범위에서 요청을 확인하지 못했습니다.","source_available":True,"request_id":request_id}) from None
    except RuntimeNotFound:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "요청 기록이 없습니다"}) from None
    event, event_invalid = result.event, None
    if event is not None:
        event_invalid = invalid_one(state.contracts, "runtime-event", event)
        if event_invalid:
            event = None
    detail, detail_invalid = result.detail, None
    if detail is not None:
        detail_invalid = invalid_one(state.contracts, "runtime-request-detail", detail)
        if detail_invalid:
            detail = None
    row = request_row(event) if event else None
    if row is not None and not exporter:
        row["observation_session_id"] = None
    return {
        "row": row,
        "event": event if exporter or event is None else viewer_event(event),
        "event_invalid": event_invalid if exporter or event_invalid is None else viewer_invalid(event_invalid),
        "detail": detail if exporter else viewer_request_detail(detail),
        "detail_level": "evidence" if exporter and detail and any(detail["native"].values()) else "summary",
        "detail_invalid": detail_invalid if exporter or detail_invalid is None else viewer_invalid(detail_invalid),
        "evidence": evidence_for_refs(state, {f"req:{request_id}"}) if exporter else [],
        "can_export_evidence": exporter and (
            not _export_protected(state) or state.settings.evidence_export_configured
        ),
        "source": state.source("runtime") if exporter else viewer_source(state.source("runtime")),
    }


@router.get(
    "/requests/{request_id}/evidence",
    response_class=Response,
    responses={200: {"content": {"application/json": {}}, "description": "runtime 증거 JSON 파일(그대로 전달)"}},
)
def request_evidence(request_id: str, request: Request, state: AppState = Depends(get_state)) -> Response:
    """runtime의 요청 증거 JSON을 내려받는다. 내용은 runtime이 만든 그대로다(본문·자격정보 없음)."""
    protected = _export_protected(state)
    if not state.settings.login_enabled:
        raise HTTPException(503, detail={"code": "EVIDENCE_EXPORT_UNAVAILABLE", "message": "증거 내보내기 설정을 확인하세요"})
    if not is_evidence_exporter(request):
        raise HTTPException(403, detail={"code": "EVIDENCE_EXPORT_FORBIDDEN", "message": "증거 내보내기 권한이 필요합니다"})
    if protected and not state.settings.evidence_export_configured:
        raise HTTPException(503, detail={"code": "EVIDENCE_EXPORT_UNAVAILABLE", "message": "증거 내보내기 설정을 확인하세요"})
    try:
        body = state.runtime.request_evidence(request_id)
    except RuntimeWindowIncomplete:
        raise HTTPException(503,detail={"code":"REQUEST_WINDOW_INCOMPLETE","message":"제한된 검색 범위에서 요청 근거를 확인하지 못했습니다.","source_available":True,"request_id":request_id}) from None
    except RuntimeNotFound:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "증거가 없습니다"}) from None
    except RuntimeUnauthorized:
        if not protected:
            raise
        raise HTTPException(502, detail={
            "code": "RUNTIME_EVIDENCE_EXPORT_UNAUTHORIZED", "message": "런타임이 증거 내보내기 자격정보를 거부했습니다",
        }) from None
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="evidence-{request_id}.json"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/summary", response_model=RequestSummary)
def summary(state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    s = state.runtime.summary()
    return {
        "counts": s.counts,
        "total": s.total,
        "corrupt_lines": s.corrupt_lines,
        "generated_at": s.generated_at,
        "counts_lower_bound":s.counts_lower_bound,"history_truncated":s.history_truncated,
        "source": viewer_source(state.source("runtime")) if request is not None and _summary_view(request, state) else state.source("runtime"),
    }


def _summary_view(request: Request, state: AppState) -> bool:
    protected = state.settings.login_enabled or _export_protected(state) or state.runtime.mode != "example"
    return protected and not is_evidence_exporter(request)


@router.get("/status", response_model=RuntimeStatusResponse)
def status(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    doc = state.runtime.status()
    bad = invalid_one(state.contracts, "runtime-status", doc)
    source = state.source("runtime")
    if _summary_view(request, state):
        doc = viewer_status(doc) if not bad else None
        bad = viewer_invalid(bad) if bad else None
        source = viewer_source(source)
    return {"item": None if bad else doc, "invalid": bad, "source": source}


@router.get("/lab-report", response_model=LabReportResponse)
def lab_report(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    doc = state.runtime.lab_report()
    bad = invalid_one(state.contracts, "runtime-lab-report", doc)
    source = state.source("runtime")
    if _summary_view(request, state):
        doc = viewer_lab_report(doc) if not bad else None
        bad = viewer_invalid(bad) if bad else None
        source = viewer_source(source)
    return {"item": None if bad else doc, "invalid": bad, "source": source}


@router.get("/phase-timeline", response_model=PhaseTimelineResponse)
def phase_timeline(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    document = state.runtime.phase_timeline()
    source = state.source("runtime")
    if _summary_view(request, state):
        document = {**document, "scope_ref": None}
        source = viewer_source(source)
    return {**document, "source": source}


@router.get("/tetragon-status", response_model=TetragonStatusResponse)
def tetragon_status(request: Request, state: AppState = Depends(get_state)) -> dict[str, Any]:
    try:
        item = TetragonSnapshot.model_validate(state.runtime.tetragon_status())
    except ValidationError:
        item = TetragonSnapshot(schema_version="runtime-tetragon-state/1.0", state="error", fresh=False,
                                error="Tetragon 상태 자료의 형식을 확인할 수 없습니다")
    source = state.source("runtime")
    if _summary_view(request, state):
        return {"item": viewer_tetragon_status(item.model_dump()), "source": viewer_source(source)}
    return {"item": item, "source": source}


@router.get("/gpu-status", response_model=GpuStatusResponse)
def gpu_status(state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    reader = getattr(state.runtime, "gpu_status", None)
    try:
        item = GpuSnapshot.model_validate(reader() if reader else {"state": "not_configured"})
    except ValidationError:
        item = GpuSnapshot(state="error", reason="INVALID_SNAPSHOT")
    return {"item": item, "source": viewer_source(state.source("runtime")) if request is not None and _summary_view(request, state) else state.source("runtime")}

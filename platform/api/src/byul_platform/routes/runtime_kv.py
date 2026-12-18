"""Cross-account KV reuse for authorized observers, scoped to one Gateway window."""

from collections import Counter
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AwareDatetime, BaseModel, Field, StrictBool, ValidationError

from ..auth import is_evidence_exporter
from ..sources.runtime import LiveRuntimeSource, RuntimeInvalidResponse
from ..sources.runtime_details import KV_REASONS
from .runtime_access import department_names
from ..state import AppState, get_state

router = APIRouter(prefix="/api/runtime", tags=["runtime"])
Identity = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]
Count = Annotated[int, Field(strict=True, ge=0, lt=16384)]


class KvProducer(BaseModel):
    department: str | None
    blocks: Count


class _Group(BaseModel):
    group_id: Identity | None
    blocks: Count


class _Observation(BaseModel):
    request_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    recorded_at: AwareDatetime
    principal_id: Identity
    cache_isolation_applied: StrictBool | None
    same_principal_blocks: Count | None
    cross_principal_blocks: Count | None
    source_unknown_blocks: Count | None
    reason: str | None


class _GatewayItem(_Observation):
    group_id: Identity | None
    producers: list[_Group]


class KvReuseItem(_Observation):
    department: str | None
    producers: list[KvProducer]


class _Window(BaseModel):
    since: AwareDatetime
    until: AwareDatetime
    truncated: StrictBool
    incomplete: StrictBool


class _GatewayWindow(_Window):
    items: list[_GatewayItem] = Field(max_length=2048)


class KvReuseWindow(_Window):
    items: list[KvReuseItem] = Field(max_length=2048)


def project(data: dict, minutes: int, departments: dict[str, str]) -> KvReuseWindow:
    try:
        window = _GatewayWindow.model_validate(data)
    except ValidationError:
        raise RuntimeInvalidResponse("invalid KV window") from None
    if (window.until - window.since != timedelta(minutes=minutes)
            or len({row.request_id for row in window.items}) != len(window.items)):
        raise RuntimeInvalidResponse("inconsistent KV window")
    items = []
    incomplete = window.incomplete
    for row in window.items:
        counts = (row.same_principal_blocks, row.cross_principal_blocks, row.source_unknown_blocks)
        if (not window.since <= row.recorded_at <= window.until
                or row.reason is not None and row.reason not in KV_REASONS):
            raise RuntimeInvalidResponse("invalid KV observation")
        if None in counts:
            if any(n is not None for n in counts) or row.producers or not row.reason:
                raise RuntimeInvalidResponse("partial KV counts")
            incomplete = True
        elif (sum(counts) >= 16384 or sum(p.blocks for p in row.producers) != row.cross_principal_blocks
              or any(not p.blocks for p in row.producers)
              or row.reason != ("producer_unverified" if row.source_unknown_blocks else None)):
            raise RuntimeInvalidResponse("inconsistent KV counts")
        if row.source_unknown_blocks or row.cache_isolation_applied is None:
            incomplete = True
        groups = Counter()
        for source in row.producers:
            groups[departments.get(source.group_id)] += source.blocks
        items.append(KvReuseItem(
            **row.model_dump(exclude={"group_id", "producers"}),
            department=departments.get(row.group_id),
            producers=[KvProducer(department=name, blocks=n) for name, n in groups.items()],
        ))
    return KvReuseWindow(since=window.since, until=window.until, items=items,
                         truncated=window.truncated, incomplete=incomplete)


@router.get("/kv-reuse", response_model=KvReuseWindow)
def kv_reuse(request: Request, response: Response, state: Annotated[AppState, Depends(get_state)],
             minutes: Literal["30", "60"] = "30") -> KvReuseWindow:
    response.headers["Cache-Control"] = "no-store"
    if not state.settings.login_enabled or not is_evidence_exporter(request):
        raise HTTPException(403, "증거 조회 권한이 필요합니다.")
    if any(k != "minutes" or len(request.query_params.getlist(k)) != 1 for k in request.query_params):
        raise HTTPException(400, "조회 기간을 확인하세요.")
    if not isinstance(state.runtime, LiveRuntimeSource):
        raise HTTPException(404, "연결된 Gateway가 없습니다.")
    client = state.runtime._evidence_client
    if not state.settings.evidence_export_configured or client is None:
        raise HTTPException(503, "Gateway 증거 조회 자격이 설정되지 않았습니다.")
    data = client.get("/api/kv-reuse/evidence", {"minutes": minutes})
    return project(data, int(minutes), department_names(state.settings))

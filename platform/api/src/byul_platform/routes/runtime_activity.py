"""Evidence-role view of bounded per-account request activity."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from ..auth import is_evidence_exporter
from ..sources.runtime import LiveRuntimeSource, RuntimeInvalidResponse
from ..state import AppState, get_state


router = APIRouter(prefix="/api/runtime", tags=["runtime"])


class ActivityBucket(BaseModel):
    minute: AwareDatetime
    principal_id: str | None = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    group_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    requests: int = Field(ge=1, le=4096)
    allowed: int = Field(ge=0, le=4096)
    denied: int = Field(ge=0, le=4096)
    token_samples: int = Field(ge=0, le=4096)
    prompt_tokens: int = Field(ge=0, le=2**43)
    completion_tokens: int = Field(ge=0, le=2**43)


class AccountActivity(BaseModel):
    start_at: AwareDatetime
    end_at: AwareDatetime
    truncated: bool
    buckets: list[ActivityBucket] = Field(max_length=4096)


@router.get("/account-activity", response_model=AccountActivity)
def activity(request: Request, response: Response, state: Annotated[AppState, Depends(get_state)],
             minutes: Literal["30", "60"] = "60") -> AccountActivity:
    if not is_evidence_exporter(request):
        raise HTTPException(403, "계정별 기록은 증거 반출 역할에서 조회할 수 있습니다.")
    if not isinstance(state.runtime, LiveRuntimeSource):
        raise HTTPException(404, "연결된 Gateway 계정 기록이 없습니다.")
    evidence_client = state.runtime._evidence_client
    if not state.settings.evidence_export_configured or evidence_client is None:
        raise HTTPException(503, "Gateway의 증거 조회 자격이 설정되지 않았습니다.")
    data = evidence_client.get("/api/usage/evidence", {"minutes": minutes})
    try:
        result = AccountActivity.model_validate(data)
    except ValidationError:
        raise RuntimeInvalidResponse("invalid account activity") from None
    seen = {(row.minute, row.principal_id, row.group_id) for row in result.buckets}
    if (len(seen) != len(result.buckets) or sum(row.requests for row in result.buckets) > 4096
            or any(row.group_id and not row.principal_id for row in result.buckets)
            or result.start_at >= result.end_at
            or any(row.allowed + row.denied > row.requests or row.token_samples > row.allowed for row in result.buckets)):
        raise RuntimeInvalidResponse("inconsistent account activity")
    response.headers["Cache-Control"] = "no-store"
    return result

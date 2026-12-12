from fastapi import APIRouter, Depends, Query, Request
from ..auth import is_evidence_exporter
from ..viewer_projection import viewer_source
from ..route_audit_models import RouteAuditResponse
from ..sources.route_audit import read_route_audit
from ..state import AppState, get_state

router = APIRouter(tags=["runtime audit"])


@router.get("/route-audit", response_model=RouteAuditResponse)
def route_audit(request: Request, limit: int = Query(100, ge=1, le=200), state: AppState = Depends(get_state)) -> dict:
    status, item = read_route_audit(state.settings, limit=limit)
    source = state.source("runtime")
    if not is_evidence_exporter(request):
        source = viewer_source(source)
        if item is not None:
            item = {**item, "items": [], "window": {**item["window"], "returned": 0}}
    return {"state": status, "item": item, "source": source}

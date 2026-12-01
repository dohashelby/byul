"""실측 실행 버튼: 추정 비용 조회와, 확인 뒤 AWS 실측 워크플로 실행."""

from fastapi import APIRouter, Depends, HTTPException, Request

from ..measurement_models import MeasurementDispatch, MeasurementRequest, MeasurementSettings
from ..sources.measurement import MeasurementError
from ..state import AppState, get_state
from .update_execution import _actor, _can_execute

router = APIRouter(prefix="/api/update/measurement", tags=["update measurement"])


@router.get("", response_model=MeasurementSettings)
def measurement_settings(request: Request, state: AppState = Depends(get_state)):
    return state.measurement.settings_view(_can_execute(request, state))


@router.post("", status_code=202, response_model=MeasurementDispatch)
def measure(body: MeasurementRequest, request: Request, state: AppState = Depends(get_state)):
    _actor(request, state)
    try:
        return state.measurement.dispatch(body.confirmed_estimate_usd)
    except MeasurementError as error:
        raise HTTPException(error.status, detail={"code": error.code, "message": error.message}) from None

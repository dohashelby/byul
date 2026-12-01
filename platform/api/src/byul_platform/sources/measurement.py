"""실측 실행 버튼: 비용 확인 뒤 AWS 실측 워크플로(`campaign-measure.yml`)를 실행한다.

플랫폼은 AWS를 직접 부르지 않는다(2026-12-01 사용자 결정). GitHub
`workflow_dispatch`만 보내고, 워크플로가 같은 규칙으로 추정 비용을 다시
계산해 확인값과 다르면 AWS에 손대기 전에 멈춘다. 추정은 시간당 단가 × 예상
시간이며 실제 청구액이 아니다.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import ROUND_UP, Decimal, InvalidOperation
import re
import threading
from uuid import uuid4

import httpx

from ..config import Settings
from ..measurement_models import MeasurementDispatch, MeasurementSettings

_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_WORKFLOW = re.compile(r"^[A-Za-z0-9_.-]+\.ya?ml$")
_REF = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
# 같은 요청이 두 번 눌려 인스턴스를 두 번 켜지 않게 한다. 워크플로도 동시 실행을 막는다.
COOLDOWN = timedelta(minutes=15)


class MeasurementError(Exception):
    def __init__(self, code: str, message: str, status: int = 422):
        self.code, self.message, self.status = code, message, status
        super().__init__(message)


def _usd(value: str | None) -> Decimal | None:
    try:
        amount = Decimal(value) if value is not None else None
    except InvalidOperation:
        return None
    return amount if amount is not None and amount.is_finite() and amount > 0 else None


def estimate(hourly: str | None, hours: str | None) -> Decimal | None:
    """워크플로와 같은 규칙: 시간당 단가 × 예상 시간, 센트 단위 올림."""
    price, duration = _usd(hourly), _usd(hours)
    if price is None or duration is None:
        return None
    return (price * duration).quantize(Decimal("0.01"), rounding=ROUND_UP)


class MeasurementService:
    def __init__(self, settings: Settings, *, transport: httpx.BaseTransport | None = None, clock=None):
        self.settings = settings
        self.transport = transport
        self.clock = clock or (lambda: datetime.now(UTC))
        self.last: MeasurementDispatch | None = None
        self._lock = threading.Lock()

    def _estimate(self) -> tuple[Decimal | None, str | None]:
        s = self.settings
        if not (s.measure_repository and _REPOSITORY.fullmatch(s.measure_repository)
                and _WORKFLOW.fullmatch(s.measure_workflow) and _REF.fullmatch(s.measure_ref)):
            return None, "실측 워크플로 저장소·파일·브랜치가 설정되지 않았습니다(BYUL_MEASURE_REPOSITORY)"
        if not s.measure_token:
            return None, "워크플로 실행 토큰이 설정되지 않았습니다(BYUL_MEASURE_GITHUB_TOKEN)"
        cost, budget = estimate(s.measure_hourly_usd, s.measure_expected_hours), _usd(s.measure_budget_usd)
        if cost is None or budget is None:
            return None, "시간당 단가·예상 시간·예산이 설정되지 않았습니다(BYUL_MEASURE_HOURLY_USD 등)"
        if cost > budget:
            return None, f"추정 비용 ${cost}가 예산 ${budget}을 넘습니다"
        return cost, None

    def settings_view(self, can_execute: bool) -> MeasurementSettings:
        s = self.settings
        cost, reason = self._estimate()
        return MeasurementSettings(
            available=reason is None, can_execute=can_execute, unavailable_reason=reason,
            instance_type=s.measure_instance_type, hourly_usd=s.measure_hourly_usd,
            expected_hours=s.measure_expected_hours, estimated_usd=str(cost) if cost is not None else None,
            budget_usd=s.measure_budget_usd, last_dispatch=self.last)

    def dispatch(self, confirmed: str) -> MeasurementDispatch:
        cost, reason = self._estimate()
        if reason is not None:
            raise MeasurementError("MEASUREMENT_UNAVAILABLE", reason, 409)
        if confirmed.strip() != str(cost):
            raise MeasurementError("MEASUREMENT_ESTIMATE_NOT_CONFIRMED",
                                   f"확인한 비용이 현재 추정 비용 ${cost}와 다릅니다. 다시 확인하세요", 409)
        with self._lock:
            now = self.clock()
            if self.last is not None and now - datetime.fromisoformat(self.last.requested_at) < COOLDOWN:
                raise MeasurementError("MEASUREMENT_RECENTLY_REQUESTED",
                                       "방금 실측을 요청했습니다. GitHub Actions에서 진행 상황을 확인하세요", 409)
            s = self.settings
            request_id = "MEAS-" + uuid4().hex
            url = f"https://api.github.com/repos/{s.measure_repository}/actions/workflows/{s.measure_workflow}/dispatches"
            body = {"ref": s.measure_ref, "inputs": {"confirmed_estimate_usd": str(cost), "request_id": request_id}}
            headers = {"Authorization": f"Bearer {s.measure_token}", "Accept": "application/vnd.github+json",
                       "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "byul-platform"}
            try:
                with httpx.Client(transport=self.transport, timeout=15) as client:
                    response = client.post(url, json=body, headers=headers)
            except httpx.HTTPError:
                raise MeasurementError("MEASUREMENT_DISPATCH_UNAVAILABLE", "GitHub에 연결하지 못했습니다", 502) from None
            if response.status_code not in (200, 204):
                raise MeasurementError("MEASUREMENT_DISPATCH_REJECTED",
                                       f"GitHub가 워크플로 실행을 거부했습니다(HTTP {response.status_code})", 502)
            self.last = MeasurementDispatch(request_id=request_id, requested_at=now.isoformat(), estimated_usd=str(cost),
                                            workflow=s.measure_workflow, ref=s.measure_ref)
            return self.last

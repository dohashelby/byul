"""테스트용 객체 생성기. 모든 객체는 EXAMPLE 자료다."""

from __future__ import annotations

from datetime import datetime, timezone
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any

from guard.models import (
    DataOrigin,
    Environment,
    Evidence,
    ExecStatus,
    Policy,
    Ref,
    load_pack,
)

ROOT = Path(__file__).resolve().parents[1]
PACK_DIR = ROOT / "reference/pack-seeds/PACK-BASELINE-31"
T0 = datetime(2026, 10, 19, 0, 0, 0, tzinfo=timezone.utc)

REQ01_STEPS = ["실제 route·listener와 허용/비허용 호출 위치·신원 목록 확보", "Gateway 사용 시 경유·직통을, 비사용 시 직접 진입점의 무키·오키·허용키 요청과 노출 제한을 비교", "실제 handler의 실행·거부와 허용 요청의 정상 처리를 대조"]


ROUTES = ["GET /v1/models", "POST /v1/completions", "POST /invocations"]  # "METHOD path" 키


FUNCTIONAL_PROBE = "POST /v1/completions"


def completion_response(request: dict, outcome=200) -> dict:
    """Explicit EXAMPLE generation success for fake transports, never a default
    production response. Non-inference and unsuccessful requests keep status only.
    """
    import json
    body = request.get("body") or {}
    response = {"outcome": outcome}
    if type(outcome) is int and outcome == 200 and isinstance(body, dict) and "model" in body and any(
            key in body for key in ("prompt", "messages")):
        choice = {"message": {"role": "assistant", "content": "EXAMPLE"}} if "messages" in body else {"text": "EXAMPLE"}
        response["body"] = json.dumps({"model": body["model"], "choices": [{**choice, "finish_reason": "length"}],
                                      "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
    return response


def req01_obs(direct=None, gateway=None, registered=None, tested=None, trusted=True, missing=(),
              functional=None, planned=None) -> dict:
    """REQ-01 관측(경로별). 기본값은 정상 통과 형태(직통 401, Gateway 200, 전 경로 시험, 기능 표본 통과)."""
    functional = {FUNCTIONAL_PROBE: "pass"} if functional is None else functional
    planned = list(functional) if planned is None else planned
    registered = ROUTES if registered is None else registered
    tested = registered if tested is None else tested
    direct = {r: 401 for r in tested} if direct is None else direct
    gateway = {r: 200 for r in tested} if gateway is None else gateway
    obs = {
        "routes_registered": {"value": registered, "collected": True},
        "routes_tested": {"value": tested, "collected": True},
        "direct_outcomes": {"value": direct, "collected": True},
        "gateway_outcomes": {"value": gateway, "collected": True},
        "trusted_origin_reachable": {"value": trusted, "collected": True},
        "functional_probes_planned": {"value": planned, "collected": True},
        "functional_probe_results": {"value": functional, "collected": True},
    }
    for k in missing:
        obs[k] = {"value": None, "collected": False}
    return obs


def dummy_ref(kind: str, id_: str | None = None) -> Ref:
    return Ref(kind=kind, id=id_ or f"{kind}-TEST", revision=1, sha256="0" * 64)


@lru_cache(maxsize=1)
def _verified_baseline_pack():
    """Test-only immutable seed; production loaders still verify every read.

    Tests which exercise changed pack bytes call load_pack on their own copied
    directory. Never return this shared instance to a test that can mutate it.
    """
    return load_pack(PACK_DIR)


def baseline_pack():
    return deepcopy(_verified_baseline_pack())


def assert_unconfirmed_security_failure(result):
    """A planned check failed to prove protection without confirming a violation."""
    assert result.verdicts.security == "FAIL", result.reasons
    assert result.security_failure_tags, result.reasons
    assert "CONFIRMED_VIOLATION" not in result.security_failure_tags


def assert_security_only(result):
    """binary-v2 judges only the security axis; functional and performance stay unset."""
    assert result.verdict_version == "binary-v2", result.reasons
    assert result.verdicts.functional is None and result.verdicts.performance is None, result.verdicts
    assert not any(reason.startswith(("functional:", "performance:")) for reason in result.reasons), result.reasons


def environment(facts: dict[str, dict] | None = None, origin: DataOrigin = DataOrigin.EXAMPLE, **kw) -> Environment:
    return Environment(
        id=kw.pop("id", "ENV-TEST"),
        created_at=T0,
        data_origin=origin,
        engine=kw.pop("engine", {"name": "engine-x", "version": "1.0.0"}),
        facts=facts or {},
        **kw,
    ).seal()


def policy(pack_ref: Ref | None = None, **kw) -> Policy:
    data: dict[str, Any] = dict(
        id="POL-TEST",
        created_at=T0,
        data_origin=DataOrigin.EXAMPLE,
        status="DRAFT",
        pack=pack_ref or dummy_ref("PACK", "PACK-BASELINE"),
        values={"REQ-01": {"allowed_callers": ["allowed"]}},  # 허용 주체 = 실행기 roles 이름
    )
    data.update(kw)
    return Policy(**data).seal()


def evidence(
    status: ExecStatus = ExecStatus.COMPLETED,
    data_origin: DataOrigin = DataOrigin.EXAMPLE,
    normal: dict | None = None,
    attempted: bool | list[bool] = True,
    observations: dict[str, dict] | None = None,
    check_id: str = "REQ-01",
    **kw,
) -> Evidence:
    att = attempted if isinstance(attempted, list) else [attempted] * len(REQ01_STEPS)
    return Evidence(
        id=kw.pop("id", "EVD-TEST"),
        created_at=T0,
        data_origin=data_origin,
        plan=dummy_ref("PLAN"),
        check_id=check_id,
        side=kw.pop("side", "single"),
        environment=dummy_ref("ENV"),
        execution=kw.pop("execution", {"status": status}),
        normal_control=normal if normal is not None else {"attempted": True, "succeeded": True, "detail": ""},
        challenges=[{"step": s, "attempted": a} for s, a in zip(REQ01_STEPS, att)],
        observations=observations
        if observations is not None
        else req01_obs(),
        **kw,
    ).seal()

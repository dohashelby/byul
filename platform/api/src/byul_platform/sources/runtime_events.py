"""Gateway 요청과 관측 사건을 플랫폼 이벤트로 변환한다."""
from __future__ import annotations

import re
from typing import Any

from ..contracts import canonical_sha256
from .identity_scope import observation_scope_ref
from .checklist_links import checks_for_record, evidence_refs


EVENT_SCHEMA = "byul-runtime-event/0.2"
STATUS_SCHEMA = "byul-runtime-status/0.2"
REVALIDATION_SCHEMA = "byul-revalidation-request/0.2"
LAB_SCHEMA = "byul-runtime-lab-report/0.1"
DETAIL_SCHEMA = "byul-runtime-request-detail/0.1"

_LOCAL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PHASES = {"loading", "compiling", "inferring", "maintenance", "unknown"}
_CACHE_ISOLATION_MODES = {"off", "per_principal"}

# contracts README "runtime data_origin → 등급"
_MEASURED = {"real", "external_backend", "kubernetes_api", "local_file"}
_DECLARED = {"declared"}
_EXAMPLE = {"mock", "synthetic", "actual_test", "fake_backend_test"}
# --- 등급·참조 --------------------------------------------------------------


def grade(origin: object) -> str:
    """runtime data_origin → 계약 등급. 모르는 값은 공식 근거가 될 수 없으므로 EXAMPLE로 둔다."""
    if origin in _MEASURED:
        return "MEASURED"
    if origin in _DECLARED:
        return "DECLARED"
    if origin in _EXAMPLE:
        return "EXAMPLE"
    return "EXAMPLE"


def _local_id(value: object) -> str | None:
    return value if isinstance(value, str) and _LOCAL_ID.fullmatch(value) else None


def _policy_ref(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    pid, version, sha = value.get("policy_id"), value.get("policy_version"), value.get("sha256")
    if isinstance(pid, str) and isinstance(version, str) and isinstance(sha, str) and _HEX64.fullmatch(sha):
        return {"policy_id": pid, "policy_version": version, "sha256": sha}
    return None


def _str_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _cache_isolation_status(value: object) -> dict[str, Any]:
    unknown = {"mode": None, "ready": False, "unavailable_reason_code": None}
    if not isinstance(value, dict) or not {"mode", "ready", "unavailable_reason_code"} <= value.keys():
        return unknown
    mode = value.get("mode")
    ready = value.get("ready")
    reason = value.get("unavailable_reason_code")
    if mode is None:
        return unknown
    if mode not in _CACHE_ISOLATION_MODES or not isinstance(ready, bool):
        return unknown
    if reason is not None and not isinstance(reason, str):
        return unknown
    return {"mode": mode, "ready": ready, "unavailable_reason_code": reason}


def _cache_isolation_request(value: object) -> dict[str, Any]:
    unknown = {"mode": None, "applied": None}
    if not isinstance(value, dict) or not {"mode", "applied"} <= value.keys():
        return unknown
    mode = value.get("mode")
    applied = value.get("applied")
    if mode is not None and mode not in _CACHE_ISOLATION_MODES:
        return unknown
    if not isinstance(applied, bool):
        return unknown
    return {"mode": mode, "applied": applied}


# --- Gateway 판정 → runtime-event ----------------------------------------------


def gateway_outcome(record: dict[str, Any]) -> str:
    """contracts README 'runtime Gateway 판정 → outcome' 표."""
    if record.get("phase") != "final":
        return "unknown"
    decision = record.get("decision") if isinstance(record.get("decision"), dict) else {}
    delivery = record.get("delivery") if isinstance(record.get("delivery"), dict) else {}
    result = decision.get("result")
    if result == "ALLOWED":
        return "allowed"
    if result == "DENIED":
        return "denied" if delivery.get("attempted") is False else "error"
    if result == "INVALID":
        return "invalid"
    if result == "ENGINE_REJECTED":
        return "engine_rejected"
    if result == "ERROR":
        return "error"
    return "unknown"


def pick_gateway_record(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    """요청 하나의 기록 중 final이 있으면 마지막 final, 없으면 마지막 started."""
    finals = [r for r in records if isinstance(r, dict) and r.get("phase") == "final"]
    if finals:
        return finals[-1]
    started = [r for r in records if isinstance(r, dict) and r.get("phase") == "started"]
    return started[-1] if started else None


def record_from_request_summary(view: dict[str, Any]) -> dict[str, Any]:
    """Translate the viewer-safe Gateway projection to the platform contract."""
    return {
        **{key: view.get(key) for key in ("request_id", "recorded_at", "environment", "run_id",
                                         "observation_session_id", "backend_kind", "data_origin", "stream", "http_start_status",
                                         "final_outcome", "backend_cancel")},
        "phase": "started" if view.get("result") == "INCOMPLETE" else "final",
        "decision": {key: view.get(key) for key in ("result", "reason_code", "rule_id", "http_status", "engine_http_status", "source")},
        "request": {key: view.get(key) for key in ("model", "max_tokens", "cache_isolation")},
        "policy": {"profile": view.get("policy_profile")},
        "delivery": _d(view.get("delivery")),
    }


def gateway_event(record: dict[str, Any]) -> dict[str, Any]:
    decision = record.get("decision") if isinstance(record.get("decision"), dict) else {}
    target = record.get("target") if isinstance(record.get("target"), dict) else {}
    outcome = gateway_outcome(record)
    request_id = record.get("request_id")
    rule_ref = _str_or_none(decision.get("rule_id"))
    if rule_ref is None and outcome not in ("allowed", "unknown"):
        rule_ref = _str_or_none(decision.get("reason_code"))
    origin = record.get("data_origin")
    return {
        "schema_version": EVENT_SCHEMA,
        "event_id": f"req:{request_id}",
        "occurred_at": record.get("recorded_at"),
        "recorded_at": record.get("recorded_at"),
        "source": "gateway",
        "category": "request",
        "outcome": outcome,
        "enforcer": "gateway",
        "rule_ref": rule_ref,
        "phase": None,
        "target_ref": _local_id(record.get("target_id")),
        "target_instance_id": _str_or_none(target.get("instance_id")),
        "policy_ref": _policy_ref(record.get("policy")),
        "scope": {
            "environment": _str_or_none(record.get("environment")),
            "run_id": _str_or_none(record.get("run_id")),
            "observation_session_id": _str_or_none(record.get("observation_session_id")),
            "request_id": request_id if isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id) else None,
        },
        "related_checks": checks_for_record(record, "gateway"),
        "data_origin": grade(origin),
        "origin_detail": _str_or_none(origin),
        "evidence_refs": evidence_refs(record),
        "observation": None,
        "native": {"schema_version": _str_or_none(record.get("schema_version")), "record": record},
    }


def gateway_summary_event(view: dict[str, Any]) -> dict[str, Any]:
    event = gateway_event(record_from_request_summary(view))
    event["target_ref"] = _local_id(view.get("target_id"))
    return event


# --- 관측 → runtime-event ---------------------------------------------------------

_TETRAGON_OBSERVED = {"allowed_in_phase", "exception"}
_TETRAGON_DETECTED = {"outside_allowlist", "suspect_binary", "exec_from_cache"}
_TETRAGON_UNKNOWN = {"phase_unknown", "phase_signal_unverified"}


def observation_outcome(record: dict[str, Any]) -> str:
    """contracts README 'runtime 관측 → outcome' 표. 표에 없는 경우는 unknown(미확인)."""
    source = record.get("source")
    if source == "engine_health":
        return "error" if record.get("health_state")=="unavailable" else "observed" if record.get("health_state")=="healthy" else "unknown"
    if source == "management_listener":
        return record.get("verdict") if record.get("verdict") in {"allowed", "denied"} else "unknown"
    if source == "hubble":
        return "observed"  # dropped 포함. Hubble은 거부 확인이 아니다.
    if source == "tetragon":
        if _action_mode(record) == "enforce":
            return "enforce_attempted"
        if record.get("kind") == "file_access":
            if record.get("rule_id") == "TG-CODE-01":
                verdict = record.get("code_load_verdict")
                return verdict if verdict in {"detected", "observed"} and _action_mode(record) == "monitor" else "unknown"
            if _action_mode(record) != "monitor":
                return "unknown"
            rule_id = record.get("rule_id")
            if rule_id in {"TG-ASSET-01", "TG-ASSET-02", "TG-SECRET-01"}:
                return "detected"
            if rule_id == "TG-CACHE-01":
                generation = record.get("cache_generation")
                if generation == "current":
                    return "observed"
                if generation in {"other", "outside"}:
                    return "detected"
            return "unknown"
        verdict = record.get("exec_verdict")
        if verdict in _TETRAGON_OBSERVED:
            return "observed"
        if verdict in _TETRAGON_UNKNOWN:
            return "unknown"
        if verdict in _TETRAGON_DETECTED and _action_mode(record) == "monitor":
            return "detected"
    return "unknown"


def _action_mode(record: dict[str, Any]) -> str | None:
    """runtime 화면과 같은 규칙: action_mode가 없으면 원본 action 값으로 판단한다."""
    mode = record.get("action_mode")
    if mode in ("monitor", "enforce"):
        return mode
    raw = str(record.get("action_raw") or record.get("action") or "").upper()
    if raw == "KPROBE_ACTION_OVERRIDE":
        return "enforce"
    if raw in ("KPROBE_ACTION_POST", "OBSERVED"):
        return "monitor"
    return "unknown" if raw else None


def _observation_category(record: dict[str, Any]) -> str:
    if record.get("source") == "engine_health":
        return "process"
    if record.get("source") == "management_listener":
        return "request"
    if record.get("source") == "hubble":
        return "network"
    kind = str(record.get("kind") or "")
    return "process" if kind.startswith("process_") or "exec" in kind else "file"


def _phases(record: dict[str, Any]) -> list[str]:
    phase = record.get("phase")
    if isinstance(phase, list):
        return [p for p in phase if isinstance(p, str)]
    return [phase] if isinstance(phase, str) else []


def _pod_parts(value: Any) -> tuple[str | None, str | None]:
    if isinstance(value, dict):
        return _str_or_none(value.get("namespace")), _str_or_none(value.get("pod"))
    return None, _str_or_none(value)


def observation_detail(record: dict[str, Any]) -> dict[str, Any]:
    """runtime-event.observation: 화면 표에 쓰는 관측 값(native.record에서 옮김)."""
    src = record.get("src") if isinstance(record.get("src"), dict) else {}
    dst = record.get("dst") if isinstance(record.get("dst"), dict) else {}
    pod_ns, pod_name = _pod_parts(record.get("pod"))
    port = dst.get("port", record.get("dst_port"))
    allowed = record.get("allowed_binary")
    return {
        "kind": str(record.get("kind") or ""),
        "scope_ref": observation_scope_ref(record),
        "verdict": _str_or_none(record.get("verdict")),
        "reason": (_str_or_none(record.get("reason_code")) if record.get("reason_code") in ("POLICY_DENIED", "OTHER")
                   else _str_or_none(record.get("reason")) or _str_or_none(record.get("drop_reason"))),
        "direction": _str_or_none(record.get("traffic_direction")),
        "src_namespace": _str_or_none(src.get("namespace")),
        "src_pod": _str_or_none(src.get("pod")) or _str_or_none(record.get("src_pod")),
        "dst_namespace": _str_or_none(dst.get("namespace")),
        "dst_pod": _str_or_none(dst.get("pod")),
        "dst_ip": _str_or_none(dst.get("ip")) or _str_or_none(record.get("dst_ip")),
        "dst_port": port if isinstance(port, int) and not isinstance(port, bool) else None,
        "protocol": _str_or_none(dst.get("protocol")) or _str_or_none(record.get("protocol")),
        "binary": _str_or_none(record.get("binary")),
        "path": _str_or_none(record.get("path")),
        "access": _str_or_none(record.get("access")),
        "pod_namespace": pod_ns,
        "pod_name": pod_name,
        "pod_attribution": _str_or_none(record.get("pod_attribution")),
        "process_attribution": _str_or_none(record.get("process_attribution")),
        "rule_id": _str_or_none(record.get("rule_id")),
        "action_raw": _str_or_none(record.get("action_raw")) or _str_or_none(record.get("action")),
        "action_mode": _action_mode(record) if record.get("source") == "tetragon" else None,
        "phases": _phases(record),
        "exec_verdict": _str_or_none(record.get("exec_verdict")),
        "exception_id": _str_or_none(record.get("exception_id")),
        "cache_generation": _str_or_none(record.get("cache_generation")),
        "allowed_binary": allowed if isinstance(allowed, bool) else None,
    }


def observation_event(record: dict[str, Any], *, engine_scope=None) -> dict[str, Any]:
    source = record.get("source")
    event_key = record.get("event_key")
    if isinstance(event_key, str) and _HEX64.fullmatch(event_key):
        event_id = f"feed:{event_key}"
    else:
        event_id = f"sha:{canonical_sha256(record)}"
    rule_refs = record.get("rule_refs")
    rule_ref = None
    if source == "tetragon":
        if isinstance(rule_refs, list) and rule_refs and isinstance(rule_refs[0], str):
            rule_ref = rule_refs[0]
        else:
            rule_ref = _str_or_none(record.get("rule_id")) or _str_or_none(record.get("policy"))
    phases = _phases(record)
    # 사건의 단계는 하나일 때만 둔다. 여러 단계가 겹치면 null(목록은 observation.phases).
    phase = phases[0] if len(phases) == 1 and phases[0] in _PHASES else None
    origin = record.get("data_origin")
    return {
        "schema_version": EVENT_SCHEMA,
        "event_id": event_id,
        "occurred_at": record.get("observed_at"),
        # 관측 기록에는 따로 기록 시각이 없다. 관측 시각을 쓰고, 없으면 검증에서 형식 오류로 드러난다.
        "recorded_at": record.get("observed_at"),
        "source": source,
        "category": _observation_category(record),
        "outcome": observation_outcome(record),
        "enforcer": source if source in {"tetragon", "management_listener"} else None,
        "rule_ref": rule_ref,
        "phase": phase,
        "target_ref": _local_id(record.get("target_ref") if source == "management_listener" else record.get("target_id")),
        "target_instance_id": _str_or_none(record.get("target_instance_id")) if source=="engine_health" else None,
        "policy_ref": _policy_ref(record.get("policy")) if source=="engine_health" else None,
        "scope": {
            "environment": _str_or_none(record.get("environment")),
            "run_id": _str_or_none(record.get("run_id")),
            "observation_session_id": _str_or_none(record.get("observation_session_id")) if source=="engine_health" else None,
            "request_id": None,
        },
        "related_checks": checks_for_record(record, str(source), engine_scope=engine_scope),
        "data_origin": grade(origin),
        "origin_detail": _str_or_none(origin),
        "evidence_refs": evidence_refs(record),
        "observation": observation_detail(record),
        "native": {"schema_version": _str_or_none(record.get("schema_version") or record.get("schema")), "record": record},
    }


# --- 요청 표 한 행 ----------------------------------------------------------------


def request_row(event: dict[str, Any]) -> dict[str, Any]:
    """계약 runtime-event(source=gateway)의 native.record에서 표에 쓸 값을 꺼낸다."""
    record = event.get("native", {}).get("record", {})
    decision = record.get("decision") if isinstance(record.get("decision"), dict) else {}
    request = record.get("request") if isinstance(record.get("request"), dict) else {}
    delivery = record.get("delivery") if isinstance(record.get("delivery"), dict) else {}
    scope = event.get("scope", {})

    def _int(v: object) -> int | None:
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    def _bool(v: object) -> bool | None:
        return v if isinstance(v, bool) else None

    return {
        "event_id": event["event_id"],
        "request_id": scope.get("request_id") or event["event_id"].removeprefix("req:"),
        "recorded_at": event.get("recorded_at"),
        "outcome": event["outcome"],
        "decision_result": _str_or_none(decision.get("result")),
        "model": _str_or_none(request.get("model")),
        "max_tokens": _int(request.get("max_tokens")),
        "reason_code": _str_or_none(decision.get("reason_code")),
        "rule_id": _str_or_none(decision.get("rule_id")),
        "http_status": _int(decision.get("http_status")),
        "engine_http_status": _int(decision.get("engine_http_status")),
        "stream": _bool(record.get("stream")),
        "delivery_attempted": _bool(delivery.get("attempted")),
        "backend_kind": _str_or_none(record.get("backend_kind")),
        "environment": scope.get("environment"),
        "run_id": scope.get("run_id"),
        "target_ref": event.get("target_ref"),
        "observation_session_id": scope.get("observation_session_id"),
        "data_origin": event["data_origin"],
        "origin_detail": event.get("origin_detail"),
    }


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _num(value: Any) -> float | int | None:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _nonneg(value: Any) -> int:
    v = _int(value)
    return v if v is not None and v >= 0 else 0

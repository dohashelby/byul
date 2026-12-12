"""runtime 조회 API 읽기 전용 어댑터.

- runtime에는 GET만 보낸다. 추론 요청(POST /v1/chat/completions)은 보내지 않는다.
- runtime 내부 형식은 이 파일에서만 다룬다. 밖으로는 계약 형식(runtime-event,
  runtime-status, revalidation-request)과 그 native 원본에서 꺼낸 값만 내보낸다.
- 변환 규칙은 contracts/README.md의 "변환 규칙" 표를 그대로 따른다.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import json
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from ..contracts import canonical_sha256
from .identity_scope import observation_scope_ref
from .checklist_links import checks_for_record, evidence_refs
from .checklist_data import CHECKS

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

# runtime /api/summary 결과 키 → 계약 outcome
SUMMARY_RESULT_TO_OUTCOME = {
    "ALLOWED": "allowed",
    "DENIED": "denied",
    "INVALID": "invalid",
    "ENGINE_REJECTED": "engine_rejected",
    "ERROR": "error",
}


class RuntimeUnavailable(RuntimeError):
    """runtime에 연결하지 못했거나 runtime이 오류를 돌려줌."""


class RuntimeInvalidResponse(RuntimeUnavailable):
    """The upstream endpoint responded, but its response could not be used."""


class RuntimeUnauthorized(RuntimeError):
    """조회 토큰이 없거나 거부됨."""


class RuntimeNotFound(LookupError):
    pass


class RuntimeWindowIncomplete(LookupError):
    """One UUID was not found inside a bounded search; Runtime remains available."""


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


def observation_event(record: dict[str, Any]) -> dict[str, Any]:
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
        "related_checks": ["LIF-08"] if source=="engine_health" else checks_for_record(record, str(source)),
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


# --- 상태 → runtime-status -------------------------------------------------------

_APPROVAL_STATES = {"not_configured", "verified", "last_verified", "unverified", "rejected", "error"}
_COLLECTOR_STATES = {"disconnected", "never", "ok", "partial", "stale", "error", "degraded"}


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


def _store_state(value: Any) -> dict[str, Any]:
    v = _d(value)
    state = v.get("state")
    if state is None and isinstance(v.get("ok"), bool):
        state = "ok" if v["ok"] else "error"
    return {"state": _str_or_none(state), "last_error": _str_or_none(v.get("last_error"))}


def _line_issues(items: Any, source: str) -> list[dict[str, Any]]:
    return [
        {"source": source, "line": _int(i.get("line")), "reason": str(i.get("reason"))}
        for i in _l(items) if isinstance(i, dict)
    ]


def _collector_detail(item: dict[str, Any]) -> dict[str, Any] | None:
    source = str(item.get("source") or "")
    value = item.get("last_value")
    if not isinstance(value, dict):
        return None
    if source == "engine_audit_health":
        dropped = value.get("dropped_spans")
        return {
            "kind": "engine_audit_health",
            "dropped_spans": dropped if item.get("state") in {"ok", "degraded"}
            and type(dropped) is int and dropped >= 0 else None,
            "active_writers": len(_l(value.get("writers"))),
            **({"audit_storage_bytes": _int(value.get("audit_storage_bytes"))}
               if "audit_storage_bytes" in value else {}),
            **({"rotation_profiles": [
                {"max_bytes": profile["max_bytes"], "backup_count": profile["backup_count"]}
                for profile in _l(value.get("rotation_profiles"))
                if isinstance(profile, dict) and type(profile.get("max_bytes")) is int and profile["max_bytes"] > 0
                and type(profile.get("backup_count")) is int and profile["backup_count"] >= 0
            ]} if "rotation_profiles" in value else {}),
            **{key: value[key] for key in ("kv_prefix_omitted", "kv_resource_omitted", "kv_hook_errors", "kv_hook_install_errors",
                                             "vllm_hook_errors", "sglang_hook_errors")
               if item.get("state") in {"ok", "degraded"} and type(value.get(key)) is int and value[key] >= 0},
            **({k: value[k] for k in ("unapproved_import_count", "import_coverage_complete") if k in value}
               if item.get("state") in {"ok", "degraded"} else {}),
        }
    if source == "native_receipt_observer":
        return {"kind":"native_receipt", "capture_state":_str_or_none(value.get("capture_state")),
            "producer_updated_at":_str_or_none(value.get("producer_updated_at")),
            "capture_observed_at":_str_or_none(value.get("capture_observed_at")),
            "producer_fresh":_bool(value.get("producer_fresh")),"capture_fresh":_bool(value.get("capture_fresh")),
            "source_event_freshness":_str_or_none(value.get("source_event_freshness")),
            "future_observation_available":_bool(value.get("future_observation_available")),
            "observed_requests":_int(value.get("observed_requests")),"historical_receipts":_int(value.get("historical_receipts")),
            "source_event_times":[{k:event.get(k)for k in ("pid","start_ticks","monotonic_ns","boot_sha256","pid_namespace","time_namespace","time_offsets_sha256")}for event in _l(value.get("source_event_times"))if isinstance(event,dict)],
            **({"truncated":_bool(value.get("truncated"))} if "truncated" in value else {}),
            **{key:_int(value.get(key)) for key in ("historical_pending_receipts","historical_pending_dropped") if key in value},
            **{key:_str_or_none(value.get(key)) for key in ("historical_storage_state","capture_health_reason") if key in value}}
    if source.startswith("observation_feed_"):
        writer = _d(value.get("writer"))
        recording = _d(writer.get("recording"))
        gap = writer.get("last_gap")
        open_gap = writer.get("open_gap")
        return {
            "kind": "observation_feed",
            "writer_write_failure_count": _int(recording.get("write_failure_count")),
            "writer_write_failed": _bool(recording.get("write_failed")),
            "writer_last_write_error_class": _str_or_none(recording.get("last_write_error_class")),
            "writer_last_write_error_at": _str_or_none(recording.get("last_write_error_at")),
            "processed": _nonneg(value.get("processed")),
            "accepted": _nonneg(value.get("accepted")),
            "duplicates": _nonneg(value.get("duplicates")),
            "rejected": _nonneg(value.get("rejected")),
            "rejected_details": _line_issues(value.get("rejected_details"), source),
            "corrupt_lines_total": _nonneg(value.get("corrupt_lines_total")),
            "skipped_unsupported_total": _nonneg(value.get("skipped_unsupported_total")),
            "out_of_window": _nonneg(value.get("out_of_window")),
            "out_of_window_total": _nonneg(value.get("out_of_window_total")),
            "idle": value.get("idle") is True,
            "lost_events_total": _int(value.get("lost_events_total")),
            "lost_events_by_source": (
                {
                    str(name): _nonneg(count)
                    for name, count in value["lost_events_by_source"].items()
                }
                if isinstance(value.get("lost_events_by_source"), dict)
                else None
            ),
            "last_lost_at": _str_or_none(value.get("last_lost_at")),
            "loss_detected": (
                value.get("loss_detected")
                if isinstance(value.get("loss_detected"), bool)
                else None
            ),
            "dropped_lines_total": _int(value.get("dropped_lines_total")),
            "last_redaction_error_class": _str_or_none(value.get("last_redaction_error_class")),
            "last_redaction_drop_at": _str_or_none(value.get("last_redaction_drop_at")),
            "last_redaction_drop_reason": _str_or_none(value.get("last_redaction_drop_reason")),
            "redaction_loss_detected": _bool(value.get("redaction_loss_detected")),
            "redaction_dropped_lines_total": _int(value.get("redaction_dropped_lines_total")),
            "storage_errors_total": _int(value.get("storage_errors_total")),
            "last_storage_error_class": _str_or_none(value.get("last_storage_error_class")),
            "last_storage_error_at": _str_or_none(value.get("last_storage_error_at")),
            "last_storage_operation": _str_or_none(value.get("last_storage_operation")),
            "checkpoint_pending": _bool(value.get("checkpoint_pending")),
            "writer": {
                "configured": writer.get("configured") is True,
                "state": _str_or_none(writer.get("state")),
                "updated_at": _str_or_none(writer.get("updated_at")),
                "reconnect_count": _int(writer.get("reconnect_count")),
                "open_gap": {
                    "gap_id": _str_or_none(open_gap.get("gap_id")),
                    "opened_at": _str_or_none(open_gap.get("opened_at")),
                    "closed_at": _str_or_none(open_gap.get("closed_at")),
                    "backfill": _str_or_none(open_gap.get("backfill")),
                    "attempts": _int(open_gap.get("attempts")),
                } if isinstance(open_gap, dict) else None,
                "last_gap": {
                    "gap_id": _str_or_none(gap.get("gap_id")),
                    "opened_at": _str_or_none(gap.get("opened_at")),
                    "closed_at": _str_or_none(gap.get("closed_at")),
                    "backfill": _str_or_none(gap.get("backfill")),
                    "attempts": _int(gap.get("attempts")),
                }
                if isinstance(gap, dict) else None,
            },
        }
    if source == "record_retention":
        files = _d(value.get("files"))
        limits = _d(value.get("limits"))
        holds = _d(value.get("holds"))
        last = value.get("last_deletion")
        return {
            "kind": "record_retention",
            "mode": str(value.get("mode") or ""),
            "max_age_days": _num(limits.get("max_age_days")),
            "max_bytes": _int(limits.get("max_bytes")),
            "total_bytes": _int(value.get("total_bytes")),
            **({"current_bytes": _int(value.get("current_bytes"))} if "current_bytes" in value else {}),
            "over_size_limit": value.get("over_size_limit") is True,
            "removable_lines": sum(_nonneg(_d(f).get("removable_lines")) for f in files.values()),
            "holds_state": _str_or_none(holds.get("state")),
            "holds_error": _str_or_none(holds.get("error")),
            "errors": [str(e) for e in _l(value.get("errors"))],
            "last_deletion": {
                "ran_at": _str_or_none(last.get("ran_at")),
                "files": [
                    {
                        "name": str(name),
                        "removed_lines": _nonneg(_d(f).get("removed_lines")),
                        "from": _str_or_none(_d(_d(f).get("removable_range")).get("from")),
                        "to": _str_or_none(_d(_d(f).get("removable_range")).get("to")),
                        "durability": _str_or_none(_d(f).get("durability")),
                    }
                    for name, f in _d(last.get("files")).items()
                ],
            } if isinstance(last, dict) else None,
        }
    if source == "metrics":
        fields = []
        for name, field in value.items():
            if not isinstance(field, dict) or not field.get("state"):
                continue
            reset = _d(field.get("counter_reset"))
            last_reset = _d(reset.get("last_detected"))
            fields.append({
                "name": str(name),
                "state": str(field["state"]),
                "declared_type": _str_or_none(field.get("declared_type")),
                "counter_reset_now": reset.get("detected_this_poll") is True,
                "last_counter_reset_at": _str_or_none(last_reset.get("detected_at")),
            })
        detail = {"kind": "metrics", "fields": fields}
        cache = _d(value.get("kv_cache_usage"))
        samples = _l(cache.get("samples"))
        if item.get("state") == "ok" and cache.get("state") == "ok" and cache.get("unit") == "ratio" and samples:
            declared = cache.get("declared_type")
            if declared is None:
                detail["kv_cache_usage_unavailable"] = "type_not_declared"
            elif declared == "gauge" and len(samples) > 1:
                detail["kv_cache_usage_unavailable"] = "multiple_samples"
            elif declared == "gauge":
                ratio = _num(_d(samples[0]).get("value"))
                if ratio is not None and 0 <= ratio <= 1:
                    detail["kv_cache_usage_percent"] = round(100 * ratio, 2)
        return detail
    if source in {"asset_integrity","cache_integrity"}:
        counts = _d(value.get("counts"))
        return {
            "kind": "asset_integrity",
            "intact": _bool(value.get("intact")),
            "total": _int(value.get("total")),
            **{k: _nonneg(counts.get(k)) for k in ("match", "changed", "missing", "unreadable", "symlink")},
            "extra_files": _int(value.get("extra_file_count")),
            "extra_symlinks": _int(value.get("extra_symlink_count")),
            "walk_errors": _int(value.get("walk_error_count")),
            "limit": _str_or_none(value.get("limit")),
        }
    if source == "cilium_policy":
        policies = []
        for pol in _l(value.get("policies")):
            if not isinstance(pol, dict):
                continue
            nodes = _d(pol.get("node_status"))
            policies.append({
                "name": str(pol.get("name")),
                "status_present": pol.get("status_present") is True,
                "node_total": _nonneg(nodes.get("total")),
                "node_enforcing": _nonneg(nodes.get("enforcing")),
                "node_errors": _nonneg(nodes.get("errors")),
                "last_updated": _str_or_none(nodes.get("last_updated")),
                "conditions": [
                    {"type": _str_or_none(c.get("type")), "status": _str_or_none(c.get("status")), "reason": _str_or_none(c.get("reason"))}
                    for c in _l(pol.get("conditions")) if isinstance(c, dict)
                ],
            })
        return {"kind": "cilium_policy", "object_count": _nonneg(value.get("object_count")), "policies": policies}
    return None


def runtime_status(
    status: dict[str, Any],
    policy: dict[str, Any],
    collectors: dict[str, Any],
    target: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    revalidation: dict[str, Any] | None = None,
    observations: dict[str, Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    st_target = _d(status.get("target"))
    instance = _d(st_target.get("instance"))
    current = _d(instance.get("current"))
    target = _d(target)
    history = _l(target.get("history"))
    last_hist = _d(history[0]) if history else None
    st_policy = _d(status.get("policy"))
    approval = _d(st_policy.get("approval"))
    approval_state = approval.get("state")
    current_policy = _d(policy.get("current"))
    summary = _d(summary)
    record_store = _d(summary.get("record_store")) or _d(status.get("record_store"))
    corrupt = _d(summary.get("corrupt_lines"))
    corrupt_details = _d(summary.get("corrupt_details"))
    backend = _d(status.get("mock_engine")) or _d(status.get("backend"))
    auth = _d(status.get("auth"))
    revalidation = _d(revalidation)
    observations = _d(observations)
    obs_counts = _d(observations.get("counts"))
    hold = st_target.get("gateway_hold")
    extra = [_d(x) for x in _l(st_policy.get("extra_fields"))]
    counts = _d(st_target.get("counts"))
    if "cache_isolation" in st_policy:
        raw_cache_isolation = st_policy.get("cache_isolation")
    elif "cache_isolation" in status:
        raw_cache_isolation = status.get("cache_isolation")
    else:
        raw_cache_isolation = current_policy.get("cache_isolation")
    cache_isolation = _cache_isolation_status(raw_cache_isolation)
    collector_items = []
    for item in _l(collectors.get("collectors")):
        if not isinstance(item, dict):
            continue
        state = item.get("state")
        origin = item.get("data_origin")
        collector_items.append({
            "source": str(item.get("source")),
            "state": state if state in _COLLECTOR_STATES else "error",
            "last_success_at": item.get("last_success_at"),
            "last_attempt_at": item.get("last_attempt_at"),
            "last_error": _str_or_none(item.get("last_error")),
            "interval_s": _num(item.get("interval_s")),
            "stale_after_s": _num(item.get("stale_after_s")),
            "data_origin": grade(origin) if origin is not None else None,
            "origin_detail": _str_or_none(origin),
            "detail": _collector_detail(item),
        })
    store_state = record_store.get("state")
    return {
        "schema_version": STATUS_SCHEMA,
        **({"update_verification": _d(status["policy_bundle"])["update_verification"]}
           if "update_verification" in _d(status.get("policy_bundle")) else {}),
        "generated_at": collectors.get("generated_at") or policy.get("evaluated_at"),
        "observation_session_id": _str_or_none(status.get("observation_session_id")),
        "environment": _str_or_none(status.get("environment")),
        "run_id": _str_or_none(status.get("run_id")),
        "overall": "ok" if status.get("status") == "ok" else "degraded",
        "target": {
            "target_ref": _local_id(st_target.get("target_ref")) or _local_id(st_target.get("target_id")),
            "target_id": _str_or_none(st_target.get("target_id")),
            "registration": str(st_target.get("registration") or "unknown"),
            "error_code": _str_or_none(st_target.get("error_code")),
            "instance_id": _str_or_none(current.get("instance_id")),
            "instance_state": str(instance.get("state") or "unknown"),
            "instance_observed_at": _str_or_none(instance.get("observed_at")),
            "instance_pod": _str_or_none(current.get("pod")),
            "instance_restart_count": _int(current.get("restart_count")),
            "gateway_hold": {"reason_code": str(hold.get("reason_code")), "message": _str_or_none(hold.get("message"))}
            if isinstance(hold, dict) else None,
            "verification": {
                "state": str(_d(st_target.get("verification")).get("state") or ("blocked" if hold else "ok")),
                "last_confirmed_at": _str_or_none(_d(st_target.get("verification")).get("last_confirmed_at")),
            },
            "comparison_counts": {k: _nonneg(counts.get(k)) for k in ("match", "mismatch", "unknown", "not_declared")},
            "last_history": {
                "event": str(last_hist.get("event")),
                "reason": _str_or_none(last_hist.get("reason")),
                "recorded_at": _str_or_none(last_hist.get("recorded_at")),
            } if last_hist else None,
        },
        "policy": {
            "policy_ref": _policy_ref(st_policy),
            # runtime은 번들 ID를 아직 기록하지 않는다(정책 번들 배포 미구현).
            "bundle_id": None,
            "loaded": st_policy.get("loaded") is True,
            "gateway_active": st_policy.get("gateway_active") is True,
            "approval_state": approval_state if approval_state in _APPROVAL_STATES else "error",
            "valid_until": current_policy.get("valid_until"),
            "schema": _str_or_none(st_policy.get("schema_version")),
            "profile": _str_or_none(st_policy.get("profile")),
            "test_only": st_policy.get("test_only") is True,
            "cache_isolation": cache_isolation,
            "max_n": _int(st_policy.get("max_n")),
            "passthrough_fields": [str(x.get("name")) for x in extra if x.get("mode") == "passthrough"],
            "validate_count": _int(st_policy.get("validate_count")),
            "loaded_at": _str_or_none(st_policy.get("loaded_at")),
            "load_valid": st_policy.get("valid") is True,
            "error_code": _str_or_none(st_policy.get("error_code")),
            "error_message": _str_or_none(st_policy.get("error_message")),
            "external_enforcement": str(st_policy.get("external_enforcement") or "unknown"),
            "approval_checked_at": _str_or_none(approval.get("checked_at")),
            "approval_reason_code": _str_or_none(approval.get("reason_code")),
            "validity_items": [
                {"item": str(v.get("item")), "state": _str_or_none(v.get("state")),
                 "result": _str_or_none(v.get("error_code") if v.get("item") == "revocation" and v.get("error_code") else v.get("result"))}
                for v in _l(policy.get("validity")) if isinstance(v, dict)
            ],
            "history": [
                {
                    "at": _str_or_none(h.get("at")),
                    "event": str(h.get("event")),
                    "policy_id": _str_or_none(h.get("policy_id")),
                    "policy_version": _str_or_none(h.get("policy_version")),
                    "sha256": h.get("sha256") if isinstance(h.get("sha256"), str) and _HEX64.fullmatch(h["sha256"]) else None,
                    "previous_version": _str_or_none(_d(h.get("previous")).get("policy_version")),
                    "same_version_content_changed": h.get("same_version_content_changed") is True,
                }
                for h in _l(policy.get("history")) if isinstance(h, dict)
            ],
            "history_store": _store_state(policy.get("history_storage")),
        },
        "backend": {
            "kind": str(status.get("backend_kind") or "unknown"),
            "mode": str(status.get("mode") or "unknown"),
            "url": _str_or_none(backend.get("url")),
            "healthy": _bool(backend.get("healthy")),
            "reachable": _bool(backend.get("reachable")),
            "inference_verified": _bool(backend.get("inference_verified")),
            "checked_at": _str_or_none(backend.get("checked_at")),
            "error": _str_or_none(backend.get("error")),
            "credential": _str_or_none(backend.get("credential")),
            "metrics_credential": _str_or_none(backend.get("metrics_credential")),
            "receipts_store": _store_state(backend.get("receipts_store")),
        },
        "concurrency": {k: _int(_d(status.get("concurrency")).get(k)) for k in ("in_flight", "limit")},
        "connections": {
            "active": _int(_d(status.get("connections")).get("active")),
            "limit": _int(_d(status.get("connections")).get("limit")),
            "rejected": _int(_d(status.get("connections")).get("rejected")),
            "request_header_timeout_s": _num(_d(status.get("connections")).get("request_header_timeout_s")),
            "request_body_timeout_s": _num(_d(status.get("connections")).get("request_body_timeout_s")),
        },
        "auth": {
            "state": str(auth.get("state") or "unknown"),
            "method": _str_or_none(auth.get("method")),
            "principal_count": _int(auth.get("principal_count")),
            "protected_routes": [str(r) for r in _l(auth.get("protected_routes"))],
            "error_code": _str_or_none(auth.get("error_code")),
        },
        "collectors": collector_items,
        "store": {
            "state": store_state if store_state in ("ok", "error") else "unknown",
            "data_dir": _str_or_none(record_store.get("data_dir")),
            "last_error": _str_or_none(record_store.get("last_error")),
            "last_error_at": _str_or_none(record_store.get("last_error_at")),
            "corrupt_lines": {"gateway": _nonneg(corrupt.get("gateway")), "engine": _nonneg(corrupt.get("engine"))},
            "corrupt_details": _line_issues(corrupt_details.get("gateway"), "gateway") + _line_issues(corrupt_details.get("engine"), "engine"),
        },
        "revalidation": {
            "open_count": _nonneg(revalidation.get("open_count")),
            "current_condition_count": _nonneg(revalidation.get("current_condition_count")),
            "corrupt_lines": len(_l(revalidation.get("corrupt_lines"))),
            "evaluation_errors": len(_l(revalidation.get("evaluation_errors"))),
        },
        "comparisons": comparisons(_d(baseline), target),
        "observations": {
            **({"counts_lower_bound":_d(observations.get("window")).get("counts_lower_bound") is True,
                "history_truncated":_d(observations.get("window")).get("truncated") is True} if isinstance(observations.get("window"),dict) else {}),
            "by_source": {str(k): _nonneg(v) for k, v in _d(obs_counts.get("source")).items()},
            "corrupt_lines": _nonneg(observations.get("corrupt_lines")),
            "real_hubble_dropped": _nonneg(_d(observations.get("verification")).get("real_hubble_dropped")),
            "origins_by_kind": {
                str(kind): {str(o): _nonneg(n) for o, n in _d(origins).items()}
                for kind, origins in _d(observations.get("origins_by_kind")).items()
            },
        },
    }


def _scalar(value: Any) -> Any:
    return value if value is None or isinstance(value, (str, int, float, bool)) else json.dumps(value, ensure_ascii=False)


def _dependency_changes(value: Any) -> list[str]:
    changes = []
    difference = _d(value)
    for key, label in (("installed_packages", "설치"), ("loaded_packages", "로드")):
        group = _d(difference.get(key))
        for operation, mark in (("added", "+"), ("removed", "−"), ("changed", "↔")):
            for entry in _l(group.get(operation)):
                if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                    continue
                version = (f"{entry.get('expected')} → {entry.get('observed')}" if operation == "changed"
                           else str(entry.get("version") or ""))
                changes.append(f"{label} {mark} {entry['name']} {version}")
    for operation, mark in (("added", "+"), ("removed", "−")):
        changes.extend(f"모듈 {mark} {name}" for name in _l(_d(difference.get("loaded_modules")).get(operation))
                       if isinstance(name, str))
    return changes


def _comparison_rows(rows: Iterable[Any]) -> list[dict[str, Any]]:
    return [
        {
            "field": str(row.get("field")),
            "expected": _scalar(row.get("expected")),
            "observed": _scalar(row.get("observed")),
            "source": _str_or_none(row.get("source")),
            "state": str(row.get("state") or "unknown"),
            "observed_at": _str_or_none(row.get("observed_at")),
            "note": _str_or_none(row.get("note")),
            **({"dependency_changes": _dependency_changes(row["difference"])}
               if row.get("field") == "launch_settings.byul_engine_dependency_sha256"
               and isinstance(row.get("difference"), dict) else {}),
        }
        for row in rows if isinstance(row, dict)
    ]


def comparisons(baseline: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    base_meta = _d(baseline.get("baseline"))
    reg = _d(target.get("registration"))
    notes_base = [baseline["model_id_limit"]] if isinstance(baseline.get("model_id_limit"), str) else []
    for name, meta in (("기준", base_meta), ("현재 선언", _d(baseline.get("manifest")))):
        if meta.get("error_code"):
            detail = "승인본 없음 — 미설정/미승인" if str(meta["error_code"]).endswith("_NOT_FOUND") else "읽기/검증 오류"
            notes_base.append(f"{name}: {detail} ({meta['error_code']})")
    notes_target = [x for x in _l(target.get("limits")) if isinstance(x, str)]
    return {
        "baseline": {"state": _str_or_none(base_meta.get("state")), "rows": _comparison_rows(_l(baseline.get("rows"))), "notes": notes_base},
        "target": {"state": _str_or_none(reg.get("state")), "rows": _comparison_rows(_l(target.get("comparison"))), "notes": notes_target},
    }


# --- 재검증 → revalidation-request ------------------------------------------------


def _changed_fields(trigger: str, evidence: dict[str, Any]) -> list[dict[str, Any]]:
    def scalar(v: object) -> Any:
        return v if v is None or isinstance(v, (str, int, float, bool)) else json.dumps(v, ensure_ascii=False)

    if trigger == "config_drift":
        return [{"field": str(evidence.get("field")), "expected": scalar(evidence.get("expected")), "observed": scalar(evidence.get("observed"))}]
    if trigger == "policy_content_changed":
        prev = evidence.get("previous") if isinstance(evidence.get("previous"), dict) else {}
        cur = evidence.get("current") if isinstance(evidence.get("current"), dict) else {}
        return [{"field": "policy.sha256", "expected": scalar(prev.get("sha256")), "observed": scalar(cur.get("sha256"))}]
    if trigger == "asset_changed":
        out: list[dict[str, Any]] = []
        paths = evidence.get("paths") if isinstance(evidence.get("paths"), dict) else {}
        for state, items in sorted(paths.items()):
            for path in items if isinstance(items, list) else []:
                # 자산은 경로와 상태만 있다. 기대 해시는 runtime 근거에 없으므로 null.
                out.append({"field": f"asset:{path}", "expected": None, "observed": str(state)})
        if isinstance(evidence.get("manifest_sha256"), str):
            out.append({"field": "asset.manifest_sha256", "expected": evidence["manifest_sha256"], "observed": None})
        return out
    return []


def revalidation_request(item: dict[str, Any]) -> dict[str, Any]:
    trigger = item.get("trigger")
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    origin = item.get("data_origin")
    return {
        "schema_version": REVALIDATION_SCHEMA,
        "revalidation_id": item.get("revalidation_id"),
        "fingerprint": item.get("fingerprint"),
        "event": item.get("last_event"),
        "created_at": item.get("updated_at") or item.get("opened_at"),
        "trigger": trigger,
        "target_ref": _local_id(item.get("target_id")),
        "policy_ref": _policy_ref(item.get("policy")),
        "changed_fields": _changed_fields(str(trigger), evidence),
        "evaluation_refs": [],
        "evidence_refs": [],
        "superseded_by": _str_or_none(item.get("superseded_by")),
        "status": item.get("status") if item.get("status") in ("open", "closed") else "open",
        "data_origin": grade(origin),
        "origin_detail": _str_or_none(origin),
        "opened_at": _str_or_none(item.get("opened_at")),
        "current_evidence_present": _bool(item.get("current_evidence_present")),
    }


# --- 요청 상세 → runtime-request-detail ---------------------------------------------

_EVIDENCE_STATES = {"received", "not_received", "unknown", "gateway_only"}


def _backend_pod(delivery: dict[str, Any]) -> dict[str, str] | None:
    pod = _d(delivery.get("backend_pod"))
    fields = ("namespace", "pod_name", "pod_uid", "node")
    if delivery.get("attempted") is not True or pod.get("source") != "direct_pod":
        return None
    if not all(isinstance(pod.get(key), str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", pod[key]) for key in fields):
        return None
    return {"source": "direct_pod", **{key: pod[key] for key in fields}}


def _termination_observation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    evidence_kind = value.get("evidence_kind")
    digest = value.get("projection_sha256")
    verified = (
        value.get("engine_termination") == "verified"
        and evidence_kind in ("source_qualified_native_history", "source_qualified_native_checkpoint")
        and isinstance(digest, str)
        and _HEX64.fullmatch(digest)
    )
    disconnect = value.get("client_disconnect")
    return {
        "gateway_outcome": _str_or_none(value.get("gateway_outcome")),
        "client_disconnect": disconnect if disconnect in ("observed", "not_observed") else "unknown",
        "engine_termination": "verified" if verified else "unconfirmed",
        "worker_gpu_release": "verified" if verified and value.get("worker_gpu_release") == "verified" else "unconfirmed",
        "evidence_kind": evidence_kind if verified else None,
        "projection_sha256": digest if verified else None,
    }


def _tools_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    choice = raw.get("tool_choice")
    return {
        "names": [str(n) for n in _l(raw.get("names")) if isinstance(n, str)],
        "count": _int(raw.get("count")) or 0,
        "definition_bytes": _int(raw.get("definition_bytes")) or 0,
        "tool_choice": choice if choice in ("none", "named", "required", "auto", None) else None,
    }


def _structured_output_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    mode = raw.get("mode")
    if mode not in ("limits", "registered"):
        return None
    return {
        "sha256": _str_or_none(raw.get("sha256")),
        "bytes": _int(raw.get("bytes")) or 0,
        "depth": _int(raw.get("depth")) or 0,
        "properties": _int(raw.get("properties")) or 0,
        "mode": mode,
    }


def _priority_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    service_class = raw.get("service_class")
    if service_class not in ("interactive", "standard", "batch"):
        return None
    waited = raw.get("waited_ms")
    return {
        "value": _int(raw.get("value")) or 0,
        "service_class": service_class,
        "class_base": _int(raw.get("class_base")) or 0,
        "usage_penalty": _int(raw.get("usage_penalty")) or 0,
        "aging_bonus": _int(raw.get("aging_bonus")) or 0,
        "waited_ms": float(waited) if isinstance(waited, (int, float)) and not isinstance(waited, bool) and waited >= 0 else 0.0,
    }


_DIGEST_STATUSES = ("hmac_sha256", "key_missing", "key_too_short", "key_invalid")


def _tool_messages_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    items: list[dict[str, Any]] = []
    for item in _l(raw.get("items")):
        if not isinstance(item, dict):
            continue
        entry: dict[str, Any] = {"bytes": _int(item.get("bytes")) or 0}
        if isinstance(item.get("hmac_sha256"), str) and _HEX64.fullmatch(item["hmac_sha256"]):
            entry["hmac_sha256"] = item["hmac_sha256"]
        elif isinstance(item.get("sha256"), str) and _HEX64.fullmatch(item["sha256"]):
            entry["sha256"] = item["sha256"]
        items.append(entry)
    count = _int(raw.get("count"))
    result: dict[str, Any] = {
        "count": count if count is not None and count >= 0 else len(items),
        "items": items,
    }
    if raw.get("digest_status") in _DIGEST_STATUSES:
        result["digest_status"] = raw["digest_status"]
    return result


def _tool_call_markers_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("detected"), bool):
        return None
    return {
        "detected": raw["detected"],
        "parser": _str_or_none(raw.get("parser")),
        "matched_markers": [str(m) for m in _l(raw.get("matched_markers")) if isinstance(m, str)],
    }


def _response_tool_calls_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    result: dict[str, Any] = {
        "names": [str(n) for n in _l(raw.get("names")) if isinstance(n, str)],
        "unallowed_names": [str(n) for n in _l(raw.get("unallowed_names")) if isinstance(n, str)],
        "unallowed_detected": bool(raw.get("unallowed_detected", False)),
    }
    if raw.get("digest_status") in _DIGEST_STATUSES:
        result["digest_status"] = raw["digest_status"]
    if isinstance(raw.get("truncated"), bool):
        result["truncated"] = raw["truncated"]
    if "calls" in raw and isinstance(raw.get("calls"), list):
        calls: list[dict[str, Any]] = []
        for item in raw["calls"]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            entry: dict[str, Any] = {
                "name": item["name"],
                "arguments_bytes": _int(item.get("arguments_bytes")) or 0,
            }
            if isinstance(item.get("arguments_hmac_sha256"), str) and _HEX64.fullmatch(item["arguments_hmac_sha256"]):
                entry["arguments_hmac_sha256"] = item["arguments_hmac_sha256"]
            elif isinstance(item.get("arguments_sha256"), str) and _HEX64.fullmatch(item["arguments_sha256"]):
                entry["arguments_sha256"] = item["arguments_sha256"]
            calls.append(entry)
        result["calls"] = calls
    return result


def request_detail_doc(detail: dict[str, Any]) -> dict[str, Any]:
    records = [r for r in _l(detail.get("gateway_records")) if isinstance(r, dict)]
    final = pick_gateway_record(records) or {}
    if detail.get("detail_level") == "summary" and isinstance(detail.get("final_state"), dict):
        final = record_from_request_summary(detail["final_state"])
    decision = _d(final.get("decision"))
    request = _d(final.get("request"))
    context = request.get("context")
    auth = _d(final.get("auth"))
    policy = _d(final.get("policy"))
    delivery = _d(final.get("delivery"))
    backend_pod = _backend_pod(delivery) if final.get("phase") == "final" else None
    tools_summary = _tools_summary(request.get("tools"))
    tool_messages_summary = _tool_messages_summary(request.get("tool_messages"))
    tool_call_markers_summary = _tool_call_markers_summary(request.get("tool_call_markers"))
    structured_summary = _structured_output_summary(request.get("structured_output"))
    priority_summary = _priority_summary(request.get("priority"))
    response_tool_calls = _response_tool_calls_summary(delivery.get("response_tool_calls"))
    termination = _termination_observation(detail.get("termination_observation"))
    # Preserve the evidence tier and its candidate set from the runtime.
    # The API validates the projection and removes it from viewer responses.
    tetragon_attribution = detail.get("tetragon_attribution")
    receipts = [r for r in _l(detail.get("engine_receipts")) if isinstance(r, dict)]
    live = _d(detail.get("engine_live"))
    corrupt = _d(detail.get("corrupt_lines"))
    request_id = str(detail.get("request_id") or final.get("request_id"))
    state = detail.get("evidence_state")
    origin = final.get("data_origin")
    return {
        "schema_version": DETAIL_SCHEMA,
        "request_id": request_id,
        "event_id": f"req:{request_id}",
        "outcome": gateway_outcome(final) if final else "unknown",
        "environment": _str_or_none(final.get("environment")),
        "run_id": _str_or_none(final.get("run_id")),
        "backend_kind": _str_or_none(detail.get("backend_kind")) or _str_or_none(final.get("backend_kind")),
        "decision": {
            "result": _str_or_none(decision.get("result")),
            "reason_code": _str_or_none(decision.get("reason_code")),
            "message": _str_or_none(decision.get("message")),
            "rule_id": _str_or_none(decision.get("rule_id")),
            "http_status": _int(decision.get("http_status")),
            "engine_http_status": _int(decision.get("engine_http_status")),
        },
        "request": {
            "model": _str_or_none(request.get("model")),
            "max_tokens": _int(request.get("max_tokens")),
            "n": _int(request.get("n")),
            "cache_isolation": _cache_isolation_request(request.get("cache_isolation")),
            "extra_fields": [
                {"name": str(x.get("name")), "mode": _str_or_none(x.get("mode"))}
                for x in _l(request.get("extra_fields")) if isinstance(x, dict)
            ],
            "context": {
                "result": _str_or_none(context.get("result")),
                "input_tokens": _int(context.get("input_tokens")),
                "limit": _int(context.get("limit")),
            } if isinstance(context, dict) else None,
            **({"tools": tools_summary} if tools_summary is not None else {}),
            **({"tool_messages": tool_messages_summary} if tool_messages_summary is not None else {}),
            **({"tool_call_markers": tool_call_markers_summary} if tool_call_markers_summary is not None else {}),
            **({"structured_output": structured_summary} if structured_summary is not None else {}),
            **({"priority": priority_summary} if priority_summary is not None else {}),
        },
        "auth": {
            "state": _str_or_none(auth.get("state")),
            "principal_id": _str_or_none(auth.get("principal_id")),
            "roles": [str(r) for r in _l(auth.get("roles"))],
        },
        "policy": {k: _str_or_none(policy.get(k)) for k in ("policy_id", "policy_version", "profile", "sha256")},
        "delivery": {
            "attempted": _bool(delivery.get("attempted")),
            "backend_receipt": _str_or_none(delivery.get("backend_receipt")),
            "response": _str_or_none(delivery.get("response")),
            "error_code": _str_or_none(delivery.get("error_code")),
            **({"backend_pod": backend_pod} if backend_pod is not None else {}),
            **({"response_tool_calls": response_tool_calls} if response_tool_calls is not None else {}),
        },
        **({"termination_observation": termination} if termination is not None else {}),
        **({"tetragon_attribution": tetragon_attribution} if isinstance(tetragon_attribution, dict) else {}),
        "stream": _bool(final.get("stream")),
        "http_start_status": _int(final.get("http_start_status")),
        "final_outcome": _str_or_none(final.get("final_outcome")),
        "backend_cancel": _str_or_none(final.get("backend_cancel")),
        "timeline": [{"phase": _str_or_none(r.get("phase")), "recorded_at": _str_or_none(r.get("recorded_at"))} for r in records],
        "evidence_state": state if state in _EVIDENCE_STATES else None,
        "evidence_summary": _str_or_none(detail.get("evidence_summary")),
        "engine_receipts": {
            "count": len(receipts),
            "first_received_at": _str_or_none(receipts[0].get("received_at")) if receipts else None,
        },
        "engine_live": {"status": _str_or_none(live.get("status")), "queried_at": _str_or_none(live.get("queried_at"))},
        "same_observation_session": _bool(detail.get("same_observation_session")),
        "corrupt_lines": {"gateway": _int(corrupt.get("gateway")), "engine": _int(corrupt.get("engine"))},
        "data_origin": grade(origin),
        "origin_detail": _str_or_none(origin),
        **({"query_window":{k:detail["window"].get(k) for k in ("truncated","gateway_search_complete","engine_search_complete","max_search_bytes")}} if isinstance(detail.get("window"),dict) else {}),
        "native": {"gateway_records": records, "engine_receipts": receipts},
    }


# --- lab 시험 보고서 → runtime-lab-report -------------------------------------------


def lab_report_doc(payload: dict[str, Any]) -> dict[str, Any]:
    report = payload.get("report")
    state = payload.get("state")
    return {
        "schema_version": LAB_SCHEMA,
        "generated_at": payload.get("generated_at"),
        "state": state if state in ("not_configured", "missing", "error", "ok") else "error",
        "configured_path": _str_or_none(payload.get("configured_path")),
        "path": _str_or_none(payload.get("path")),
        "error": _str_or_none(payload.get("error")),
        "report": {
            **({"schema": report["schema"]} if "schema" in report else {}),
            "run_id": str(report.get("run_id")),
            "context": str(report.get("context")),
            "namespace": str(report.get("namespace")),
            "started_at": _str_or_none(report.get("started_at")),
            "finished_at": _str_or_none(report.get("finished_at")),
            "overall": str(report.get("overall")),
            "cases": [
                {
                    "id": str(c.get("id")),
                    "title": str(c.get("title")),
                    "status": str(c.get("status")),
                    "summary": str(c.get("summary")),
                    "evidence": [str(e) for e in _l(c.get("evidence"))],
                    "limitation": _str_or_none(c.get("limitation")),
                    "note": _str_or_none(c.get("note")),
                }
                for c in _l(report.get("cases")) if isinstance(c, dict)
            ],
        } if isinstance(report, dict) else None,
    }


# --- 출처 인터페이스 ----------------------------------------------------------------


@dataclass
class EventBatch:
    candidates: list[Any]
    truncated: bool = False
    source_windows: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class DetailResult:
    event: dict[str, Any] | None
    detail: dict[str, Any] | None  # runtime-request-detail 후보(검증 전)


@dataclass
class Summary:
    counts: dict[str, int]
    total: int
    corrupt_lines: int | None
    generated_at: str | None
    counts_lower_bound: bool = False
    history_truncated: bool = False


class RuntimeSource(Protocol):
    mode: str
    detail: str | None

    def events(self) -> EventBatch: ...
    def request_detail(self, request_id: str) -> DetailResult: ...
    def request_evidence(self, request_id: str) -> bytes: ...
    def summary(self) -> Summary: ...
    def status(self) -> Any: ...
    def lab_report(self) -> Any: ...
    def revalidation(self) -> list[Any]: ...
    def ping(self) -> str: ...
    def phase_timeline(self) -> dict[str, Any]: ...
    def tetragon_status(self) -> dict[str, Any]: ...
    def gpu_status(self) -> dict[str, Any]: ...


def summary_from_events(events: Iterable[dict[str, Any]]) -> Summary:
    counts = {k: 0 for k in ("allowed", "denied", "invalid", "engine_rejected", "error", "unknown")}
    for e in events:
        if isinstance(e, dict) and e.get("source") == "gateway" and e.get("outcome") in counts:
            counts[e["outcome"]] += 1
    return Summary(counts=counts, total=sum(counts.values()), corrupt_lines=None, generated_at=None)


class ExampleRuntimeSource:
    """예시 폴더(contracts/examples 또는 데모 자료)를 읽는 예시 모드. 전부 EXAMPLE 등급."""

    mode = "example"

    def __init__(self, examples_dir: Path) -> None:
        self.dir = examples_dir
        self.detail = str(examples_dir)

    def _json(self, name: str, default: Any = None) -> Any:
        path = self.dir / name
        if not path.is_file():
            return default
        return json.loads(path.read_text(encoding="utf-8"))

    def _events(self) -> list[Any]:
        lines = (self.dir / "runtime-events.jsonl").read_text(encoding="utf-8").splitlines()
        out: list[Any] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as error:
                out.append({"_unparsed": line, "_error": str(error)})
        return out

    def events(self) -> EventBatch:
        return EventBatch(self._events())

    def _details(self) -> list[Any]:
        data = self._json("runtime-request-detail.json", [])
        return data if isinstance(data, list) else [data]

    def request_detail(self, request_id: str) -> DetailResult:
        event = next((e for e in self._events() if isinstance(e, dict) and e.get("event_id") == f"req:{request_id}"), None)
        detail = next((d for d in self._details() if isinstance(d, dict) and d.get("request_id") == request_id), None)
        if event is None and detail is None:
            raise RuntimeNotFound(request_id)
        return DetailResult(event=event, detail=detail)

    def request_evidence(self, request_id: str) -> bytes:
        detail = self.request_detail(request_id).detail
        if not isinstance(detail, dict):
            raise RuntimeNotFound(request_id)
        # 예시 모드에는 runtime 증거 파일이 없으므로 상세의 원본을 그대로 내려준다.
        return json.dumps({"example": True, "request_id": request_id, **detail.get("native", {})}, ensure_ascii=False, indent=2).encode("utf-8")

    def summary(self) -> Summary:
        return summary_from_events(self._events())

    def status(self) -> Any:
        return self._json("runtime-status.json")

    def tetragon_status(self) -> dict[str, Any]:
        return {"schema_version": "runtime-tetragon-state/1.0", "state": "not_configured", "fresh": False}

    def gpu_status(self) -> dict[str, Any]:
        # 예시 모드는 GPU 수치를 만들지 않는다(가짜 사용률을 실측처럼 보이지 않게).
        return {"schema_version": "runtime-gpu-status/1.0", "state": "not_configured", "fresh": False, "gpus": []}

    def lab_report(self) -> Any:
        doc = self._json("runtime-lab-report.json")
        if doc is not None:
            return doc
        return {"schema_version": LAB_SCHEMA, "generated_at": "2026-10-25T00:00:00Z", "state": "not_configured",
                "configured_path": None, "path": None, "error": None, "report": None}

    def revalidation(self) -> list[Any]:
        data = self._json("revalidation-request.json", [])
        return data if isinstance(data, list) else [data]

    def ping(self) -> str:
        return "example"

    def phase_timeline(self) -> dict[str, Any]:
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        records = self._events() if (self.dir / "runtime-events.jsonl").is_file() else []
        observed = [datetime.fromisoformat(event["occurred_at"]).astimezone(timezone.utc)
                    for event in records if isinstance(event, dict) and event.get("source") == "tetragon"
                    and event.get("data_origin") == "EXAMPLE" and isinstance(event.get("occurred_at"), str)]
        first = min(observed) if observed else now
        last = max(observed) if observed else now
        at = lambda base, minutes: (base + timedelta(minutes=minutes)).isoformat()
        return {
            "entries": [
                {"phase": "loading", "from": at(first, -10), "until": at(first, -6), "basis": "engine_signal"},
                {"phase": "compiling", "from": at(first, -6), "until": at(first, -2), "basis": "engine_signal"},
                {"phase": "inferring", "from": at(first, -2), "until": at(last, 2), "basis": "engine_signal"},
            ],
            "collector": {"state": "example", "written_at": now.isoformat(), "fresh": True},
            "extraction": {"engine": "sglang", "support_level": "example", "limitations": ["합성 시간표이며 실제 엔진 기록이 아닙니다."]},
            "data_origin": "synthetic",
        }


class RuntimeClient:
    """runtime 조회 API 클라이언트. GET 외의 메서드는 보내기 전에 막는다."""

    ALLOWED_METHODS = frozenset({"GET"})

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 5.0,
    ) -> None:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            event_hooks={"request": [self._guard]},
        )

    def _guard(self, request: httpx.Request) -> None:
        base = self._http.base_url
        if (request.url.scheme, request.url.host, request.url.port) != (base.scheme, base.host, base.port):
            raise PermissionError("runtime 조회는 등록한 원본 서버에만 보냅니다")
        if request.method not in self.ALLOWED_METHODS:
            raise PermissionError(f"runtime에는 GET만 보낸다: {request.method} {request.url.path}")
        if not request.url.path.startswith("/api/"):
            raise PermissionError(f"runtime 조회 API 밖 경로는 부르지 않는다: {request.url.path}")

    def close(self) -> None:
        self._http.close()

    def _response(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        try:
            response = self._http.get(path, params=params)
        except httpx.HTTPError as error:
            # 오류 문자열에 헤더가 섞이지 않게 종류만 남긴다.
            raise RuntimeUnavailable(type(error).__name__) from None
        if response.status_code in (401, 403):
            raise RuntimeUnauthorized(str(response.status_code))
        if response.status_code == 404:
            raise RuntimeNotFound(path)
        if response.status_code==503 and re.fullmatch(r'/api/requests/[0-9a-f]{32}(?:/evidence)?',path) and len(response.content)<=8192:
            try:
                payload=response.json()
                detail=payload.get('error',payload.get('detail')) if isinstance(payload,dict) else None
                code=detail.get('code') if isinstance(detail,dict) else payload.get('code') if isinstance(payload,dict) else None
                if code=='REQUEST_WINDOW_INCOMPLETE':raise RuntimeWindowIncomplete(path)
            except ValueError:pass
        if not 200 <= response.status_code < 300:
            raise RuntimeUnavailable(f"HTTP {response.status_code}")
        return response

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self._response(path, params)
        try:
            return response.json()
        except ValueError:
            raise RuntimeInvalidResponse("invalid JSON") from None

    def get_bytes(self, path: str) -> bytes:
        return self._response(path).content


class _TTLCache:
    def __init__(self, ttl: float) -> None:
        self.ttl = ttl
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, Any]] = {}

    def get(self, key: str, load: Callable[[], Any]) -> Any:
        now = time.monotonic()
        with self._lock:
            hit = self._data.get(key)
            if hit and now - hit[0] < self.ttl:
                return hit[1]
        value = load()
        with self._lock:
            self._data[key] = (now, value)
        return value


class LiveRuntimeSource:
    mode = "live"
    REQUEST_LIMIT = 200
    DETAIL_WORKERS = 8
    FINAL_EVENT_TTL = 60.0

    def __init__(
        self, client: RuntimeClient, base_url: str, cache_ttl: float = 2.5, *,
        evidence_client: RuntimeClient | None = None, protect_evidence_export: bool = False,
        target_ref: str | None = None,
    ) -> None:
        self.client = client
        self._evidence_client = evidence_client if protect_evidence_export else client
        self.detail = base_url
        self._target_ref = _local_id(target_ref)
        self._cache = _TTLCache(cache_ttl)
        # 목록 전용 캐시: 상세/증거를 보관하지 않고 현재 목록의 final 사건만 유지한다.
        self._final_events: dict[str, tuple[float, Any]] = {}
        self._final_lock = threading.Lock()
        self._events_lock = threading.Lock()
        self._final_generation = 0

    def _with_connection_target(self, event):
        if event.get("target_ref") is None and self._target_ref is not None:
            return {**event, "target_ref": self._target_ref}
        return event

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        key = path + "?" + json.dumps(params or {}, sort_keys=True)
        return self._cache.get(key, lambda: self.client.get(path, params))

    def _invalidate_final_events(self, request_id: str | None = None) -> None:
        with self._final_lock:
            self._final_generation += 1
            if request_id is None:
                self._final_events.clear()
            else:
                self._final_events.pop(request_id, None)

    def _detail(self, request_id: str) -> Any:
        # 상세/증거는 매번 원천의 보존 상태와 권한을 확인한다.
        try:
            return self.client.get(f"/api/requests/{request_id}")
        except (RuntimeNotFound,RuntimeWindowIncomplete):
            self._invalidate_final_events(request_id)
            raise
        except (RuntimeUnauthorized, RuntimeUnavailable):
            self._invalidate_final_events()
            raise

    def _gateway_events(self) -> EventBatch:
        # 동시 목록 갱신을 직렬화해 오래된 목록/상세가 새 캐시를 덮지 못하게 한다.
        with self._events_lock:
            with self._final_lock:
                generation = self._final_generation
            try:
                # 권한 변경과 삭제를 TTL 대기 없이 확인한다.
                listed = self.client.get("/api/requests", {"limit": self.REQUEST_LIMIT, "include_records": 1})
            except (RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable):
                self._invalidate_final_events()
                raise
            views = listed.get("requests", []) if isinstance(listed, dict) else []
            active_ids = {v.get("request_id") for v in views[:self.REQUEST_LIMIT] if isinstance(v, dict)
                          and isinstance(v.get("request_id"), str) and _REQUEST_ID.fullmatch(v["request_id"])}
            with self._final_lock:
                self._final_events = {rid: hit for rid, hit in self._final_events.items()
                                      if rid in active_ids and time.monotonic() - hit[0] < self.FINAL_EVENT_TTL}
            out: list[Any] = []
            detail_window_limited=False
            def fetch(rid: str) -> tuple[Any, Exception | None]:
                with self._final_lock:
                    hit = self._final_events.get(rid)
                if hit is not None:
                    return hit[1], None
                try:
                    detail = self._detail(rid)
                except (RuntimeNotFound, RuntimeWindowIncomplete) as error:
                    return None, error
                record = pick_gateway_record(detail.get("gateway_records", []) if isinstance(detail, dict) else [])
                event = gateway_event(record) if record is not None else detail
                if record is not None and record.get("phase") == "final":
                    with self._final_lock:
                        if generation == self._final_generation:
                            self._final_events[rid] = (time.monotonic(), event)
                return event, None

            valid = list(dict.fromkeys(v.get("request_id") for v in views[:self.REQUEST_LIMIT]
                         if isinstance(v, dict) and isinstance(v.get("request_id"), str)
                         and _REQUEST_ID.fullmatch(v["request_id"])))
            inline = listed.get("gateway_records") if isinstance(listed, dict) else None
            if isinstance(listed, dict) and listed.get("detail_level") == "summary":
                details = {view["request_id"]: (self._with_connection_target(gateway_event(record_from_request_summary(view))), None)
                           for view in views[:self.REQUEST_LIMIT]
                           if isinstance(view, dict) and view.get("request_id") in active_ids}
            elif isinstance(inline, dict):
                # New Gateways return records from the very same fresh bounded
                # list read. Prefer them over cached finals and detail fanout.
                details = {}
                for rid in valid:
                    records = inline.get(rid)
                    if (not isinstance(records, list) or not records
                            or any(not isinstance(record, dict) or record.get("request_id") != rid
                                   for record in records)):
                        self._invalidate_final_events(rid)
                        details[rid] = (None, RuntimeWindowIncomplete(rid))
                        continue
                    record = pick_gateway_record(records)
                    if record is None:
                        self._invalidate_final_events(rid)
                    details[rid] = ((gateway_event(record), None) if record is not None
                                    else (None, RuntimeWindowIncomplete(rid)))
            else:
                # Older Gateways ignore the optional flag. Retain their existing
                # fresh-authorized list + bounded event-only detail cache path.
                with ThreadPoolExecutor(max_workers=self.DETAIL_WORKERS) as pool:
                    details = dict(zip(valid, pool.map(fetch, valid)))
            for view in views[:self.REQUEST_LIMIT]:
                rid = view.get("request_id") if isinstance(view, dict) else None
                if not isinstance(rid, str) or not _REQUEST_ID.fullmatch(rid):
                    out.append(view)
                    continue
                event, error = details[rid]
                if error is not None:
                    if isinstance(error, RuntimeWindowIncomplete):
                        detail_window_limited = True
                    continue
                out.append(event)
            window=_d(listed.get('window')) if isinstance(listed,dict) else {}
            listed_cut=window['truncated'] if isinstance(window.get('truncated'),bool) else len(views)>=self.REQUEST_LIMIT
            cut=detail_window_limited or listed_cut
            lower=window.get('counts_lower_bound') is True
            return EventBatch(out, truncated=cut, source_windows={
                "gateway": {"returned": len(out), "total":_int(window.get("total_lower_bound")) if not lower else None, "limit": self.REQUEST_LIMIT,
                            "truncated": cut,
                            **({'total_lower_bound':_int(window.get('total_lower_bound')) or len(views)} if lower else {})}})

    def _observation_events(self, *, evidence: bool = False) -> EventBatch:
        def read(params):
            if evidence:
                if self._evidence_client is None:
                    raise RuntimeUnauthorized("missing evidence client")
                return self._evidence_client.get("/api/observations/evidence", params)
            return self._get("/api/observations", params)

        out: list[Any] = []
        windows: dict[str, dict[str, Any]] = {}
        for source in ("hubble", "tetragon", "management_listener", "engine_health"):
            try:
                payload = read({"source": source})
            except RuntimeNotFound:
                if source!="engine_health":raise
                # Older Gateways can lack this new observation source. Its
                # coverage stays unknown while existing event feeds remain readable.
                payload = {}
            records = payload.get("observations", []) if isinstance(payload, dict) else []
            rule_cut = False
            rule_history_limited = False
            limit = 50
            if source == "tetragon":
                # Keep the general feed, then reserve ten recent observations
                # per checklist rule within Gateway's protected 4MiB/4096-row
                # tail. New Gateways batch five rules into one tail read; older
                # ones retain their exact rule_id filter and parallel fanout.
                rules = sorted({rule for check in CHECKS for rule in check["rules"]
                                if rule.startswith("TG-")})
                limit += 10 * len(rules)
                capabilities = _d(_d(payload.get("window")).get("rule_groups")) if isinstance(payload, dict) else {}
                grouped = capabilities.get("max_rules") == 5 and capabilities.get("per_rule_limit") == 10
                groups = [rules[i:i + 5] for i in range(0, len(rules), 5)] if grouped else [[r] for r in rules]
                def fetch_rules(group):
                    return read({"source": source,
                                     "rule_ids" if grouped else "rule_id": ",".join(group)})
                if len(groups) == 1:
                    group_payloads = [fetch_rules(groups[0])]
                else:
                    with ThreadPoolExecutor(max_workers=5) as pool:
                        group_payloads = list(pool.map(fetch_rules, groups))
                rule_payloads = [extra for group, extra in zip(groups, group_payloads) for _ in group]
                base_records = records
                records = []
                seen: set[str] = set()
                for record in base_records:
                    if isinstance(record, dict):
                        key = observation_event(record)["event_id"]
                        if key in seen:
                            continue
                        seen.add(key)
                    records.append(record)
                for rule, extra in zip(rules, rule_payloads):
                    candidates = extra.get("observations", []) if isinstance(extra, dict) else []
                    candidates = [r for r in candidates if isinstance(r, dict)
                                  and r.get("source") == source and r.get("rule_id") == rule]
                    rule_window = _d(extra.get("window")) if isinstance(extra, dict) else {}
                    counts = _d(extra.get("counts")) if isinstance(extra, dict) else {}
                    rule_total = _int(_d(counts.get("rule_id")).get(rule)) if grouped else _int(counts.get("total"))
                    rule_history_limited |= (rule_window.get("truncated") is True
                                             or rule_window.get("counts_lower_bound") is True)
                    for record in candidates[:10]:
                        key = observation_event(record)["event_id"]
                        if key not in seen:
                            records.append(record)
                            seen.add(key)
                    represented = sum(isinstance(r, dict) and r.get("source") == source
                                      and r.get("rule_id") == rule for r in records)
                    rule_cut |= len(candidates) > represented or (rule_total is not None and rule_total > represented)
                records.sort(key=lambda r: (str(r.get("observed_at", "")), observation_event(r)["event_id"])
                             if isinstance(r, dict) else ("", ""), reverse=True)
            for record in records:
                event = observation_event(record) if isinstance(record, dict) else record
                if isinstance(event, dict) and isinstance(payload, dict) and payload.get("detail_level") == "summary":
                    event = self._with_connection_target(event)
                out.append(event)
            total = _int(_d(payload.get("counts")).get("total")) if isinstance(payload, dict) else None
            window=_d(payload.get('window')) if isinstance(payload,dict) else {}
            lower=window.get('counts_lower_bound') is True or window.get('truncated') is True
            lower = lower or rule_history_limited or (total is not None and total < len(records))
            windows[source] = {"returned": len(records), "total": None if lower else total, "limit": limit,
                               "truncated": True if lower or rule_cut else total > len(records) if total is not None else None,
                               **({'total_lower_bound':max(total, len(records))} if lower and total is not None else {})}
        return EventBatch(out, truncated=any(w["truncated"] is True for w in windows.values()), source_windows=windows)

    def events(self) -> EventBatch:
        gateway = self._gateway_events()
        observations = self._observation_events()
        return EventBatch(gateway.candidates + observations.candidates,
                          truncated=gateway.truncated or observations.truncated,
                          source_windows={**gateway.source_windows, **observations.source_windows})

    def evidence_events(self) -> EventBatch:
        gateway = self._gateway_events()
        observations = self._observation_events(evidence=True)
        return EventBatch(gateway.candidates + observations.candidates,
                          truncated=gateway.truncated or observations.truncated,
                          source_windows={**gateway.source_windows, **observations.source_windows})

    def evidence_detail(self, request_id: str) -> DetailResult:
        if self._evidence_client is None:
            raise RuntimeUnauthorized("missing evidence client")
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        detail = self._evidence_client.get(f"/api/requests/{request_id}/evidence")
        record = pick_gateway_record(detail.get("gateway_records", []))
        return DetailResult(event=gateway_event(record) if record is not None else None,
                            detail=request_detail_doc(detail))

    def request_detail(self, request_id: str) -> DetailResult:
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        detail = self._detail(request_id)
        record = pick_gateway_record(detail.get("gateway_records", []))
        if detail.get("detail_level") == "summary" and isinstance(detail.get("final_state"), dict):
            record = record_from_request_summary(detail["final_state"])
        event = gateway_event(record) if record is not None else None
        if event is not None and detail.get("detail_level") == "summary":
            event = self._with_connection_target(event)
        return DetailResult(
            event=event,
            detail=request_detail_doc(detail) if isinstance(detail, dict) else detail,
        )

    def request_evidence(self, request_id: str) -> bytes:
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        if self._evidence_client is None:
            raise RuntimeUnavailable("request evidence export credential is unavailable")
        try:
            return self._evidence_client.get_bytes(f"/api/requests/{request_id}/evidence")
        except (RuntimeNotFound,RuntimeWindowIncomplete):
            self._invalidate_final_events(request_id)
            raise
        except (RuntimeUnauthorized, RuntimeUnavailable):
            self._invalidate_final_events()
            raise

    def summary(self) -> Summary:
        data = self._get("/api/summary")
        if not isinstance(data, dict) or not isinstance(raw := data.get("counts"), dict):
            raise RuntimeInvalidResponse("invalid request summary")
        counts = {outcome: raw.get(result, 0) for result, outcome in SUMMARY_RESULT_TO_OUTCOME.items()}
        counts["unknown"] = data.get("incomplete", 0)
        total = data.get("total")
        if any(type(value) is not int or value < 0 for value in (*counts.values(), total)):
            raise RuntimeInvalidResponse("invalid request summary counts")
        corrupt = data.get("corrupt_lines")
        corrupt_total = sum(v for v in corrupt.values() if isinstance(v, int)) if isinstance(corrupt, dict) else None
        return Summary(
            counts=counts,
            total=total,
            corrupt_lines=corrupt_total,
            generated_at=_str_or_none(data.get("generated_at")),
            counts_lower_bound=_d(data.get("window")).get("counts_lower_bound") is True,
            history_truncated=_d(data.get("window")).get("truncated") is True,
        )

    def status(self) -> Any:
        try:
            target = self._get("/api/target")
        except RuntimeNotFound:
            target = None  # target 지원 전 Gateway
        return runtime_status(
            self._get("/api/status"),
            self._get("/api/policy"),
            self._get("/api/collectors"),
            target=target,
            summary=self._get("/api/summary"),
            revalidation=self._get("/api/revalidation"),
            observations=self._observation_counts(),
            baseline=self._get("/api/baseline"),
        )

    def _observation_counts(self) -> Any:
        try:
            return self._get("/api/observations", {"counts_only": "1"})
        except RuntimeUnavailable as error:
            if str(error) != "HTTP 400":
                raise
            return self._get("/api/observations")  # older Gateway

    def phase_timeline(self) -> dict[str, Any]:
        return self._get("/api/phase-timeline")

    def tetragon_status(self) -> dict[str, Any]:
        try:
            return self._get("/api/tetragon-status")
        except RuntimeNotFound:
            return {"schema_version": "runtime-tetragon-state/1.0", "state": "not_configured", "fresh": False,
                    "error": "연결된 Gateway가 Tetragon 상태 조회를 지원하지 않습니다"}

    def gpu_status(self) -> dict[str, Any]:
        try:
            return self._get("/api/gpu-status")
        except RuntimeNotFound:
            return {"schema_version": "runtime-gpu-status/1.0", "state": "not_configured", "fresh": False, "gpus": []}

    def lab_report(self) -> Any:
        return lab_report_doc(self._get("/api/lab-report"))

    def revalidation(self) -> list[Any]:
        data = self._get("/api/revalidation")
        items = data.get("requests", []) if isinstance(data, dict) else []
        return [revalidation_request(i) if isinstance(i, dict) else i for i in items]

    def ping(self) -> str:
        try:
            self.client.get("/api/summary")
        except RuntimeUnauthorized:
            return "unauthorized"
        except RuntimeUnavailable:
            return "disconnected"
        return "connected"

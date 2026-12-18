"""요청 상세, 재검증 및 실험 보고서를 플랫폼 형식으로 변환한다."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from .runtime_events import (
    DETAIL_SCHEMA,
    LAB_SCHEMA,
    REVALIDATION_SCHEMA,
    _HEX64,
    _bool,
    _cache_isolation_request,
    _d,
    _int,
    _l,
    _local_id,
    _policy_ref,
    _str_or_none,
    gateway_outcome,
    grade,
    pick_gateway_record,
    record_from_request_summary,
)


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


def _kv_reuse(detail, final):
    counts = detail.get("kv_prefix_reuse")
    auth = _d(final.get("auth"))
    fields = {"same_principal_blocks", "cross_principal_blocks", "source_unknown_blocks"}
    if (detail.get("detail_level") == "summary" or detail.get("backend_kind") != "vllm"
            or final.get("backend_kind") != "vllm" or final.get("phase") != "final"
            or auth.get("state") != "authenticated" or _local_id(auth.get("principal_id")) is None
            or not detail.get("request_id") or final.get("request_id") != detail["request_id"]
            or not isinstance(counts, dict) or set(counts) != fields
            or not all(type(n) is int and n >= 0 for n in counts.values()) or sum(counts.values()) >= 16384):
        return {}
    return {"kv_prefix_reuse": counts}


KV_REASONS = {'producer_unverified', 'request_context_unverified', 'request_records_ambiguous', 'audit_not_configured', 'audit_record_missing', 'audit_context_mismatch', 'audit_window_incomplete', 'audit_hits_invalid_or_clipped', 'audit_read_failed', 'request_window_incomplete', 'audit_records_ambiguous'}


def _kv_reuse_reason(detail, final):
    reason = detail.get("kv_prefix_reuse_reason")
    auth = _d(final.get("auth"))
    if (isinstance(reason, str) and reason in KV_REASONS and detail.get("detail_level") != "summary"
            and detail.get("backend_kind") == final.get("backend_kind") == "vllm"
            and final.get("phase") == "final" and final.get("request_id") == detail.get("request_id")
            and auth.get("state") == "authenticated" and _local_id(auth.get("principal_id")) is not None):
        return {"kv_prefix_reuse_reason": reason}
    return {}


def _dashboard_attribution(value):
    """Keep file identity and operation timestamps in the original evidence export."""
    if not isinstance(value, dict) or not isinstance(value.get("entries"), list):
        return value

    def project(match):
        if not isinstance(match, dict) or match.get("audit_event") not in ("byul.file.read", "byul.file.write"):
            return match
        return {k: v for k, v in match.items() if k not in ("target_sha256", "access", "pod_uid", "started_at")}

    entries = []
    for row in value["entries"]:
        ev = row.get("attribution_evidence") if isinstance(row, dict) else None
        if isinstance(ev, dict) and isinstance(ev.get("plugin_matches"), list) and "plugin_match" in ev:
            row = {**row, "attribution_evidence": {
                **ev, "plugin_match": project(ev["plugin_match"]),
                "plugin_matches": [project(match) for match in ev["plugin_matches"]],
            }}
        entries.append(row)
    return {**value, "entries": entries}


def request_detail_doc(detail: dict[str, Any]) -> dict[str, Any]:
    records = [r for r in _l(detail.get("gateway_records")) if isinstance(r, dict)]
    final = pick_gateway_record(records) or {}
    if detail.get("detail_level") == "summary" and isinstance(detail.get("final_state"), dict):
        final = record_from_request_summary(detail["final_state"])
    decision = _d(final.get("decision"))
    request = _d(final.get("request"))
    context = request.get("context")
    auth = _d(final.get("auth")) if final.get("phase") == "final" and final.get("request_id") == detail.get("request_id") else {}
    group_id = (
        _local_id(auth.get("group_id"))
        if auth.get("state") == "authenticated" and _local_id(auth.get("principal_id"))
        else None
    )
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
    tetragon_attribution = _dashboard_attribution(detail.get("tetragon_attribution"))
    request_id = str(detail.get("request_id") or final.get("request_id"))
    raw_receipts = [r for r in _l(detail.get("engine_receipts")) if isinstance(r, dict)]
    receipts = [r for r in raw_receipts if r.get("request_id") == request_id]
    receipt_mismatch = bool(raw_receipts) and not receipts
    live = _d(detail.get("engine_live"))
    corrupt = _d(detail.get("corrupt_lines"))
    state = "unknown" if receipt_mismatch else detail.get("evidence_state")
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
            **_kv_reuse(detail, final),
            **_kv_reuse_reason(detail, final),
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
            "principal_id": _str_or_none(auth.get("principal_id")) if auth.get("state") == "authenticated" else None,
            **({"group_id": group_id} if group_id is not None else {}),
            "roles": [str(r) for r in _l(auth.get("roles"))] if auth.get("state") == "authenticated" else [],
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
        "evidence_summary": "같은 요청의 엔진 수신 근거를 확인하지 못했습니다." if receipt_mismatch else _str_or_none(detail.get("evidence_summary")),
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

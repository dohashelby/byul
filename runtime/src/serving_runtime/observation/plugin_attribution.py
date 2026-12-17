"""Correlate Tetragon events with engine audit plugin spans and sys.audit records (Plan 05 §9)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
from typing import Any

from serving_runtime.common.request_ids import (
    sglang_rid_from_gateway_final as sglang_rid_from_gateway_final,
    tagged_vllm_batch_id,
    validated_sglang_response_rid as validated_sglang_response_rid,
)
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.enforcement.process_events import tetragon_event_category
from serving_runtime.observation.audit_health import audit_drop_coverage
from serving_runtime.observation.engine_audit_bundle import (
    load_engine_audit_bundle as load_engine_audit_bundle,
    load_engine_audit_records as load_engine_audit_records,
)
from serving_runtime.observation.identity_scope import pod_matches_filter as pod_matches_filter
from serving_runtime.observation.incident_clock import (
    IncidentClockWindow as IncidentClockWindow,
    clock_gap_window as clock_gap_window,
)
from serving_runtime.observation.relay_gaps import read_slots_from_dir as read_slots_from_dir
from serving_runtime.observation.window_reader import (
    WindowReadOptions as WindowReadOptions,
    make_stage_latency_filter as make_stage_latency_filter,
    read_engine_audit_window as read_engine_audit_window,
    read_gateway_candidates_window as read_gateway_candidates_window,
)

from .audit_candidates import (
    request_id_variants as _id_variants,
    CandidateIndex as _CandidateIndex,
    candidate_index as _candidate_index,
    audit_ids_match as _ids_match,
    resolve_candidates as _resolve_candidates,
    coverage_degraded as _coverage_degraded,
)
from .stage_latency import (
    is_valid_clock_sample_for_window as is_valid_clock_sample_for_window,
    widen_engine_window as widen_engine_window,
    collect_long_stage_hits as _collect_long_stage_hits,
    build_latency_verdict as _build_latency_verdict,
    query_stage_latency_window as query_stage_latency_window,
)


_SYS_AUDIT_SLACK = timedelta(seconds=1.0)
_SLOT_LOOKBACK = timedelta(seconds=60.0)


def _event_process_ids(event: dict[str, Any]) -> tuple[int | None, int | None]:
    proc = event.get("process")
    pid = proc.get("pid") if isinstance(proc, dict) else event.get("pid")
    tid = proc.get("tid") if isinstance(proc, dict) else event.get("tid")
    pid_val = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    tid_val = tid if isinstance(tid, int) and not isinstance(tid, bool) else None
    return pid_val, tid_val


def _sys_audit_category(audit_event: object) -> str | None:
    if not isinstance(audit_event, str) or not audit_event:
        return None
    if audit_event == "os.system" or audit_event.startswith(("subprocess.", "os.exec", "os.posix_spawn")):
        return "exec"
    if audit_event.startswith("socket.connect"):
        return "connect"
    return None


def _finalize_matches(
    by_req: dict[str, dict[str, Any]],
    *,
    coverage: dict[str, Any] | None = None,
    force_candidates: bool = False,
    include_relay_gap: bool = True,
) -> dict[str, Any] | None:
    if not by_req:
        return None
    ordered = [by_req[key] for key in sorted(by_req)]
    degraded = _coverage_degraded(coverage, include_relay_gap=include_relay_gap)
    if len(ordered) == 1 and not degraded and not force_candidates:
        return {"tier": "plugin_matched", "plugin_match": ordered[0], "plugin_matches": ordered}
    extra = {"reason": "degraded_coverage"} if (len(ordered) == 1 and degraded) else {}
    return {"tier": "plugin_candidates", "plugin_match": None, "plugin_matches": ordered, **extra}


def _exec_audit_key(event: dict[str, Any]) -> tuple[int, str] | None:
    event_type = event.get("event_type") or event.get("kind")
    process = event.get("process")
    if event_type != "process_exec" or not isinstance(process, dict):
        return None
    parent, binary = process.get("parent"), process.get("binary")
    pid = parent.get("pid") if isinstance(parent, dict) else None
    executable = Path(binary).name if isinstance(binary, str) and binary else ""
    if type(pid) is int and pid > 0 and executable:
        return pid, executable
    return None


def _stage_refs(row):
    refs = {key: row[key] for key in ("batch_tick", "stage_id")
            if type(row.get(key)) is int and row[key] > 0}
    stage = row.get("active_stage")
    if stage in ("chat_template_render", "tokenize", "tool_parser", "tool_parser_streaming",
                 "grammar_compile", "vllm_execute_model", "sglang_run_batch", "sglang_batch_tokenize"):
        refs["stage"] = stage
    return refs


def _non_request_reason(row):
    if row.get("scope") == "batch":
        return "batch_scope"
    if row.get("scope") != "request":
        return "non_request_scope"
    if (row.get("batch_request_ids") is not None or row.get("batch_tick") is not None
            or row.get("batch_complete") is not None):
        return "incomplete_batch"
    return None


def _match_sys_audit(
    audit_records: list[dict[str, Any]],
    index: _CandidateIndex,
    pod_uid: str | None,
    pid: int | None,
    tid: int | None,
    earliest: datetime,
    latest: datetime,
    *,
    executable: str | None = None,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    by_req: dict[str, dict[str, Any]] = {}
    reason = None
    event_category = "exec" if executable is not None else "connect"
    for rec in audit_records:
        if rec.get("record_kind") != "sys_audit":
            continue
        if _sys_audit_category(rec.get("audit_event")) != event_category:
            continue
        if not _ids_match(rec, pod_uid, pid, tid):
            continue
        rec_time = timestamp(rec.get("wall"))
        if rec_time is not None and not earliest - _SYS_AUDIT_SLACK <= rec_time <= latest + _SYS_AUDIT_SLACK:
            continue
        if event_category == "exec":
            detail = rec.get("detail")
            if not pod_uid or rec.get("pod_uid") != pod_uid:
                continue
            if not isinstance(detail, dict) or not detail.get("executable"):
                reason = reason or "unresolved_audit"
                continue
            if detail["executable"] != executable:
                continue
        if rec_time is None:
            reason = reason or "unresolved_audit"
            continue
        scope_reason = _non_request_reason(rec)
        if scope_reason == "batch_scope":
            reason = scope_reason
            member_ids = rec.get("batch_request_ids")
            if not isinstance(member_ids, list) or not member_ids:
                continue
            matches = []
            engine = rec.get("engine")
            for member in member_ids:
                if not isinstance(member, str):
                    continue
                resolved = _resolve_candidates({"request_id": member, "engine": engine}, index)
                if not resolved and engine == "vllm":
                    # Older collectors stripped the completion prefix before writing the batch.
                    resolved = _resolve_candidates({"request_id": tagged_vllm_batch_id(member), "engine": engine}, index)
                matches.extend(resolved)
        elif scope_reason:
            reason = reason or scope_reason
            continue
        else:
            if not rec.get("request_id"):
                reason = reason or "unresolved_audit"
                continue
            matches = _resolve_candidates(rec, index)
            if not matches:
                # An unrelated ID with no candidate is distinct from an ID pair
                # that would select a request if one of its fields were ignored.
                partial = any(
                    _resolve_candidates({"engine": rec.get("engine"), key: rec[key]}, index)
                    for key in ("request_id", "external_request_id", "gateway_request_id")
                    if rec.get(key) is not None
                )
                reason = reason or ("conflicting_audit_ids" if partial else "unresolved_audit")
        for cand in matches:
            if cand["request_id"] in by_req:
                continue
            by_req[cand["request_id"]] = {
                "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                "source": "sys_audit", "audit_event": rec.get("audit_event"), **_stage_refs(rec),
                "pid": rec.get("pid"), "tid": rec.get("tid"),
                "wall": rec.get("wall"), "plugin_sha256": rec.get("plugin_sha256"),
            }
    return by_req, reason


def _match_sync_stage_slot(
    audit_records: list[dict[str, Any]],
    index: _CandidateIndex,
    pod_uid: str | None,
    pid: int | None,
    event: dict[str, Any],
    earliest: datetime,
    latest: datetime,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Match a process exit / crash event to all synchronous mmap slots still in state='entered'."""
    by_req: dict[str, dict[str, Any]] = {}
    reason = None
    container_id = event.get("container_id")
    identity = event.get("identity")
    verified_id = identity.get("container_id") if isinstance(identity, dict) else None
    if not pod_uid or pid is None or not isinstance(container_id, str) or not container_id:
        return by_req, reason
    if verified_id is not None and (not isinstance(verified_id, str) or verified_id.split("://")[-1] != container_id.split("://")[-1]):
        return by_req, reason
    started = timestamp(event.get("container_started_at"))
    for rec in audit_records:
        if rec.get("record_kind") != "sync_stage_slot" or rec.get("state") != "entered":
            continue
        if rec.get("pod_uid") != pod_uid or rec.get("pid") != pid:
            continue
        entered_at = timestamp(rec.get("wall"))
        if entered_at is None or entered_at > latest or entered_at < earliest - _SLOT_LOOKBACK:
            continue
        if rec.get("container_id"):
            if rec["container_id"] != container_id:
                continue
        elif not event.get("container_name") or rec.get("container_name") != event["container_name"] or started is None or entered_at < started:
            continue
        origin_ns = rec.get("_slot_origin_node_time_ns")
        stale_copy = bool(rec.get("_slot_relay_meta_error"))
        if isinstance(origin_ns, int) and not isinstance(origin_ns, bool):
            if datetime.fromtimestamp(origin_ns / 1_000_000_000.0, tz=timezone.utc) < latest:
                stale_copy = True
        matches = _resolve_candidates(rec, index)
        if not matches:
            reason = reason or "unresolved_audit"
        if "scope" in rec:
            reason = reason or _non_request_reason(rec)
        if stale_copy:
            reason = reason or "slot_copy_predates_event"
        for cand in matches:
            if cand["request_id"] in by_req:
                continue
            by_req[cand["request_id"]] = {
                "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                "source": "sync_stage_slot", "stage": rec.get("stage"),
                "slot_state": rec.get("state"), "pid": rec.get("pid"), "tid": rec.get("tid"),
                "entered_wall": rec.get("wall"), "plugin_sha256": rec.get("plugin_sha256"),
                **_stage_refs(rec),
            }
    return by_req, reason


def _has_process_slot_overflow(
    audit_records: list[dict[str, Any]],
    pod_uid: str | None,
    pid: int | None,
    earliest: datetime,
    latest: datetime,
) -> bool:
    if pid is None:
        return False
    for rec in audit_records:
        if rec.get("record_kind") != "slot_overflow" or rec.get("pid") != pid:
            continue
        rec_pod = rec.get("pod_uid")
        if pod_uid and rec_pod != pod_uid:
            continue
        ov_time = timestamp(rec.get("wall"))
        if ov_time is None or (earliest - _SLOT_LOOKBACK <= ov_time <= latest + _SYS_AUDIT_SLACK):
            return True
    return False


_FILE_ACTIONS = {
    ("TG-CODE-01", "open"): "read",
    ("TG-SECRET-01", "read"): "read",
    ("TG-ASSET-01", "write"): "write",
    ("TG-ASSET-02", "write"): "write",
}


def _match_file_io(
    event: dict[str, Any], records: list[dict[str, Any]], index: _CandidateIndex,
    earliest: datetime, latest: datetime,
) -> dict[str, dict[str, Any]]:
    """Require one completed I/O on the observed node. Never use generic open as proof."""
    identity, pid, path = event.get("identity"), event.get("container_pid"), event.get("path")
    rule, access = event.get("rule_id"), event.get("access")
    at = timestamp(event.get("observed_at"))
    if (event.get("source") != "tetragon" or event.get("action_mode") != "monitor"
            or any(event.get(key, "file_access") != "file_access" for key in ("event_type", "event_kind"))
            or not isinstance(rule, str) or not isinstance(access, str)
            or (rule == "TG-CODE-01" and event.get("code_load_verdict") != "detected")
            or not isinstance(identity, dict) or identity.get("state") != "confirmed"
            or type(pid) is not int or pid <= 0
            or type(identity.get("ns_pid", pid)) is not int or identity.get("ns_pid", pid) != pid
            or not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or path == "/" or ".." in path.split("/")
            or "\x00" in path or str(Path(path)) != path or not at or not earliest <= at <= latest):
        return {}
    operation = _FILE_ACTIONS.get((rule, access))
    pod = identity.get("pod_uid")
    if not operation or not isinstance(pod, str) or not pod:
        return {}
    try:
        digest = hashlib.sha256(path.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return {}
    found = {}
    for rec in records:
        detail = rec.get("detail")
        if (rec.get("record_kind") != "sys_audit" or rec.get("audit_event") != "byul.file." + operation
                or type(rec.get("pid")) is not int or rec["pid"] != pid or rec.get("pod_uid") != pod
                or not isinstance(detail, dict) or detail.get("target_sha256") != digest
                or detail.get("access") != operation):
            continue
        start, end = timestamp(detail.get("started_at")), timestamp(rec.get("wall"))
        if not start or not end or start > end:
            return {}
        if not start <= at <= end:
            continue
        if end - start > timedelta(seconds=5):
            return {}
        # Overlapping I/O from a batch, background worker or second request is ambiguous.
        if found or _non_request_reason(rec) or not rec.get("request_id"):
            return {}
        candidates = _resolve_candidates(rec, index)
        if len(candidates) != 1:
            return {}
        candidate = candidates[0]
        rid, upstream = candidate.get("request_id"), candidate.get("upstream_request_id")
        if (not isinstance(rid, str) or not rid or not isinstance(upstream, str) or not upstream
                or rec.get("gateway_request_id") not in (None, rid, upstream)):
            return {}
        if rec.get("engine") != "sglang" and not {rid, upstream}.intersection(_id_variants(rec["request_id"])):
            return {}
        found[rid] = {
            "request_id": rid, "upstream_request_id": upstream, "source": "sys_audit",
            "audit_event": rec["audit_event"], "access": operation, "target_sha256": digest,
            "pid": pid, "pod_uid": pod, "started_at": detail["started_at"], "wall": rec["wall"],
            "plugin_sha256": rec.get("plugin_sha256"), **_stage_refs(rec),
        }
    return found


def build_plugin_attribution_evidence(
    event: dict[str, Any],
    candidates: list[dict[str, Any]],
    audit_records: list[dict[str, Any]],
    earliest: datetime | None,
    latest: datetime | None,
    *,
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Match a Tetragon event against engine sys.audit events and sync slots."""
    if earliest is not None and latest is not None and not (coverage or {}).get("dropped_span_reports"):
        if loss := audit_drop_coverage(audit_records, earliest, latest):
            coverage = {**(coverage or {}), **loss}
    cov_extra = {"coverage": coverage} if coverage is not None else {}
    if not candidates or earliest is None or latest is None:
        return {"tier": "time_window_only", "plugin_match": None, "plugin_matches": [], **cov_extra}
    if not audit_records:
        tier = "insufficient_coverage" if _coverage_degraded(coverage) else "time_window_only"
        return {"tier": tier, "plugin_match": None, "plugin_matches": [], **cov_extra}
    identity = event.get("identity")
    pod_uid = identity.get("pod_uid") if isinstance(identity, dict) else None
    pid, tid = _event_process_ids(event)
    index = _candidate_index(candidates)
    event_category = "file" if event.get("kind") == "file_access" else tetragon_event_category(event)

    exec_key = _exec_audit_key(event) if event_category == "exec" else None
    audit_pid, audit_tid, executable = (exec_key[0], None, exec_key[1]) if exec_key else (pid, tid, None)
    sys_matches, reason = {}, None
    if event_category == "file":
        sys_matches = _match_file_io(event, audit_records, index, earliest, latest)
    elif event_category == "connect" or exec_key is not None:
        sys_matches, reason = _match_sys_audit(
            audit_records, index, pod_uid, audit_pid, audit_tid, earliest, latest,
            executable=executable,
        )
    elif event_category == "exit":
        ns_pid = event.get("container_pid")
        pid = ns_pid if type(ns_pid) is int and ns_pid > 0 else None
        sys_matches, reason = _match_sync_stage_slot(audit_records, index, pod_uid, pid, event, earliest, latest)
        if _has_process_slot_overflow(audit_records, pod_uid, pid, earliest, latest):
            reason = "slot_overflow"
    if coverage and coverage.get("relay_gap_overlap"):
        reason = reason or "relay_gap_overlap"
    if isinstance(identity, dict) and identity.get("state") not in (None, "confirmed"):
        reason = reason or "unresolved_audit"
    if len(index[0]) != len(candidates) or any(c.get("duplicate_candidate") for c in candidates):
        reason = "duplicate_candidate"
    if len(sys_matches) > 1:
        reason = reason or "multiple_requests"
    hit = _finalize_matches(
        sys_matches, coverage=coverage, force_candidates=reason is not None, include_relay_gap=False,
    )
    if hit is not None:
        if reason:
            hit["reason"] = reason
        return {**hit, **cov_extra}

    oldest_dt = timestamp(coverage.get("oldest_record_wall")) if isinstance(coverage, dict) else None
    if oldest_dt is not None and earliest < oldest_dt:
        return {
            "tier": "insufficient_coverage",
            "reason": "event_before_oldest_audit_record",
            "plugin_match": None,
            "plugin_matches": [],
            **cov_extra,
        }
    return {"tier": "time_window_only", "plugin_match": None, "plugin_matches": [],
            **({"reason": reason} if reason else {}), **cov_extra}

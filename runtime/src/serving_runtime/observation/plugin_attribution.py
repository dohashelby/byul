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
) -> tuple[dict[str, dict[str, Any]], bool]:
    by_req: dict[str, dict[str, Any]] = {}
    batch_scope = False
    event_category = "exec" if executable is not None else "connect"
    for rec in audit_records:
        if rec.get("record_kind") != "sys_audit" or rec.get("scope") not in ("request", "batch"):
            continue
        if _sys_audit_category(rec.get("audit_event")) != event_category:
            continue
        if not _ids_match(rec, pod_uid, pid, tid):
            continue
        if event_category == "exec":
            detail = rec.get("detail")
            if not pod_uid or rec.get("pod_uid") != pod_uid or not isinstance(detail, dict):
                continue
            if detail.get("executable") != executable:
                continue
        rec_time = timestamp(rec.get("wall"))
        if rec_time is None or rec_time < earliest - _SYS_AUDIT_SLACK or rec_time > latest + _SYS_AUDIT_SLACK:
            continue
        if rec["scope"] == "batch":
            member_ids = rec.get("batch_request_ids")
            if not isinstance(member_ids, list) or not member_ids:
                continue
            batch_scope = True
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
        else:
            matches = _resolve_candidates(rec, index)
        for cand in matches:
            if cand["request_id"] in by_req:
                continue
            by_req[cand["request_id"]] = {
                "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                "source": "sys_audit", "audit_event": rec.get("audit_event"),
                "pid": rec.get("pid"), "tid": rec.get("tid"),
                "wall": rec.get("wall"), "plugin_sha256": rec.get("plugin_sha256"),
            }
    return by_req, batch_scope


def _match_sync_stage_slot(
    audit_records: list[dict[str, Any]],
    index: _CandidateIndex,
    pod_uid: str | None,
    pid: int | None,
    event: dict[str, Any],
    earliest: datetime,
    latest: datetime,
) -> dict[str, dict[str, Any]]:
    """Match a process exit / crash event to all synchronous mmap slots still in state='entered'."""
    by_req: dict[str, dict[str, Any]] = {}
    container_id = event.get("container_id")
    identity = event.get("identity")
    verified_id = identity.get("container_id") if isinstance(identity, dict) else None
    if not pod_uid or pid is None or not isinstance(container_id, str) or not container_id:
        return by_req
    if verified_id is not None and (not isinstance(verified_id, str) or verified_id.split("://")[-1] != container_id.split("://")[-1]):
        return by_req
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
        for cand in _resolve_candidates(rec, index):
            if cand["request_id"] in by_req:
                continue
            by_req[cand["request_id"]] = {
                "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                "source": "sync_stage_slot", "stage": rec.get("stage"),
                "slot_state": rec.get("state"), "pid": rec.get("pid"), "tid": rec.get("tid"),
                "entered_wall": rec.get("wall"), "plugin_sha256": rec.get("plugin_sha256"),
                **({"_stale_slot_copy": True} if stale_copy else {}),
            }
    return by_req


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
        if not start or not end or not start <= at <= end or end - start > timedelta(seconds=5):
            continue
        # Overlapping I/O from a batch, background worker or second request is ambiguous.
        if found or rec.get("scope") != "request" or not rec.get("request_id") or rec.get("batch_request_ids"):
            return {}
        candidates = _resolve_candidates(rec, index)
        if len(candidates) != 1:
            return {}
        candidate = candidates[0]
        rid, upstream = candidate.get("request_id"), candidate.get("upstream_request_id")
        if (not isinstance(rid, str) or not rid or not isinstance(upstream, str) or not upstream
                or rec.get("gateway_request_id") not in (None, rid)):
            return {}
        if rec.get("engine") != "sglang" and not {rid, upstream}.intersection(_id_variants(rec["request_id"])):
            return {}
        found[rid] = {
            "request_id": rid, "upstream_request_id": upstream, "source": "sys_audit",
            "audit_event": rec["audit_event"], "access": operation, "target_sha256": digest,
            "pid": pid, "pod_uid": pod, "started_at": detail["started_at"], "wall": rec["wall"],
            "plugin_sha256": rec.get("plugin_sha256"),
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
    sys_matches, batch_scope = {}, False
    if event_category == "file":
        sys_matches = _match_file_io(event, audit_records, index, earliest, latest)
    elif event_category == "connect" or exec_key is not None:
        sys_matches, batch_scope = _match_sys_audit(
            audit_records, index, pod_uid, audit_pid, audit_tid, earliest, latest,
            executable=executable,
        )
    partials = [sys_matches]
    slot_overflow = False
    if event_category == "exit":
        ns_pid = event.get("container_pid")
        pid = ns_pid if type(ns_pid) is int and ns_pid > 0 else None
        partials.append(_match_sync_stage_slot(audit_records, index, pod_uid, pid, event, earliest, latest))
        slot_overflow = _has_process_slot_overflow(audit_records, pod_uid, pid, earliest, latest)
    stale_slot = False
    combined: dict[str, dict[str, Any]] = {}
    for partial in partials:
        for rid, evidence in partial.items():
            if evidence.pop("_stale_slot_copy", False):
                stale_slot = True
            combined.setdefault(rid, evidence)
    gap_affected = bool(coverage and coverage.get("relay_gap_overlap"))
    hit = _finalize_matches(
        combined,
        coverage=coverage,
        force_candidates=batch_scope or slot_overflow or gap_affected or stale_slot,
        include_relay_gap=False,
    )
    if hit is not None:
        if batch_scope:
            hit["reason"] = "batch_scope"
        if "reason" not in hit and (slot_overflow or gap_affected or stale_slot):
            hit["reason"] = (
                "slot_overflow" if slot_overflow else ("slot_copy_predates_event" if stale_slot else "relay_gap_overlap")
            )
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
    return {"tier": "time_window_only", "plugin_match": None, "plugin_matches": [], **cov_extra}

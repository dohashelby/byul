"""Correlate Tetragon events with engine audit plugin spans and sys.audit records (Plan 05 §9)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from math import isfinite
from pathlib import Path
import re
from typing import Any

from serving_runtime.common.request_ids import sglang_rid_from_gateway_final, tagged_vllm_batch_id, validated_sglang_response_rid
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.enforcement.process_events import tetragon_event_category
from serving_runtime.observation.audit_health import audit_drop_coverage
from serving_runtime.observation.identity_scope import pod_matches_filter as pod_matches_filter
from serving_runtime.observation.incident_clock import IncidentClockWindow, clock_gap_window
from serving_runtime.observation.relay_gaps import (
    RELAY_GAPS_FILENAME,
    read_relay_gap_coverage,
    read_slots_file,
    read_slots_from_dir,
)
from serving_runtime.observation.window_reader import (
    WindowReadOptions,
    make_stage_latency_filter,
    read_engine_audit_window,
    read_gateway_candidates_window,
)


_MAX_FILE_BYTES = 4 * 1024 * 1024
_SYS_AUDIT_SLACK = timedelta(seconds=1.0)
_SLOT_LOOKBACK = timedelta(seconds=60.0)


def _read_jsonl_bounded(path: Path, *, max_file_bytes: int = _MAX_FILE_BYTES) -> tuple[list[dict[str, Any]], bool, int]:
    records: list[dict[str, Any]] = []
    truncated = False
    corrupt_lines = 0
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_file_bytes:
                truncated = True
                handle.seek(size - max_file_bytes)
                handle.readline()
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    row = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    corrupt_lines += 1
                    continue
                if isinstance(row, dict):
                    records.append(row)
    except OSError:
        return [], False, 0
    return records, truncated, corrupt_lines


def _record_wall_time(rec: dict[str, Any]) -> datetime | None:
    for key in ("start_wall", "wall", "end_wall"):
        dt = timestamp(rec.get(key))
        if dt is not None:
            return dt
    return None


def load_engine_audit_bundle(
    engine_audit_path: str | Path | None,
    *,
    max_file_bytes: int = _MAX_FILE_BYTES,
) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    """Load engine audit records + coverage metadata (truncated, corrupt_lines, oldest_record_wall)."""
    if engine_audit_path is None:
        return None
    target = Path(engine_audit_path)
    rows: list[dict[str, Any]] = []
    truncated = False
    corrupt_lines = 0
    if target.exists():
        if target.is_file():
            if target.suffix == ".slots":
                slot_rows, slot_corrupt = read_slots_file(target)
                rows.extend(slot_rows)
                corrupt_lines += slot_corrupt
            else:
                file_rows, file_trunc, file_corrupt = _read_jsonl_bounded(target, max_file_bytes=max_file_bytes)
                rows.extend(file_rows)
                truncated = truncated or file_trunc
                corrupt_lines += file_corrupt
        elif target.is_dir():
            for child in sorted(target.glob("*.jsonl")):
                if child.is_file() and child.name != RELAY_GAPS_FILENAME:
                    file_rows, file_trunc, file_corrupt = _read_jsonl_bounded(child, max_file_bytes=max_file_bytes)
                    rows.extend(file_rows)
                    truncated = truncated or file_trunc
                    corrupt_lines += file_corrupt
            for child in sorted(target.glob("*.slots")):
                if child.is_file():
                    slot_rows, slot_corrupt = read_slots_file(child)
                    rows.extend(slot_rows)
                    corrupt_lines += slot_corrupt
    wall_times = [dt for r in rows if (dt := _record_wall_time(r)) is not None]
    oldest = min(wall_times).isoformat() if wall_times else None
    now_dt = datetime.now(timezone.utc)
    gap_start, gap_end = (min(wall_times), max(wall_times)) if wall_times else (now_dt, now_dt)
    gap_cov = read_relay_gap_coverage(target, start_dt=gap_start, end_dt=gap_end)
    read_errors = int(gap_cov.pop("relay_gap_read_errors", 0))
    coverage = {
        "truncated": truncated,
        "corrupt_lines": corrupt_lines,
        "read_errors": read_errors,
        "oldest_record_wall": oldest,
        "record_count": len(rows),
        **gap_cov,
    }
    return rows, coverage


def load_engine_audit_records(engine_audit_path: str | Path | None) -> list[dict[str, Any]] | None:
    """Load engine audit plugin records from a file or directory (None means disabled)."""
    bundle = load_engine_audit_bundle(engine_audit_path)
    return bundle[0] if bundle is not None else None


def _event_process_ids(event: dict[str, Any]) -> tuple[int | None, int | None]:
    proc = event.get("process")
    pid = proc.get("pid") if isinstance(proc, dict) else event.get("pid")
    tid = proc.get("tid") if isinstance(proc, dict) else event.get("tid")
    pid_val = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    tid_val = tid if isinstance(tid, int) and not isinstance(tid, bool) else None
    return pid_val, tid_val


_INTERNAL_CORE_SUFFIX_RE = re.compile(r"^((?:chatcmpl|cmpl)-.+)-[0-9a-fA-F]{8}$")


def _strip_prefix(req_id: object) -> str | None:
    if not isinstance(req_id, str) or not req_id:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if req_id.startswith(prefix):
            return req_id[len(prefix) :]
    return req_id


def _id_variants(raw: object) -> list[str]:
    """Return ordered lookup variants across Gateway ID, X-Request-Id, external ID, and core internal ID."""
    if not isinstance(raw, str) or not raw:
        return []
    variants: list[str] = [raw]
    match = _INTERNAL_CORE_SUFFIX_RE.match(raw)
    if match:
        ext = match.group(1)
        if ext not in variants:
            variants.append(ext)
        stripped_ext = _strip_prefix(ext)
        if stripped_ext and stripped_ext not in variants:
            variants.append(stripped_ext)
    stripped = _strip_prefix(raw)
    if stripped and stripped not in variants:
        variants.append(stripped)
    return variants


_CandidateIndex = tuple[
    dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]],
]


def _candidate_index(candidates: list[dict[str, Any]]) -> _CandidateIndex:
    exact: dict[str, dict[str, Any]] = {}
    aliases: dict[str, list[dict[str, Any]]] = {}
    native_sglang: dict[str, list[dict[str, Any]]] = {}
    for cand in candidates:
        rid = cand.get("request_id")
        if isinstance(rid, str) and rid:
            exact.setdefault(rid, cand)
        for field in ("request_id", "upstream_request_id", "x_request_id"):
            for key in _id_variants(cand.get(field)):
                bucket = aliases.setdefault(key, [])
                if all(existing.get("request_id") != rid for existing in bucket):
                    bucket.append(cand)
        response_rid = validated_sglang_response_rid(cand.get("sglang_response_rid"))
        if response_rid:
            native_sglang.setdefault(response_rid, []).append(cand)
    return exact, aliases, native_sglang


def _ids_match(record: dict[str, Any], pod_uid: str | None, pid: int | None, tid: int | None) -> bool:
    rec_pod = record.get("pod_uid")
    if pod_uid and rec_pod != pod_uid:
        return False
    rec_pid = record.get("pid")
    rec_tid = record.get("tid")
    if pid is not None and rec_pid != pid:
        return False
    if tid is not None and rec_tid != tid:
        return False
    if pid is None and tid is None:
        return False
    return True


def _resolve_candidates(
    record: dict[str, Any],
    index: _CandidateIndex,
) -> list[dict[str, Any]]:
    exact, aliases, native_sglang = index
    if record.get("engine") == "sglang":
        rid = validated_sglang_response_rid(record.get("request_id"))
        matches = native_sglang.get(rid, []) if rid else []
        if not matches:
            return []
        # A collision with another Gateway alias is still ambiguous.
        return list({cand["request_id"]: cand for cand in (*matches, *aliases.get(rid, []))}.values())
    gw_id = record.get("gateway_request_id")
    if isinstance(gw_id, str) and gw_id in exact:
        return [exact[gw_id]]
    for field in ("gateway_request_id", "external_request_id", "request_id"):
        for key in _id_variants(record.get(field)):
            if key in aliases:
                return aliases[key]
    return []


def _coverage_degraded(coverage: dict[str, Any] | None, *, include_relay_gap: bool = True) -> bool:
    if not isinstance(coverage, dict):
        return False
    return bool(
        coverage.get("dropped_span_reports")
        or coverage.get("truncated")
        or coverage.get("byte_limit_hit")
        or coverage.get("row_limit_hit")
        or coverage.get("corrupt_lines")
        # A full audit scan does not use timestamp order to skip input.
        or (coverage.get("nonmonotonic_timestamps") and coverage.get("stop_at_lower_bound") is not False)
        or coverage.get("incident_clock_unbounded")
        or coverage.get("observation_window_incomplete")
        or coverage.get("gateway_window_incomplete")
        or coverage.get("read_errors")
        or (include_relay_gap and coverage.get("relay_gap_overlap"))
    )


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
    event_category = tetragon_event_category(event)

    exec_key = _exec_audit_key(event) if event_category == "exec" else None
    audit_pid, audit_tid, executable = (exec_key[0], None, exec_key[1]) if exec_key else (pid, tid, None)
    sys_matches, batch_scope = {}, False
    if event_category == "connect" or exec_key is not None:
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


_DEFAULT_LATENCY_STAGES: frozenset[str] = frozenset(
    {"chat_template_render", "tokenize", "tool_parser", "tool_parser_streaming", "grammar_compile"}
)


def _span_duration_ms(rec: dict[str, Any], start_dt: datetime, end_dt: datetime) -> float:
    s_mono = rec.get("start_mono_ns")
    e_mono = rec.get("end_mono_ns")
    if (
        isinstance(s_mono, int)
        and isinstance(e_mono, int)
        and not isinstance(s_mono, bool)
        and not isinstance(e_mono, bool)
        and e_mono >= s_mono
    ):
        return (e_mono - s_mono) / 1_000_000.0
    return max(0.0, (end_dt - start_dt).total_seconds() * 1000.0)


_CLOCK_SAMPLE_SCHEMA = "runtime-node-clock-sample/1.0"
_CLOCK_MAX_WINDOW = timedelta(seconds=30)
_CLOCK_MAX_WIDTH_MS = 5_000
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def is_valid_clock_sample_for_window(
    clock_sample: Any,
    gw_start: datetime,
    gw_end: datetime,
    *,
    expected_node: str | None = None,
    expected_session: str | None = None,
) -> bool:
    if not isinstance(clock_sample, dict) or clock_sample.get("schema_version") != _CLOCK_SAMPLE_SCHEMA:
        return False
    node = clock_sample.get("node")
    if not isinstance(node, str) or not node or (expected_node and node != expected_node):
        return False
    session = clock_sample.get("gateway_observation_session_id")
    ref = clock_sample.get("evidence_sha256")
    if not isinstance(session, str) or not _HEX32_RE.fullmatch(session):
        return False
    if expected_session and session != expected_session:
        return False
    if not isinstance(ref, str) or not _HEX64_RE.fullmatch(ref):
        return False
    vf = timestamp(clock_sample.get("valid_from"))
    sa = timestamp(clock_sample.get("sampled_at"))
    vu = timestamp(clock_sample.get("valid_until"))
    if vf is None or sa is None or vu is None or not (vf <= sa <= vu):
        return False
    if vu - vf > _CLOCK_MAX_WINDOW:
        return False
    lower = clock_sample.get("offset_lower_ms")
    upper = clock_sample.get("offset_upper_ms")
    if type(lower) is not int or type(upper) is not int or not (-60_000 <= lower <= upper <= 60_000):
        return False
    if upper - lower > _CLOCK_MAX_WIDTH_MS:
        return False
    # Convert sample node validity [vf, vu] to gateway bounds [vf + lower, vu + upper] and check overlap.
    gw_vf = vf + timedelta(milliseconds=lower)
    gw_vu = vu + timedelta(milliseconds=upper)
    return gw_vf <= gw_end and gw_start <= gw_vu


def widen_engine_window(
    gw_start: datetime,
    gw_end: datetime,
    clock_sample: dict[str, Any] | None,
    *,
    expected_node: str | None = None,
    expected_session: str | None = None,
) -> tuple[datetime, datetime, str]:
    """Convert Gateway [gw_start, gw_end] to engine node clock bounds using a validated clock_sample."""
    if is_valid_clock_sample_for_window(
        clock_sample, gw_start, gw_end, expected_node=expected_node, expected_session=expected_session
    ):
        assert isinstance(clock_sample, dict)
        lower = clock_sample["offset_lower_ms"]
        upper = clock_sample["offset_upper_ms"]
        # gateway_time = node_time + offset (offset in [lower, upper]) => node_time in [gw_start - upper, gw_end - lower]
        return (
            gw_start - timedelta(milliseconds=upper),
            gw_end - timedelta(milliseconds=lower),
            "bounded",
        )
    return gw_start, gw_end, "clock_unknown"


def _gateway_window_candidates(
    gateway_records: list[dict[str, Any]],
    gw_start: datetime,
    gw_end: datetime,
    pod: str | None,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in gateway_records:
        rid = row.get("request_id")
        if isinstance(rid, str) and rid:
            grouped.setdefault(rid, []).append(row)
    candidates: list[dict[str, Any]] = []
    for rid, rows in sorted(grouped.items()):
        times = [dt for r in rows if (dt := timestamp(r.get("recorded_at"))) is not None]
        if not times:
            continue
        req_start, req_end = min(times), max(times)
        is_open = any(row.get("phase") == "started" for row in rows) and not any(
            row.get("phase") == "final" for row in rows
        )
        if (req_end < gw_start and not is_open) or req_start > gw_end:
            continue
        finals = [row for row in rows if row.get("phase") == "final"]
        final = finals[-1] if finals else rows[-1]
        response_rids = {sglang_rid_from_gateway_final(row) for row in finals}
        response_rid = next(iter(response_rids)) if len(response_rids) == 1 else None
        auth = final.get("auth") if isinstance(final.get("auth"), dict) else {}
        principal_id = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else final.get("principal_id")
        delivery = final.get("delivery") if isinstance(final.get("delivery"), dict) else {}
        pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
        unknown_pod = is_open and pod_info is None
        if not unknown_pod and not pod_matches_filter(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": final.get("upstream_request_id"),
                "principal_id": principal_id,
                "pod": pod_info,
                **({"pod_scope": "unknown"} if unknown_pod else {}),
                "started_at": req_start.isoformat(),
                "ended_at": None if is_open else req_end.isoformat(),
                **({"sglang_response_rid": response_rid} if response_rid is not None else {}),
            }
        )
    return candidates


def _span_cpu_ms(rec: dict[str, Any]) -> float | None:
    cpu_ns = rec.get("cpu_ns")
    if isinstance(cpu_ns, int) and not isinstance(cpu_ns, bool) and cpu_ns >= 0:
        return cpu_ns / 1_000_000.0
    return None


def _collect_long_stage_hits(
    audit_records: list[dict[str, Any]],
    time_candidates: list[dict[str, Any]],
    eng_start: datetime,
    eng_end: datetime,
    min_stage_duration_ms: float,
    pod: str | None,
    *,
    all_candidates: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], bool]:
    index = _candidate_index(time_candidates)
    native_index = index if all_candidates is None else _candidate_index(all_candidates)
    scoped_ids = {cand["request_id"] for cand in time_candidates}
    sglang_rid_collision = False
    matched_by_req: dict[str, dict[str, Any]] = {}
    matched_stages: list[dict[str, Any]] = []
    for rec in audit_records:
        stage = rec.get("stage")
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot", "slot_overflow") or stage not in _DEFAULT_LATENCY_STAGES:
            continue
        span_start, span_end = timestamp(rec.get("start_wall")), timestamp(rec.get("end_wall"))
        if span_start is None or span_end is None or span_start > eng_end or span_end < eng_start:
            continue
        cpu_ms = _span_cpu_ms(rec)
        elapsed_ns = rec.get("elapsed_ns")
        elapsed_ms = elapsed_ns / 1_000_000.0 if type(elapsed_ns) is int and elapsed_ns >= 0 else None
        if cpu_ms is not None and cpu_ms >= min_stage_duration_ms:
            metric = "thread_cpu"
        elif stage == "grammar_compile" and elapsed_ms is not None and elapsed_ms >= min_stage_duration_ms:
            metric = "grammar_elapsed"
        else:
            continue
        duration_ms = _span_duration_ms(rec, span_start, span_end)
        is_sglang = rec.get("engine") == "sglang"
        matches = _resolve_candidates(rec, native_index if is_sglang else index)
        for cand in matches:
            if cand["request_id"] not in scoped_ids:
                continue
            candidate_uid = (cand.get("pod") or {}).get("pod_uid")
            if candidate_uid and rec.get("pod_uid") != candidate_uid:
                continue
            if not pod_matches_filter(pod, cand.get("pod"), rec.get("pod_uid")):
                continue
            sglang_rid_collision |= is_sglang and len(matches) > 1
            matched_stages.append(
                {
                    "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                    "principal_id": cand["principal_id"], "pod": cand["pod"],
                    "stage": stage, "metric": metric,
                    "cpu_ms": round(cpu_ms, 3) if cpu_ms is not None else None,
                    "elapsed_ms": round(elapsed_ms, 3) if elapsed_ms is not None else None,
                    "duration_ms": round(duration_ms, 3),
                    "start_wall": rec.get("start_wall"), "end_wall": rec.get("end_wall"),
                    "input_bytes": rec.get("input_bytes"), "pid": rec.get("pid"), "tid": rec.get("tid"),
                }
            )
            matched_by_req.setdefault(cand["request_id"], cand)
    return matched_by_req, matched_stages, sglang_rid_collision


def _build_latency_verdict(
    base_result: dict[str, Any],
    time_candidates: list[dict[str, Any]],
    matched_by_req: dict[str, dict[str, Any]],
    matched_stages: list[dict[str, Any]],
    audit_records: list[dict[str, Any]],
    coverage: dict[str, Any],
    eng_start: datetime,
    *,
    sglang_rid_collision: bool = False,
) -> dict[str, Any]:
    clock_ok = base_result["window"].get("clock_state") == "bounded"
    gap_affected = bool(coverage.get("relay_gap_overlap"))
    degraded = _coverage_degraded(coverage) or _coverage_degraded(base_result.get("gateway_coverage"))
    unknown_pod = [row for row in time_candidates if row.get("pod_scope") == "unknown"]
    degraded = degraded or bool(unknown_pod)
    cpu_corrob = any(s["metric"] == "thread_cpu" for s in matched_stages)
    if len(matched_by_req) == 1 and clock_ok and not degraded and cpu_corrob and not sglang_rid_collision:
        sole = next(iter(matched_by_req.values()))
        return {
            **base_result,
            "verdict": "sole",
            "sole_request": sole,
            "candidates": [sole],
            "matched_stages": matched_stages,
            "coverage": coverage,
        }
    if len(matched_by_req) >= 1:
        ordered = [matched_by_req[k] for k in sorted(matched_by_req)]
        ordered.extend(row for row in unknown_pod if row["request_id"] not in matched_by_req)
        extra = {}
        if sglang_rid_collision:
            extra["reason"] = "sglang_rid_collision"
        elif len(matched_by_req) == 1:
            extra["reason"] = (
                "clock_unknown" if not clock_ok else
                ("relay_gap_overlap" if gap_affected else
                 ("degraded_coverage" if degraded else "elapsed_only_cpu_unconfirmed"))
            )
        return {
            **base_result,
            "verdict": "candidate_set",
            "sole_request": None,
            "candidates": ordered,
            "matched_stages": matched_stages,
            "coverage": coverage,
            **extra,
        }
    oldest_dt = timestamp(coverage.get("oldest_record_wall"))
    insufficient = (oldest_dt is not None and eng_start < oldest_dt) or (
        not audit_records and bool(coverage.get("truncated") or coverage.get("corrupt_lines"))
    )
    return {
        **base_result,
        "verdict": "insufficient_coverage" if insufficient else "time_window_only",
        "sole_request": None,
        "candidates": time_candidates,
        "matched_stages": [],
        "coverage": coverage,
    }


def query_stage_latency_window(
    gateway_records: list[dict[str, Any]] | str | Path,
    engine_audit_path: str | Path | None,
    *,
    start_at: str,
    end_at: str,
    min_stage_duration_ms: float = 100.0,
    pod: str | None = None,
    clock_sample: dict[str, Any] | None = None,
    clock_window: IncidentClockWindow | None = None,
    read_options: WindowReadOptions | None = None,
) -> dict[str, Any]:
    """Query stage CPU hits and separate grammar elapsed candidates in a latency window."""
    gw_start, gw_end = timestamp(start_at), timestamp(end_at)
    if gw_start is None or gw_end is None or gw_start > gw_end:
        raise ValueError("start_at and end_at must be valid ISO8601 timestamps with start_at <= end_at")
    if not isfinite(min_stage_duration_ms) or min_stage_duration_ms < 0:
        raise ValueError("min_stage_duration_ms must be finite and non-negative")

    opts = read_options or WindowReadOptions()
    eng_start, eng_end, clock_state = widen_engine_window(gw_start, gw_end, clock_sample)
    gap_window = clock_gap_window(gw_start, gw_end, clock_sample if clock_state == "bounded" else None)
    if clock_window is not None:
        eng_start, eng_end = clock_window.engine_bounds(gw_start, gw_end)
        clock_state = "bounded"
        gap_window = clock_window.gap_bounds(gw_start, gw_end)
    audit_records: list[dict[str, Any]] = []
    coverage: dict[str, Any] | None = None
    if engine_audit_path is not None:
        audit_records, coverage = read_engine_audit_window(
            engine_audit_path,
            start_dt=eng_start,
            end_dt=eng_end,
            margin_s=60.0,
            max_read_bytes=opts.max_read_bytes,
            row_filter=make_stage_latency_filter(min_stage_duration_ms, _DEFAULT_LATENCY_STAGES, timestamp),
            gap_window=gap_window,
        )
    if isinstance(gateway_records, (str, Path)):
        all_candidates, gateway_coverage = read_gateway_candidates_window(
            gateway_records,
            start_dt=gw_start,
            end_dt=gw_end,
            margin_s=opts.gateway_margin_s,
            max_read_bytes=opts.max_read_bytes,
        )
    else:
        all_candidates = _gateway_window_candidates(gateway_records, gw_start, gw_end, None)
        gateway_coverage = None
    time_candidates = [
        row for row in all_candidates if row.get("pod_scope") == "unknown" or pod_matches_filter(pod, row["pod"])
    ]
    if gateway_coverage is not None:
        gateway_coverage["record_count"] = len(time_candidates)
    public_candidates = [{k: v for k, v in row.items() if k != "sglang_response_rid"} for row in time_candidates]
    base_result: dict[str, Any] = {
        "window": {
            "start_at": gw_start.isoformat(),
            "end_at": gw_end.isoformat(),
            "engine_start_at": eng_start.isoformat(),
            "engine_end_at": eng_end.isoformat(),
            "clock_state": clock_state,
            **({"clock_derivations": list(clock_window.derivations)} if clock_window else {}),
            "min_stage_duration_ms": min_stage_duration_ms,
            "pod": pod,
        },
        "time_window_candidates": public_candidates,
        "gateway_coverage": gateway_coverage,
    }
    if engine_audit_path is None or coverage is None:
        return {
            **base_result,
            "verdict": "time_window_only",
            "sole_request": None,
            "candidates": public_candidates,
            "matched_stages": [],
            "coverage": None,
        }

    matched_by_req, matched_stages, collision = _collect_long_stage_hits(
        audit_records, time_candidates, eng_start, eng_end, min_stage_duration_ms, pod,
        all_candidates=all_candidates if pod else None,
    )
    public_matches = {row["request_id"]: row for row in public_candidates if row["request_id"] in matched_by_req}
    return _build_latency_verdict(
        base_result, public_candidates, public_matches, matched_stages, audit_records, coverage, eng_start,
        sglang_rid_collision=collision,
    )

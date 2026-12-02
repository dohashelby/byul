"""Correlate Tetragon events with engine audit plugin spans and sys.audit records (Plan 05 §9)."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from typing import Any

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.window_reader import (
    DEFAULT_MAX_READ_BYTES,
    load_latest_clock_sample,
    make_gateway_id_filter,
    make_stage_latency_filter,
    read_engine_audit_window,
    read_gateway_window,
    read_observation_window,
)


_MAX_FILE_BYTES = 4 * 1024 * 1024
_SYS_AUDIT_SLACK = timedelta(seconds=1.0)
_SLOT_LOOKBACK = timedelta(seconds=60.0)
_SLOT_SIZE = 1024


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


def _read_slots_file(path: Path) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    corrupt_slots = 0
    try:
        raw = path.read_bytes()
    except OSError:
        return [], 0
    for pos in range(0, len(raw), _SLOT_SIZE):
        chunk = raw[pos : pos + _SLOT_SIZE].strip()
        if not chunk:
            continue
        try:
            row = json.loads(chunk.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            corrupt_slots += 1
            continue
        if isinstance(row, dict) and row.get("record_kind") == "sync_stage_slot":
            records.append(row)
    return records, corrupt_slots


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
                slot_rows, slot_corrupt = _read_slots_file(target)
                rows.extend(slot_rows)
                corrupt_lines += slot_corrupt
            else:
                file_rows, file_trunc, file_corrupt = _read_jsonl_bounded(target, max_file_bytes=max_file_bytes)
                rows.extend(file_rows)
                truncated = truncated or file_trunc
                corrupt_lines += file_corrupt
        elif target.is_dir():
            for child in sorted(target.glob("*.jsonl")):
                if child.is_file():
                    file_rows, file_trunc, file_corrupt = _read_jsonl_bounded(child, max_file_bytes=max_file_bytes)
                    rows.extend(file_rows)
                    truncated = truncated or file_trunc
                    corrupt_lines += file_corrupt
            for child in sorted(target.glob("*.slots")):
                if child.is_file():
                    slot_rows, slot_corrupt = _read_slots_file(child)
                    rows.extend(slot_rows)
                    corrupt_lines += slot_corrupt
    wall_times = [dt for r in rows if (dt := _record_wall_time(r)) is not None]
    oldest = min(wall_times).isoformat() if wall_times else None
    coverage = {
        "truncated": truncated,
        "corrupt_lines": corrupt_lines,
        "oldest_record_wall": oldest,
        "record_count": len(rows),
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


def _candidate_index(candidates: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for cand in candidates:
        for field in ("request_id", "upstream_request_id", "x_request_id"):
            for key in _id_variants(cand.get(field)):
                index.setdefault(key, cand)
    return index


def _ids_match(record: dict[str, Any], pod_uid: str | None, pid: int | None, tid: int | None) -> bool:
    rec_pod = record.get("pod_uid")
    if pod_uid and isinstance(rec_pod, str) and rec_pod and rec_pod != pod_uid:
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


def _resolve_candidate(record: dict[str, Any], index: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    for field in ("gateway_request_id", "external_request_id", "request_id"):
        for key in _id_variants(record.get(field)):
            if key in index:
                return index[key]
    return None


def _finalize_matches(by_req: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if not by_req:
        return None
    ordered = [by_req[key] for key in sorted(by_req)]
    if len(ordered) == 1:
        return {"tier": "plugin_matched", "plugin_match": ordered[0], "plugin_matches": ordered}
    return {"tier": "plugin_candidates", "plugin_match": None, "plugin_matches": ordered}


def _match_sys_audit(
    audit_records: list[dict[str, Any]],
    index: dict[str, dict[str, Any]],
    pod_uid: str | None,
    pid: int | None,
    tid: int | None,
    earliest: datetime,
    latest: datetime,
) -> dict[str, Any] | None:
    by_req: dict[str, dict[str, Any]] = {}
    for rec in audit_records:
        if rec.get("record_kind") != "sys_audit" or rec.get("scope") != "request":
            continue
        if not _ids_match(rec, pod_uid, pid, tid):
            continue
        rec_time = timestamp(rec.get("wall"))
        if rec_time is None or rec_time < earliest - _SYS_AUDIT_SLACK or rec_time > latest + _SYS_AUDIT_SLACK:
            continue
        cand = _resolve_candidate(rec, index)
        if cand is None or cand["request_id"] in by_req:
            continue
        by_req[cand["request_id"]] = {
            "request_id": cand["request_id"],
            "upstream_request_id": cand["upstream_request_id"],
            "source": "sys_audit",
            "audit_event": rec.get("audit_event"),
            "pid": rec.get("pid"),
            "tid": rec.get("tid"),
            "wall": rec.get("wall"),
            "plugin_sha256": rec.get("plugin_sha256"),
        }
    return _finalize_matches(by_req)


def _match_stage_span(
    audit_records: list[dict[str, Any]],
    index: dict[str, dict[str, Any]],
    pod_uid: str | None,
    pid: int | None,
    tid: int | None,
    earliest: datetime,
    latest: datetime,
) -> dict[str, Any] | None:
    by_req: dict[str, dict[str, Any]] = {}
    for rec in audit_records:
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot") or not isinstance(rec.get("stage"), str):
            continue
        if not _ids_match(rec, pod_uid, pid, tid):
            continue
        span_start = timestamp(rec.get("start_wall"))
        span_end = timestamp(rec.get("end_wall"))
        if span_start is None or span_end is None:
            continue
        if span_start <= latest and earliest <= span_end:
            cand = _resolve_candidate(rec, index)
            if cand is None or cand["request_id"] in by_req:
                continue
            by_req[cand["request_id"]] = {
                "request_id": cand["request_id"],
                "upstream_request_id": cand["upstream_request_id"],
                "source": "stage_span",
                "stage": rec.get("stage"),
                "pid": rec.get("pid"),
                "tid": rec.get("tid"),
                "span_start_wall": rec.get("start_wall"),
                "span_end_wall": rec.get("end_wall"),
                "input_bytes": rec.get("input_bytes"),
                "plugin_sha256": rec.get("plugin_sha256"),
            }
    return _finalize_matches(by_req)


def _match_sync_stage_slot(
    audit_records: list[dict[str, Any]],
    index: dict[str, dict[str, Any]],
    pod_uid: str | None,
    pid: int | None,
    tid: int | None,
    earliest: datetime,
    latest: datetime,
) -> dict[str, Any] | None:
    """Match a process exit / crash event to all synchronous mmap slots still in state='entered'."""
    by_req: dict[str, dict[str, Any]] = {}
    for rec in audit_records:
        if rec.get("record_kind") != "sync_stage_slot" or rec.get("state") != "entered":
            continue
        if not _ids_match(rec, pod_uid, pid, tid):
            continue
        entered_at = timestamp(rec.get("wall"))
        if entered_at is None or entered_at > latest + _SYS_AUDIT_SLACK or entered_at < earliest - _SLOT_LOOKBACK:
            continue
        cand = _resolve_candidate(rec, index)
        if cand is None or cand["request_id"] in by_req:
            continue
        by_req[cand["request_id"]] = {
            "request_id": cand["request_id"],
            "upstream_request_id": cand["upstream_request_id"],
            "source": "sync_stage_slot",
            "stage": rec.get("stage"),
            "slot_state": rec.get("state"),
            "pid": rec.get("pid"),
            "tid": rec.get("tid"),
            "entered_wall": rec.get("wall"),
            "plugin_sha256": rec.get("plugin_sha256"),
        }
    return _finalize_matches(by_req)


def build_plugin_attribution_evidence(
    event: dict[str, Any],
    candidates: list[dict[str, Any]],
    audit_records: list[dict[str, Any]],
    earliest: datetime | None,
    latest: datetime | None,
    *,
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Match a Tetragon event against engine audit plugin events, stage spans, and sync slots."""
    cov_extra = {"coverage": coverage} if coverage is not None else {}
    if not candidates or earliest is None or latest is None:
        return {"tier": "time_window_only", "plugin_match": None, "plugin_matches": [], **cov_extra}
    if not audit_records:
        tier = "insufficient_coverage" if coverage and (coverage.get("truncated") or coverage.get("corrupt_lines")) else "time_window_only"
        return {"tier": tier, "plugin_match": None, "plugin_matches": [], **cov_extra}
    identity = event.get("identity")
    pod_uid = identity.get("pod_uid") if isinstance(identity, dict) else None
    pid, tid = _event_process_ids(event)
    index = _candidate_index(candidates)

    for matcher in (_match_sys_audit, _match_stage_span, _match_sync_stage_slot):
        hit = matcher(audit_records, index, pod_uid, pid, tid, earliest, latest)
        if hit is not None:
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
    {
        "chat_template_render",
        "tokenize",
        "tool_parser",
        "tool_parser_streaming",
        "grammar_compile",
    }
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


def _pod_matches_filter(pod_filter: str | None, pod_info: dict[str, Any] | None, rec_pod_uid: object = None) -> bool:
    if not pod_filter:
        return True
    if isinstance(rec_pod_uid, str) and rec_pod_uid == pod_filter:
        return True
    if isinstance(pod_info, dict):
        if pod_info.get("pod_name") == pod_filter or pod_info.get("pod_uid") == pod_filter:
            return True
    return False


def _widen_engine_window(
    gw_start: datetime,
    gw_end: datetime,
    clock_sample: dict[str, Any] | None,
) -> tuple[datetime, datetime, str]:
    """Convert Gateway [gw_start, gw_end] to engine node clock bounds using offset_lower_ms/offset_upper_ms."""
    if isinstance(clock_sample, dict):
        lower = clock_sample.get("offset_lower_ms")
        upper = clock_sample.get("offset_upper_ms")
        if type(lower) is int and type(upper) is int and -60_000 <= lower <= upper <= 60_000:
            # enforcement/attribution.py: gateway_time = node_time + offset (offset in [lower, upper])
            # => node_time in [gw_start - upper, gw_end - lower]
            return (
                gw_start - timedelta(milliseconds=upper),
                gw_end - timedelta(milliseconds=lower),
                "bounded",
            )
    return gw_start, gw_end, "unbounded_exact"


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
        if req_end < gw_start or req_start > gw_end:
            continue
        final = next((r for r in reversed(rows) if r.get("phase") == "final"), rows[-1])
        auth = final.get("auth") if isinstance(final.get("auth"), dict) else {}
        principal_id = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else final.get("principal_id")
        delivery = final.get("delivery") if isinstance(final.get("delivery"), dict) else {}
        pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
        if not _pod_matches_filter(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": final.get("upstream_request_id"),
                "principal_id": principal_id,
                "pod": pod_info,
                "started_at": req_start.isoformat(),
                "ended_at": req_end.isoformat(),
            }
        )
    return candidates


def _collect_long_stage_hits(
    audit_records: list[dict[str, Any]],
    time_candidates: list[dict[str, Any]],
    eng_start: datetime,
    eng_end: datetime,
    min_stage_duration_ms: float,
    pod: str | None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    index = _candidate_index(time_candidates)
    matched_by_req: dict[str, dict[str, Any]] = {}
    matched_stages: list[dict[str, Any]] = []
    for rec in audit_records:
        stage = rec.get("stage")
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot") or stage not in _DEFAULT_LATENCY_STAGES:
            continue
        span_start, span_end = timestamp(rec.get("start_wall")), timestamp(rec.get("end_wall"))
        if span_start is None or span_end is None or span_start > eng_end or span_end < eng_start:
            continue
        duration_ms = _span_duration_ms(rec, span_start, span_end)
        if duration_ms < min_stage_duration_ms:
            continue
        cand = _resolve_candidate(rec, index)
        if cand is None or not _pod_matches_filter(pod, cand.get("pod"), rec.get("pod_uid")):
            continue
        matched_stages.append(
            {
                "request_id": cand["request_id"],
                "upstream_request_id": cand["upstream_request_id"],
                "principal_id": cand["principal_id"],
                "pod": cand["pod"],
                "stage": stage,
                "duration_ms": round(duration_ms, 3),
                "start_wall": rec.get("start_wall"),
                "end_wall": rec.get("end_wall"),
                "input_bytes": rec.get("input_bytes"),
                "pid": rec.get("pid"),
                "tid": rec.get("tid"),
            }
        )
        matched_by_req.setdefault(cand["request_id"], cand)
    return matched_by_req, matched_stages


def _build_latency_verdict(
    base_result: dict[str, Any],
    time_candidates: list[dict[str, Any]],
    matched_by_req: dict[str, dict[str, Any]],
    matched_stages: list[dict[str, Any]],
    audit_records: list[dict[str, Any]],
    coverage: dict[str, Any],
    eng_start: datetime,
) -> dict[str, Any]:
    if len(matched_by_req) == 1:
        sole = next(iter(matched_by_req.values()))
        return {
            **base_result,
            "verdict": "sole",
            "sole_request": sole,
            "candidates": [sole],
            "matched_stages": matched_stages,
            "coverage": coverage,
        }
    if len(matched_by_req) > 1:
        ordered = [matched_by_req[k] for k in sorted(matched_by_req)]
        return {
            **base_result,
            "verdict": "candidate_set",
            "sole_request": None,
            "candidates": ordered,
            "matched_stages": matched_stages,
            "coverage": coverage,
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


def _load_gateway_rows_for_latency(
    gateway_records: list[dict[str, Any]] | str | Path,
    *,
    gw_start: datetime,
    gw_end: datetime,
    max_read_bytes: int,
    audit_records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if not isinstance(gateway_records, (str, Path)):
        return gateway_records, None
    variants = [
        v
        for rec in audit_records
        for field in ("gateway_request_id", "external_request_id", "request_id")
        for v in _id_variants(rec.get(field))
    ]
    id_filter = make_gateway_id_filter(variants) if variants else None
    gw_rows, gw_cov = read_gateway_window(
        gateway_records,
        start_dt=gw_start,
        end_dt=gw_end,
        max_read_bytes=max_read_bytes,
        row_filter=id_filter,
    )
    if id_filter is not None and not gw_rows:
        return read_gateway_window(
            gateway_records,
            start_dt=gw_start,
            end_dt=gw_end,
            max_read_bytes=max_read_bytes,
        )
    return gw_rows, gw_cov


def query_stage_latency_window(
    gateway_records: list[dict[str, Any]] | str | Path,
    engine_audit_path: str | Path | None,
    *,
    start_at: str,
    end_at: str,
    min_stage_duration_ms: float = 100.0,
    pod: str | None = None,
    clock_sample: dict[str, Any] | None = None,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
) -> dict[str, Any]:
    """Query CPU-monopoly stage spans overlapping a latency-spike window without requiring Tetragon events."""
    gw_start, gw_end = timestamp(start_at), timestamp(end_at)
    if gw_start is None or gw_end is None or gw_start > gw_end:
        raise ValueError("start_at and end_at must be valid ISO8601 timestamps with start_at <= end_at")
    if min_stage_duration_ms < 0:
        raise ValueError("min_stage_duration_ms must be non-negative")

    eng_start, eng_end, clock_state = _widen_engine_window(gw_start, gw_end, clock_sample)
    audit_records: list[dict[str, Any]] = []
    coverage: dict[str, Any] | None = None
    if engine_audit_path is not None:
        audit_records, coverage = read_engine_audit_window(
            engine_audit_path,
            start_dt=eng_start,
            end_dt=eng_end,
            margin_s=60.0,
            max_read_bytes=max_read_bytes,
            row_filter=make_stage_latency_filter(min_stage_duration_ms, _DEFAULT_LATENCY_STAGES, timestamp),
        )
    gw_rows, gateway_coverage = _load_gateway_rows_for_latency(
        gateway_records,
        gw_start=gw_start,
        gw_end=gw_end,
        max_read_bytes=max_read_bytes,
        audit_records=audit_records,
    )
    time_candidates = _gateway_window_candidates(gw_rows, gw_start, gw_end, pod)
    base_result: dict[str, Any] = {
        "window": {
            "start_at": gw_start.isoformat(),
            "end_at": gw_end.isoformat(),
            "engine_start_at": eng_start.isoformat(),
            "engine_end_at": eng_end.isoformat(),
            "clock_state": clock_state,
            "min_stage_duration_ms": min_stage_duration_ms,
            "pod": pod,
        },
        "time_window_candidates": time_candidates,
        "gateway_coverage": gateway_coverage,
    }
    if engine_audit_path is None or coverage is None:
        return {
            **base_result,
            "verdict": "time_window_only",
            "sole_request": None,
            "candidates": time_candidates,
            "matched_stages": [],
            "coverage": None,
        }

    matched_by_req, matched_stages = _collect_long_stage_hits(
        audit_records, time_candidates, eng_start, eng_end, min_stage_duration_ms, pod
    )
    return _build_latency_verdict(
        base_result, time_candidates, matched_by_req, matched_stages, audit_records, coverage, eng_start
    )


def _read_slots_from_dir(engine_audit_path: str | Path | None) -> tuple[list[dict[str, Any]], int]:
    if engine_audit_path is None:
        return [], 0
    target = Path(engine_audit_path)
    if not target.exists():
        return [], 0
    if target.is_file() and target.suffix == ".slots":
        return _read_slots_file(target)
    if not target.is_dir():
        return [], 0
    rows: list[dict[str, Any]] = []
    corrupt = 0
    for child in sorted(target.glob("*.slots")):
        if child.is_file():
            slot_rows, slot_corrupt = _read_slots_file(child)
            rows.extend(slot_rows)
            corrupt += slot_corrupt
    return rows, corrupt


def _event_clock_bounds(
    event: dict[str, Any],
    fallback_clock: dict[str, Any] | None,
) -> tuple[datetime | None, datetime | None, str]:
    obs_dt = timestamp(event.get("observed_at") or event.get("recorded_at") or event.get("time"))
    if obs_dt is None:
        return None, None, "missing_timestamp"
    identity = event.get("identity")
    sample = identity.get("clock_sample") if isinstance(identity, dict) else None
    if not isinstance(sample, dict):
        sample = fallback_clock
    earliest, latest, state = _widen_engine_window(obs_dt, obs_dt, sample)
    return earliest, latest, state


def attribute_incident_window(
    *,
    gateway_records_path: str | Path,
    engine_audit_path: str | Path | None,
    observation_records_path: str | Path,
    start_at: str,
    end_at: str,
    pod: str | None = None,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
) -> dict[str, Any]:
    """Attribute Tetragon observation events in [start_at, end_at] using rotated Gateway + engine audit + sync slots."""
    gw_start, gw_end = timestamp(start_at), timestamp(end_at)
    if gw_start is None or gw_end is None or gw_start > gw_end:
        raise ValueError("start_at and end_at must be valid ISO8601 timestamps with start_at <= end_at")
    obs_rows, obs_cov = read_observation_window(
        observation_records_path,
        start_dt=gw_start,
        end_dt=gw_end,
        margin_s=0.0,
        max_read_bytes=max_read_bytes,
    )
    fallback_clock = load_latest_clock_sample(observation_records_path, start_dt=gw_start, end_dt=gw_end)
    eng_start, eng_end, clock_state = _widen_engine_window(gw_start, gw_end, fallback_clock)
    gw_rows, gw_cov = read_gateway_window(
        gateway_records_path,
        start_dt=gw_start,
        end_dt=gw_end,
        max_read_bytes=max_read_bytes,
    )
    time_candidates = _gateway_window_candidates(gw_rows, gw_start, gw_end, pod)
    audit_records: list[dict[str, Any]] = []
    audit_cov: dict[str, Any] | None = None
    if engine_audit_path is not None:
        audit_records, audit_cov = read_engine_audit_window(
            engine_audit_path,
            start_dt=eng_start,
            end_dt=eng_end,
            margin_s=60.0,
            max_read_bytes=max_read_bytes,
        )
        slot_rows, slot_corrupt = _read_slots_from_dir(engine_audit_path)
        audit_records.extend(slot_rows)
        audit_cov["corrupt_lines"] += slot_corrupt
        audit_cov["record_count"] = len(audit_records)

    attributed: list[dict[str, Any]] = []
    for event in obs_rows:
        identity = event.get("identity")
        ev_pod = identity.get("pod_uid") if isinstance(identity, dict) else None
        if pod and not _pod_matches_filter(pod, identity if isinstance(identity, dict) else None, ev_pod):
            continue
        earliest, latest, ev_clock_state = _event_clock_bounds(event, fallback_clock)
        evidence = build_plugin_attribution_evidence(
            event, time_candidates, audit_records, earliest, latest, coverage=audit_cov
        )
        attributed.append(
            {
                "event_type": event.get("event_type"),
                "observed_at": event.get("observed_at") or event.get("recorded_at") or event.get("time"),
                "process": event.get("process"),
                "clock_state": ev_clock_state,
                "attribution": evidence,
            }
        )
    return {
        "window": {
            "start_at": gw_start.isoformat(),
            "end_at": gw_end.isoformat(),
            "engine_start_at": eng_start.isoformat(),
            "engine_end_at": eng_end.isoformat(),
            "clock_state": clock_state,
            "pod": pod,
        },
        "events": attributed,
        "gateway_coverage": gw_cov,
        "audit_coverage": audit_cov,
        "observation_coverage": obs_cov,
    }

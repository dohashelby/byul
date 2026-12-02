"""Correlate Tetragon events with engine audit plugin spans and sys.audit records (Plan 05 §9)."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from typing import Any

from serving_runtime.enforcement.attribution import timestamp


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

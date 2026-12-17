"""Interpret bounded sensor and audit snapshots supplied to incident attribution."""

from datetime import datetime
from pathlib import Path

from serving_runtime.enforcement.events import EventError, UnsupportedTetragonEvent, parse_tetragon
from serving_runtime.observation.identity_scope import pod_matches_filter
from serving_runtime.observation.relay_gaps import read_slots_from_dir
from serving_runtime.observation.store import unique_event_keys
from serving_runtime.observation.window_reader import read_engine_audit_window


def _extract_raw_proc(payload: dict) -> dict | None:
    proc = payload.get("process")
    if not isinstance(proc, dict):
        return None
    out: dict = {}
    for key in ("pid", "tid", "binary", "arguments"):
        if key in proc:
            out[key] = proc[key]
    return out or None


def normalize_raw_tetragon_row(row: dict, parse_errors: list[int]) -> dict:
    if row.get("source") == "tetragon":
        return row
    for key in ("process_exec", "process_kprobe", "process_lsm", "process_exit"):
        if isinstance(row.get(key), dict):
            try:
                norm = parse_tetragon(row, data_origin="real")
            except (EventError, UnsupportedTetragonEvent):
                parse_errors[0] += 1
                return row
            norm["event_type"] = key
            proc = _extract_raw_proc(row[key])
            if proc is not None:
                norm["process"] = {**norm.get("process", {}), **proc}
            if isinstance(row.get("identity"), dict) and "identity" not in norm:
                norm["identity"] = row["identity"]
            return norm
    return row


def filter_incident_observations_by_pod(obs_rows: list[dict], pod: str | None) -> list[dict]:
    if not pod:
        return obs_rows
    return [
        ev
        for ev in obs_rows
        if pod_matches_filter(
            pod,
            ev.get("pod") if isinstance(ev.get("pod"), dict) else None,
            ev.get("identity", {}).get("pod_uid") if isinstance(ev.get("identity"), dict) else None,
        )
        or (isinstance(ev.get("pod"), dict) and ev["pod"].get("pod") == pod)
    ]


def read_incident_audit(
    path: str | Path | None,
    *,
    engine_bounds: tuple[datetime, datetime],
    gap_bounds: tuple[datetime, datetime],
    max_read_bytes: int,
) -> tuple[list[dict], dict] | None:
    if path is None:
        return None
    start, end = engine_bounds
    records, coverage = read_engine_audit_window(
        path, start_dt=start, end_dt=end, margin_s=60.0, max_read_bytes=max_read_bytes, gap_window=gap_bounds,
    )
    slot_rows, slot_corrupt = read_slots_from_dir(path)
    records.extend(slot_rows)
    coverage["corrupt_lines"] += slot_corrupt
    coverage["record_count"] = len(records)
    return records, coverage


def read_incident_observations(rows: list[dict], coverage: dict) -> list[dict]:
    parse_errors = [0]
    unique, duplicates = unique_event_keys([normalize_raw_tetragon_row(row, parse_errors) for row in rows])
    coverage["duplicate_event_keys"] = duplicates
    coverage["corrupt_lines"] = int(coverage.get("corrupt_lines", 0)) + parse_errors[0]
    return unique

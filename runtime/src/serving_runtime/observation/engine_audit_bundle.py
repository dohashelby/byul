"""Read the bounded legacy engine audit bundle and its relay coverage."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.relay_gaps import RELAY_GAPS_FILENAME, read_relay_gap_coverage, read_slots_file


_MAX_FILE_BYTES = 4 * 1024 * 1024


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

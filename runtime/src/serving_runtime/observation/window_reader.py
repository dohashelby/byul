"""Reverse time-window JSONL reader across rotated files with byte cap and coverage."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any


DEFAULT_MAX_READ_BYTES = 128 * 1024 * 1024
DEFAULT_BLOCK_SIZE = 512 * 1024
_ROTATED_SUFFIX_RE = re.compile(r"^(.+\.jsonl)(?:\.(\d+))?$")
_ENGINE_TIME_FIELDS = ("start_wall", "end_wall", "wall")
_GATEWAY_TIME_FIELDS = ("recorded_at",)
_OBS_TIME_FIELDS = ("observed_at", "recorded_at", "time")
_UTC_ISO_PREFIX_RE = re.compile(rb"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")


def _parse_iso_bytes(raw: bytes, state: dict[str, Any]) -> datetime | None:
    try:
        text = raw.decode("ascii")
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        dt = datetime.fromisoformat(text)
    except (UnicodeDecodeError, ValueError):
        state["bad_timestamps"] = state.get("bad_timestamps", 0) + 1
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _compile_time_regex(time_fields: tuple[str, ...]) -> re.Pattern[bytes]:
    joined = b"|".join(re.escape(field.encode("ascii")) for field in time_fields)
    return re.compile(rb'"(?:' + joined + rb')"\s*:\s*"([^"]+)"')


def _discover_streams(target: Path) -> list[list[Path]]:
    """Group live .jsonl and rotated .jsonl.1~N files per stream, newest first."""
    groups: dict[str, list[tuple[int, Path]]] = {}
    if not target.exists():
        return []
    if target.is_file():
        candidates = [target]
        prefix = f"{target.name}."
        for sibling in target.parent.iterdir():
            if sibling.is_file() and sibling.name.startswith(prefix):
                candidates.append(sibling)
    elif target.is_dir():
        candidates = [child for child in target.iterdir() if child.is_file()]
    else:
        return []

    for path in candidates:
        match = _ROTATED_SUFFIX_RE.match(path.name)
        if not match:
            continue
        base_name = match.group(1)
        rot_idx = int(match.group(2)) if match.group(2) is not None else 0
        groups.setdefault(base_name, []).append((rot_idx, path))

    streams: list[list[Path]] = []
    for base_name in sorted(groups):
        ordered = [p for _, p in sorted(groups[base_name], key=lambda item: item[0])]
        streams.append(ordered)
    return streams


def _extract_line_time_bounds(
    line: bytes,
    time_re: re.Pattern[bytes],
    state: dict[str, Any],
) -> tuple[bytes | None, bytes | None, bool]:
    """Extract min/max UTC 19-byte prefixes fast; fall back to datetime only for non-UTC offsets."""
    min_b: bytes | None = None
    max_b: bytes | None = None
    for match in time_re.finditer(line):
        raw = match.group(1)
        if _UTC_ISO_PREFIX_RE.match(raw):
            prefix = raw[:19]
            if min_b is None or prefix < min_b:
                min_b = prefix
            if max_b is None or prefix > max_b:
                max_b = prefix
        else:
            dt = _parse_iso_bytes(raw, state)
            if dt is not None:
                utc_b = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
                if min_b is None or utc_b < min_b:
                    min_b = utc_b
                if max_b is None or utc_b > max_b:
                    max_b = utc_b
    return min_b, max_b, min_b is not None


def _scan_lines_reverse(
    lines: list[bytes],
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    raw_filter: Callable[[bytes], bool] | None,
    row_filter: Callable[[dict[str, Any]], bool] | None,
    state: dict[str, Any],
) -> tuple[bytes | None, bytes | None]:
    block_newest: bytes | None = None
    block_oldest: bytes | None = None
    for raw_line in reversed(lines):
        line = raw_line.strip()
        if not line:
            continue
        line_min, line_max, has_time = _extract_line_time_bounds(line, time_re, state)
        if has_time and line_min is not None and line_max is not None:
            if block_newest is None or line_max > block_newest:
                block_newest = line_max
            if block_oldest is None or line_min < block_oldest:
                block_oldest = line_min
            if state["oldest_b"] is None or line_min < state["oldest_b"]:
                state["oldest_b"] = line_min
            if line_max < lower_b or line_min > upper_b:
                continue
        if raw_filter is not None and not raw_filter(line):
            continue
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            state["corrupt_lines"] += 1
            continue
        if not isinstance(row, dict):
            continue
        if row_filter is not None and not row_filter(row):
            continue
        state["records"].append(row)
    return block_newest, block_oldest


def _scan_file_reverse(
    path: Path,
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    raw_filter: Callable[[bytes], bool] | None,
    row_filter: Callable[[dict[str, Any]], bool] | None,
    state: dict[str, Any],
) -> bool:
    """Scan one file in reverse blocks. Return True if lower_bound was reached."""
    try:
        file_size = path.stat().st_size
    except OSError:
        state["read_errors"] += 1
        return False
    if file_size == 0:
        state["files_read"] += 1
        return False

    block_size = state["block_size"]
    max_read_bytes = state["max_read_bytes"]
    pos = file_size
    tail = b""
    file_oldest: bytes | None = None
    state["files_read"] += 1
    try:
        with path.open("rb") as handle:
            while pos > 0:
                remaining = max_read_bytes - state["bytes_read"]
                if remaining <= 0:
                    state["byte_limit_hit"] = True
                    state["truncated"] = True
                    return False
                want = min(block_size, pos)
                read_len = min(want, remaining)
                if read_len < want:
                    state["byte_limit_hit"] = True
                    state["truncated"] = True
                pos -= read_len
                handle.seek(pos)
                chunk = handle.read(read_len)
                state["bytes_read"] += len(chunk)
                parts = (chunk + tail).split(b"\n")
                if pos > 0:
                    tail = parts[0]
                    complete = parts[1:]
                else:
                    tail = b""
                    complete = parts
                b_newest, b_oldest = _scan_lines_reverse(
                    complete,
                    time_re=time_re,
                    lower_b=lower_b,
                    upper_b=upper_b,
                    raw_filter=raw_filter,
                    row_filter=row_filter,
                    state=state,
                )
                if b_oldest is not None and (file_oldest is None or b_oldest < file_oldest):
                    file_oldest = b_oldest
                if state["byte_limit_hit"]:
                    return False
                if b_newest is not None and b_newest < lower_b:
                    return True
    except OSError:
        state["read_errors"] += 1
        return False
    return file_oldest is not None and file_oldest < lower_b


def read_jsonl_window(
    target: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    time_fields: tuple[str, ...],
    margin_s: float = 30.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    row_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read JSONL records overlapping [start_dt - margin_s, end_dt + margin_s] newest-first."""
    if max_read_bytes <= 0:
        raise ValueError("max_read_bytes must be positive")
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    lower_dt = (start_dt - timedelta(seconds=margin_s + 1.0)).astimezone(timezone.utc)
    upper_dt = (end_dt + timedelta(seconds=margin_s + 1.0)).astimezone(timezone.utc)
    lower_b = lower_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    upper_b = upper_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    time_re = _compile_time_regex(time_fields)
    raw_filter = getattr(row_filter, "_raw_bytes_filter", None)
    state: dict[str, Any] = {
        "records": [],
        "bytes_read": 0,
        "max_read_bytes": max_read_bytes,
        "block_size": block_size,
        "byte_limit_hit": False,
        "truncated": False,
        "corrupt_lines": 0,
        "read_errors": 0,
        "files_read": 0,
        "oldest_b": None,
    }
    for stream in _discover_streams(Path(target)):
        for path in stream:
            covered = _scan_file_reverse(
                path,
                time_re=time_re,
                lower_b=lower_b,
                upper_b=upper_b,
                raw_filter=raw_filter,
                row_filter=row_filter,
                state=state,
            )
            if covered or state["byte_limit_hit"]:
                break
        if state["byte_limit_hit"]:
            break

    state["records"].reverse()
    oldest_b = state["oldest_b"]
    coverage = {
        "bytes_read": state["bytes_read"],
        "max_read_bytes": max_read_bytes,
        "byte_limit_hit": state["byte_limit_hit"],
        "truncated": state["truncated"],
        "corrupt_lines": state["corrupt_lines"],
        "files_read": state["files_read"],
        "oldest_record_wall": f"{oldest_b.decode('ascii')}+00:00" if oldest_b is not None else None,
        "record_count": len(state["records"]),
    }
    return state["records"], coverage


def read_engine_audit_window(
    engine_audit_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 30.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    row_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read engine audit plugin records across rotated files for [start_dt, end_dt]."""
    return read_jsonl_window(
        engine_audit_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_ENGINE_TIME_FIELDS,
        margin_s=margin_s,
        max_read_bytes=max_read_bytes,
        block_size=block_size,
        row_filter=row_filter,
    )


def read_gateway_window(
    gateway_records_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 300.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    row_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read Gateway JSONL records for [start_dt, end_dt] without a fixed 4096-line tail cap."""
    return read_jsonl_window(
        gateway_records_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_GATEWAY_TIME_FIELDS,
        margin_s=margin_s,
        max_read_bytes=max_read_bytes,
        block_size=block_size,
        row_filter=row_filter,
    )


def read_observation_window(
    observation_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 60.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read observation (Tetragon / runtime) JSONL records for [start_dt, end_dt]."""
    return read_jsonl_window(
        observation_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_OBS_TIME_FIELDS,
        margin_s=margin_s,
        max_read_bytes=max_read_bytes,
        block_size=block_size,
    )


def load_latest_clock_sample(
    observation_path: str | Path | None,
    *,
    start_dt: datetime,
    end_dt: datetime,
    max_read_bytes: int = 8 * 1024 * 1024,
) -> dict[str, Any] | None:
    """Find the most recent valid clock_sample in observation records near [start_dt, end_dt]."""
    if observation_path is None:
        return None
    target = Path(observation_path)
    if not target.exists():
        return None
    rows, _ = read_observation_window(
        target,
        start_dt=start_dt,
        end_dt=end_dt,
        margin_s=3600.0,
        max_read_bytes=max_read_bytes,
    )
    for row in reversed(rows):
        identity = row.get("identity")
        sample = identity.get("clock_sample") if isinstance(identity, dict) else row.get("clock_sample")
        if isinstance(sample, dict) and type(sample.get("offset_lower_ms")) is int and type(sample.get("offset_upper_ms")) is int:
            return sample
    return None


_MONO_NS_RE = re.compile(rb'"start_mono_ns"\s*:\s*(\d+).*"end_mono_ns"\s*:\s*(\d+)')


def make_stage_latency_filter(
    min_stage_duration_ms: float,
    allowed_stages: frozenset[str],
    timestamp_fn: Callable[[object], datetime | None],
) -> Callable[[dict[str, Any]], bool]:
    min_ns = int(min_stage_duration_ms * 1_000_000.0)

    def _raw_bytes_filter(line: bytes) -> bool:
        if b'"stage"' not in line:
            return False
        match = _MONO_NS_RE.search(line)
        if match is not None:
            return (int(match.group(2)) - int(match.group(1))) >= min_ns
        return True

    def _keep(rec: dict[str, Any]) -> bool:
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot") or rec.get("stage") not in allowed_stages:
            return False
        s_mono, e_mono = rec.get("start_mono_ns"), rec.get("end_mono_ns")
        if (
            isinstance(s_mono, int)
            and isinstance(e_mono, int)
            and not isinstance(s_mono, bool)
            and not isinstance(e_mono, bool)
            and e_mono >= s_mono
        ):
            return (e_mono - s_mono) >= min_ns
        s_dt, e_dt = timestamp_fn(rec.get("start_wall")), timestamp_fn(rec.get("end_wall"))
        return s_dt is not None and e_dt is not None and (e_dt - s_dt).total_seconds() * 1000.0 >= min_stage_duration_ms

    _keep._raw_bytes_filter = _raw_bytes_filter  # type: ignore[attr-defined]
    return _keep


def make_gateway_id_filter(id_variants: list[str]) -> Callable[[dict[str, Any]], bool] | None:
    needles = tuple(v.encode("utf-8") for v in dict.fromkeys(id_variants) if v)
    if not needles:
        return None

    def _raw_bytes_filter(line: bytes) -> bool:
        return any(needle in line for needle in needles)

    def _keep(row: dict[str, Any]) -> bool:
        return isinstance(row, dict)

    _keep._raw_bytes_filter = _raw_bytes_filter  # type: ignore[attr-defined]
    return _keep

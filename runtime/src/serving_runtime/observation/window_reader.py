"""Reverse time-window JSONL reader across rotated files with byte cap and coverage."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
from typing import Any

from serving_runtime.common.request_ids import sglang_rid_from_gateway_final
from serving_runtime.observation.audit_time_index import AUDIT_TIME_FIELDS, overlap_ranges
from serving_runtime.observation.audit_health import AUDIT_SPAN_LOSS_KIND, audit_drop_coverage
from serving_runtime.config.config import MVPConfig
from serving_runtime.observation.observation_time_index import database_path, indexed_window
from serving_runtime.observation.relay_gaps import RELAY_GAPS_FILENAME, read_relay_gap_coverage
from serving_runtime.observation.store import JsonlStore


DEFAULT_MAX_READ_BYTES = 128 * 1024 * 1024
DEFAULT_BLOCK_SIZE = 512 * 1024
DEFAULT_MAX_AUDIT_ROWS = 500_000
DEFAULT_GATEWAY_MARGIN_S = float(MVPConfig.request_deadline_s)


@dataclass(frozen=True)
class WindowReadOptions:
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES
    gateway_margin_s: float | None = None
    require_observation_index: bool = False


def _positive_finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    val = float(value)
    return val if val > 0 and math.isfinite(val) else None


def resolve_gateway_margin_s(
    gateway_config_path: str | Path | None = None,
    *,
    request_deadline_s: float | None = None,
) -> float:
    """Resolve Gateway read margin from configured max request lifetime, falling back to 300s."""
    explicit = _positive_finite_float(request_deadline_s)
    if explicit is not None:
        return explicit
    if gateway_config_path is not None:
        cfg_path = Path(gateway_config_path)
        if cfg_path.is_file():
            raw_cfg: Any = None
            errors = 0
            try:
                raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                errors += 1
            if errors == 0 and isinstance(raw_cfg, dict):
                timeouts = raw_cfg.get("timeouts") if isinstance(raw_cfg.get("timeouts"), dict) else {}
                for candidate in (
                    raw_cfg.get("request_deadline_s"),
                    raw_cfg.get("request_deadline"),
                    timeouts.get("request_deadline_s"),
                ):
                    parsed = _positive_finite_float(candidate)
                    if parsed is not None:
                        return parsed
    return DEFAULT_GATEWAY_MARGIN_S
_ROTATED_SUFFIX_RE = re.compile(r"^(.+\.jsonl)(?:\.(?:(segment)-(\d+)(?:\.(\d+))?|(\d+)))?$")
_ENGINE_TIME_FIELDS = AUDIT_TIME_FIELDS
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


def _discover_streams(
    target: Path,
    *,
    rotation_pattern: re.Pattern[str] = _ROTATED_SUFFIX_RE,
) -> list[list[Path]]:
    """Group live .jsonl and rotated/segment files per stream, newest first."""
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
        if path.name in {RELAY_GAPS_FILENAME, "relay-provenance.jsonl"}:
            continue
        match = rotation_pattern.match(path.name)
        if not match:
            continue
        base_name = match.group(1)
        ngroups = len(match.groups())
        if ngroups >= 5 and match.group(2) == "segment":
            seg_num = int(match.group(3))
            sub_num = int(match.group(4)) if match.group(4) is not None else 0
            sort_key = (2, -seg_num, -sub_num)
        elif ngroups >= 5 and match.group(5) is not None:
            sort_key = (1, int(match.group(5)), 0)
        elif ngroups >= 2 and match.group(2) is not None and match.group(2).isdigit():
            sort_key = (1, int(match.group(2)), 0)
        else:
            sort_key = (0, 0, 0)
        groups.setdefault(base_name, []).append((sort_key, path))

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
    order_key = b""
    for match in time_re.finditer(line):
        raw = match.group(1)
        if _UTC_ISO_PREFIX_RE.match(raw):
            prefix = raw[:19]
            suffix = raw[19:-1] if raw.endswith(b"Z") else raw[19:-6]
            order_key = max(order_key, prefix + suffix.rstrip(b"0").rstrip(b"."))
            if min_b is None or prefix < min_b:
                min_b = prefix
            if max_b is None or prefix > max_b:
                max_b = prefix
        else:
            dt = _parse_iso_bytes(raw, state)
            if dt is not None:
                normalized = dt.astimezone(timezone.utc).isoformat().encode("ascii")[:-6]
                utc_b = normalized[:19]
                order_key = max(order_key, utc_b + normalized[19:].rstrip(b"0").rstrip(b"."))
                if min_b is None or utc_b < min_b:
                    min_b = utc_b
                if max_b is None or utc_b > max_b:
                    max_b = utc_b
    if order_key:
        if state.get("previous_timestamp", order_key) < order_key:
            state["nonmonotonic_timestamps"] = True
        state["previous_timestamp"] = order_key
    return min_b, max_b, min_b is not None


def _row_timestamps(row: dict[str, Any], state: dict[str, Any]) -> list[datetime]:
    parsed = []
    for field in state["time_fields"]:
        val = row.get(field)
        if isinstance(val, str) and val:
            dt = _parse_iso_bytes(val.encode("ascii", errors="ignore"), state)
            if dt is not None:
                parsed.append(dt)
    return parsed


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
    max_read_rows = state["max_read_rows"]
    for raw_line in reversed(lines):
        line = raw_line.strip()
        if not line:
            continue
        if max_read_rows is not None:
            if state["rows_read"] >= max_read_rows:
                state["row_limit_hit"] = True
                state["truncated"] = True
                break
            state["rows_read"] += 1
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
        stamps = _row_timestamps(row, state)
        newest = max(stamps) if stamps else None
        if newest is not None and (newest < state["exact_lower_dt"] or min(stamps) > state["exact_upper_dt"]):
            continue
        if row_filter is not None and not row_filter(row):
            continue
        state["records"].append((newest or datetime.min.replace(tzinfo=timezone.utc), row))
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
    """Scan one file in reverse blocks. Return True if the stream can stop early."""
    block_size = state["block_size"]
    file_oldest: bytes | None = None
    stop_at_lower_bound = state["stop_at_lower_bound"]
    try:
        with ExitStack() as close:
            if state["stable_snapshot"]:
                handle, opened = close.enter_context(JsonlStore(path).read_snapshot())
                info = opened
                state["files_read"] += 1
            else:
                info = path.stat()
                state["files_read"] += 1
                if info.st_size:
                    handle = close.enter_context(path.open("rb"))
                    opened = os.fstat(handle.fileno())
                    if (opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
                        info.st_ino, info.st_size, info.st_mtime_ns
                    ):
                        state["read_errors"] += 1
                        return False
            file_size = info.st_size
            if not file_size:
                return False
            ranges = None if stop_at_lower_bound else overlap_ranges(
                path, opened, state["exact_lower_dt"], state["exact_upper_dt"]
            )
            for first, pos in ranges if ranges is not None else [(0, file_size)]:
                tail = b""
                while pos > first:
                    remaining = state["read_pages"] * state["page_bytes"] - state["bytes_read"]
                    if remaining == 0 and state["read_pages"] < state["max_pages"]:
                        state["read_pages"] += 1
                        remaining = state["page_bytes"]
                    if remaining <= 0:
                        state["byte_limit_hit"] = True
                        state["truncated"] = True
                        return False
                    want = min(block_size, pos - first)
                    read_len = min(want, remaining)
                    pos -= read_len
                    handle.seek(pos)
                    chunk = handle.read(read_len)
                    state["bytes_read"] += len(chunk)
                    parts = (chunk + tail).split(b"\n")
                    if pos > first:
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
                    if state["byte_limit_hit"] or state["row_limit_hit"]:
                        return False
                    if (stop_at_lower_bound and b_newest is not None and b_newest < lower_b
                            and not state.get("nonmonotonic_timestamps")):
                        return True
    except OSError:
        state["read_errors"] += 1
        return False
    return (stop_at_lower_bound and file_oldest is not None and file_oldest < lower_b
            and not state.get("nonmonotonic_timestamps"))


@dataclass(frozen=True)
class _ScanBudget:
    max_bytes: int
    block_size: int
    max_rows: int | None = None
    stop_at_lower_bound: bool = True
    max_pages: int = 1

    def __post_init__(self) -> None:
        if self.max_bytes <= 0 or self.block_size <= 0:
            raise ValueError("max_read_bytes and block_size must be positive")
        if self.max_rows is not None and self.max_rows <= 0:
            raise ValueError("max_read_rows must be positive")
        if not 1 <= self.max_pages <= 4:
            raise ValueError("max_pages must be between 1 and 4")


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
    """Read JSONL records overlapping the requested window."""
    return _read_jsonl_window(
        target, start_dt=start_dt, end_dt=end_dt, time_fields=time_fields, margin_s=margin_s,
        budget=_ScanBudget(max_read_bytes, block_size), row_filter=row_filter,
    )


def _read_jsonl_window(
    target: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    time_fields: tuple[str, ...],
    margin_s: float,
    budget: _ScanBudget,
    row_filter: Callable[[dict[str, Any]], bool] | None,
    merge_streams_by_time: bool = False,
    stable_snapshot: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    exact_lower_dt = (start_dt - timedelta(seconds=margin_s)).astimezone(timezone.utc)
    exact_upper_dt = (end_dt + timedelta(seconds=margin_s)).astimezone(timezone.utc)
    lower_dt = exact_lower_dt - timedelta(seconds=1.0)
    upper_dt = exact_upper_dt + timedelta(seconds=1.0)
    lower_b = lower_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    upper_b = upper_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    time_re = _compile_time_regex(time_fields)
    raw_filter = getattr(row_filter, "_raw_bytes_filter", None)
    target_path = Path(target)
    state: dict[str, Any] = {
        "records": [],
        "bytes_read": 0,
        "rows_read": 0,
        "max_read_rows": budget.max_rows,
        "row_limit_hit": False,
        "stop_at_lower_bound": budget.stop_at_lower_bound,
        "max_read_bytes": budget.max_bytes * budget.max_pages,
        "page_bytes": budget.max_bytes,
        "read_pages": 1,
        "max_pages": budget.max_pages,
        "block_size": budget.block_size,
        "byte_limit_hit": False,
        "truncated": False,
        "corrupt_lines": 0,
        "read_errors": 0 if target_path.exists() else 1,
        "files_read": 0,
        "oldest_b": None,
        "exact_lower_dt": exact_lower_dt,
        "exact_upper_dt": exact_upper_dt,
        "time_fields": time_fields,
        "stable_snapshot": stable_snapshot,
    }
    nonmonotonic = False
    for stream in _discover_streams(target_path):
        state.pop("previous_timestamp", None)
        state.pop("nonmonotonic_timestamps", None)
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
            if covered or state["byte_limit_hit"] or state["row_limit_hit"]:
                break
        nonmonotonic |= state.get("nonmonotonic_timestamps", False)
        if state["byte_limit_hit"] or state["row_limit_hit"]:
            break

    state["records"].reverse()
    if merge_streams_by_time:
        state["records"].sort(key=lambda record: record[0])
    oldest_b = state["oldest_b"]
    coverage = {
        "bytes_read": state["bytes_read"],
        "page_bytes": budget.max_bytes,
        "max_read_bytes": budget.max_bytes * budget.max_pages,
        "byte_limit_hit": state["byte_limit_hit"],
        "truncated": state["truncated"],
        "corrupt_lines": state["corrupt_lines"],
        "stop_at_lower_bound": budget.stop_at_lower_bound,
        "nonmonotonic_timestamps": nonmonotonic,
        "read_errors": state["read_errors"],
        "relay_gap_overlap": False,
        "files_read": state["files_read"],
        "oldest_record_wall": f"{oldest_b.decode('ascii')}+00:00" if oldest_b is not None else None,
        "record_count": len(state["records"]),
    }
    if budget.max_rows is not None:
        coverage.update(rows_read=state["rows_read"], max_read_rows=budget.max_rows, row_limit_hit=state["row_limit_hit"])
    if not budget.stop_at_lower_bound:
        coverage["read_pages"] = state["read_pages"]
        coverage["truncation_reasons"] = [
            reason for key, reason in (("byte_limit_hit", "audit_byte_limit"), ("row_limit_hit", "audit_row_limit"))
            if state[key]
        ]
    return [row for _, row in state["records"]], coverage


def read_engine_audit_window(
    engine_audit_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 30.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    row_filter: Callable[[dict[str, Any]], bool] | None = None,
    gap_window: tuple[datetime, datetime] | None = None,
    max_pages: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read audit streams through bounded byte pages with a shared row ceiling."""
    if max_pages is None:
        max_pages = 4 if max_read_bytes == DEFAULT_MAX_READ_BYTES else 1
    rows, coverage = _read_jsonl_window(
        engine_audit_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_ENGINE_TIME_FIELDS,
        margin_s=margin_s,
        budget=_ScanBudget(
            max_read_bytes, block_size, DEFAULT_MAX_AUDIT_ROWS,
            stop_at_lower_bound=False, max_pages=max_pages,
        ),
        row_filter=row_filter,
        merge_streams_by_time=True,
    )
    g_start, g_end = gap_window if gap_window is not None else (start_dt, end_dt)
    gap_margin = 0.0 if gap_window is not None else margin_s
    gap_cov = read_relay_gap_coverage(engine_audit_path, start_dt=g_start, end_dt=g_end, margin_s=gap_margin)
    coverage["read_errors"] += gap_cov.pop("relay_gap_read_errors", 0)
    coverage.update(gap_cov)
    coverage.update(audit_drop_coverage(rows, start_dt, end_dt))
    return rows, coverage


def read_gateway_window(
    gateway_records_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float | None = None,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    row_filter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read Gateway JSONL records for [start_dt, end_dt] without a fixed 4096-line tail cap."""
    resolved_margin = resolve_gateway_margin_s(request_deadline_s=margin_s)
    return _read_jsonl_window(
        gateway_records_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_GATEWAY_TIME_FIELDS,
        margin_s=resolved_margin,
        budget=_ScanBudget(max_read_bytes, block_size, stop_at_lower_bound=False),
        row_filter=row_filter,
        stable_snapshot=True,
    )


def read_observation_window(
    observation_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 60.0,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
    require_index: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read observation (Tetragon / runtime) JSONL records for [start_dt, end_dt]."""
    path = Path(observation_path)
    if require_index or database_path(path).exists():
        rows, coverage = [], None
        streams = _discover_streams(path)
        for member in [item for stream in streams for item in reversed(stream)] or [path]:
            remaining = max_read_bytes - (coverage["bytes_read"] if coverage else 0)
            events, current = indexed_window(
                member, start_dt - timedelta(seconds=margin_s), end_dt + timedelta(seconds=margin_s), remaining,
            )
            rows.extend(events)
            if coverage is None:
                coverage = current | {"max_read_bytes": max_read_bytes}
            else:
                for key in ("bytes_read", "read_errors", "corrupt_lines", "files_read", "record_count"):
                    coverage[key] += current[key]
                for key in ("truncated", "byte_limit_hit"):
                    coverage[key] |= current[key]
                if current["index_state"] != "ready":
                    coverage["index_state"] = current["index_state"]
        if streams != _discover_streams(path):
            coverage.update(truncated=True, index_state="stale")
        return rows, coverage
    return read_jsonl_window(
        observation_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_OBS_TIME_FIELDS,
        margin_s=margin_s,
        max_read_bytes=max_read_bytes,
        block_size=block_size,
    )


_CPU_NS_RE = re.compile(rb'"cpu_ns"\s*:\s*(\d+)')
_ELAPSED_NS_RE = re.compile(rb'"elapsed_ns"\s*:\s*(\d+)')


def make_stage_latency_filter(
    min_stage_duration_ms: float,
    allowed_stages: frozenset[str],
    timestamp_fn: Callable[[object], datetime | None],
) -> Callable[[dict[str, Any]], bool]:
    numerator, denominator = min_stage_duration_ms.as_integer_ratio()
    min_ns = numerator * 1_000_000 // denominator

    def _raw_bytes_filter(line: bytes) -> bool:
        if b'"audit_span_loss"' in line:
            return True
        if b'"stage"' not in line:
            return False
        cpu_match = _CPU_NS_RE.search(line)
        if cpu_match is not None and int(cpu_match.group(1)) >= min_ns:
            return True
        if b'"grammar_compile"' not in line:
            return False
        elapsed_match = _ELAPSED_NS_RE.search(line)
        return elapsed_match is not None and int(elapsed_match.group(1)) >= min_ns

    def _keep(rec: dict[str, Any]) -> bool:
        if rec.get("record_kind") == AUDIT_SPAN_LOSS_KIND:
            return True
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot", "slot_overflow") or rec.get("stage") not in allowed_stages:
            return False
        cpu_ns = rec.get("cpu_ns")
        if isinstance(cpu_ns, int) and not isinstance(cpu_ns, bool) and cpu_ns >= min_ns:
            return True
        elapsed_ns = rec.get("elapsed_ns")
        if rec.get("stage") == "grammar_compile" and type(elapsed_ns) is int and elapsed_ns >= min_ns:
            return True
        return False

    _keep._raw_bytes_filter = _raw_bytes_filter  # type: ignore[attr-defined]
    return _keep


def _accumulate_gw_line(
    row: dict[str, Any], ts_raw: bytes, acc: dict[str, list[Any]],
) -> None:
    rid = row["request_id"]
    phase = row.get("phase")
    upstream = row.get("upstream_request_id")
    auth = row.get("auth") if isinstance(row.get("auth"), dict) else {}
    principal = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else row.get("principal_id")
    delivery = row.get("delivery") if isinstance(row.get("delivery"), dict) else {}
    pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
    response_rid = sglang_rid_from_gateway_final(row)
    ts_str = ts_raw.decode("ascii")
    entry = acc.get(rid)
    if entry is None:
        acc[rid] = [ts_str, ts_str, upstream, principal, pod_info, phase == "final", phase == "started", response_rid]
        return
    entry[6] |= phase == "started"
    if ts_str < entry[0]:
        entry[0] = ts_str
    if ts_str > entry[1]:
        entry[1] = ts_str
    if phase == "final" or not entry[5]:
        if upstream is not None:
            entry[2] = upstream
        if principal is not None:
            entry[3] = principal
        if pod_info is not None:
            entry[4] = pod_info
        if phase == "final":
            if entry[5] and response_rid != entry[7]:
                entry[7] = None
            elif not entry[5]:
                entry[7] = response_rid
            entry[5] = True


def _scan_gw_candidates_lines(
    lines: list[bytes],
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    acc: dict[str, list[Any]],
    state: dict[str, Any],
) -> tuple[bytes | None, bytes | None]:
    block_newest: bytes | None = None
    block_oldest: bytes | None = None
    for raw_line in reversed(lines):
        line = raw_line.strip()
        if not line:
            continue
        m_ts = time_re.search(line)
        if m_ts is None:
            state["corrupt_lines"] += 1
            continue
        raw_ts = m_ts.group(1)
        if _UTC_ISO_PREFIX_RE.match(raw_ts):
            prefix = raw_ts[:19]
            norm_ts = raw_ts[:-1] + b"+00:00" if raw_ts.endswith(b"Z") else raw_ts
        else:
            dt = _parse_iso_bytes(raw_ts, state)
            if dt is None:
                continue
            utc_dt = dt.astimezone(timezone.utc)
            prefix = utc_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
            norm_ts = utc_dt.isoformat().encode("ascii")
        previous = state.get("previous_timestamp")
        if previous is not None and prefix > previous:
            state["nonmonotonic_timestamps"] = True
        state["previous_timestamp"] = prefix
        if block_newest is None or prefix > block_newest:
            block_newest = prefix
        if block_oldest is None or prefix < block_oldest:
            block_oldest = prefix
        if state["oldest_b"] is None or prefix < state["oldest_b"]:
            state["oldest_b"] = prefix
        if prefix < lower_b or prefix > upper_b:
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("request_id"), str) or not row["request_id"]:
                raise ValueError("Gateway row has no request ID")
        except (ValueError, UnicodeError, RecursionError):
            state["corrupt_lines"] += 1
            continue
        _accumulate_gw_line(row, norm_ts, acc)
    return block_newest, block_oldest


def _scan_gw_candidates_file(
    path: Path,
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    acc: dict[str, list[Any]],
    state: dict[str, Any],
) -> bool:
    block_size, max_read_bytes = state["block_size"], state["max_read_bytes"]
    tail, file_oldest = b"", None
    try:
        with JsonlStore(path).read_snapshot() as (handle, info):
            state["files_read"] += 1
            pos = info.st_size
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
                tail, complete = (parts[0], parts[1:]) if pos > 0 else (b"", parts)
                b_newest, b_oldest = _scan_gw_candidates_lines(
                    complete,
                    time_re=time_re,
                    lower_b=lower_b,
                    upper_b=upper_b,
                    acc=acc,
                    state=state,
                )
                if b_oldest is not None and (file_oldest is None or b_oldest < file_oldest):
                    file_oldest = b_oldest
                if state["byte_limit_hit"]:
                    return False
                if b_newest is not None and b_newest < lower_b and not state.get("nonmonotonic_timestamps"):
                    return True
    except OSError:
        state["read_errors"] += 1
        return False
    return file_oldest is not None and file_oldest < lower_b and not state.get("nonmonotonic_timestamps")


def _pod_matches(pod_filter: str | None, pod_info: dict[str, Any] | None) -> bool:
    if not pod_filter:
        return True
    return isinstance(pod_info, dict) and (
        pod_info.get("pod_name") == pod_filter or pod_info.get("pod_uid") == pod_filter
    )


def _build_gw_candidates_result(
    acc: dict[str, list[Any]],
    *,
    gw_start_iso: str,
    gw_end_iso: str,
    pod: str | None,
    state: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for rid in sorted(acc):
        req_start, req_end, upstream, principal, pod_info, final, started, response_rid = acc[rid]
        is_open = started and not final
        unknown_pod = is_open and pod_info is None
        if (req_end < gw_start_iso and not is_open) or req_start > gw_end_iso:
            continue
        if not unknown_pod and not _pod_matches(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": upstream,
                "principal_id": principal,
                "pod": pod_info,
                **({"pod_scope": "unknown"} if unknown_pod else {}),
                "started_at": req_start,
                "ended_at": None if is_open else req_end,
                **({"sglang_response_rid": response_rid} if response_rid is not None else {}),
            }
        )
    oldest_b = state["oldest_b"]
    coverage = {
        "bytes_read": state["bytes_read"],
        "max_read_bytes": state["max_read_bytes"],
        "byte_limit_hit": state["byte_limit_hit"],
        "truncated": state["truncated"],
        "corrupt_lines": state["corrupt_lines"],
        "nonmonotonic_timestamps": state.get("nonmonotonic_timestamps", False),
        "read_errors": state["read_errors"],
        "relay_gap_overlap": False,
        "files_read": state["files_read"],
        "oldest_record_wall": f"{oldest_b.decode('ascii')}+00:00" if oldest_b is not None else None,
        "record_count": len(candidates),
    }
    return candidates, coverage


def read_gateway_candidates_window(
    gateway_records_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    pod: str | None = None,
    margin_s: float | None = None,
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract Gateway requests overlapping the window, within the configured deadline and byte budget."""
    if max_read_bytes <= 0 or block_size <= 0:
        raise ValueError("max_read_bytes and block_size must be positive")
    resolved_margin = resolve_gateway_margin_s(request_deadline_s=margin_s)
    lower_dt = (start_dt - timedelta(seconds=resolved_margin + 1.0)).astimezone(timezone.utc)
    upper_dt = (end_dt + timedelta(seconds=resolved_margin + 1.0)).astimezone(timezone.utc)
    lower_b = lower_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    upper_b = upper_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    time_re = _compile_time_regex(_GATEWAY_TIME_FIELDS)
    acc: dict[str, list[Any]] = {}
    target_path = Path(gateway_records_path)
    state: dict[str, Any] = {
        "bytes_read": 0,
        "max_read_bytes": max_read_bytes,
        "block_size": block_size,
        "byte_limit_hit": False,
        "truncated": False,
        "corrupt_lines": 0,
        "read_errors": 0 if target_path.exists() else 1,
        "files_read": 0,
        "oldest_b": None,
    }
    nonmonotonic = False
    for stream in _discover_streams(target_path):
        state.pop("previous_timestamp", None)
        state.pop("nonmonotonic_timestamps", None)
        for path in stream:
            covered = _scan_gw_candidates_file(
                path,
                time_re=time_re,
                lower_b=lower_b,
                upper_b=upper_b,
                acc=acc,
                state=state,
            )
            if covered or state["byte_limit_hit"]:
                break
        if state["byte_limit_hit"]:
            break
    return _build_gw_candidates_result(
        acc,
        gw_start_iso=start_dt.astimezone(timezone.utc).isoformat(),
        gw_end_iso=end_dt.astimezone(timezone.utc).isoformat(),
        pod=pod,
        state=state,
    )

"""Reverse time-window JSONL reader across rotated files with byte cap and coverage."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import re
from typing import Any

from serving_runtime.config.config import MVPConfig
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.relay_gaps import RELAY_GAPS_FILENAME, read_relay_gap_coverage


DEFAULT_MAX_READ_BYTES = 128 * 1024 * 1024
DEFAULT_BLOCK_SIZE = 512 * 1024
DEFAULT_GATEWAY_MARGIN_S = float(MVPConfig.request_deadline_s)


@dataclass(frozen=True)
class WindowReadOptions:
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES
    gateway_margin_s: float | None = None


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
        if path.name == RELAY_GAPS_FILENAME:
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


def _row_within_exact_window(row: dict[str, Any], state: dict[str, Any]) -> bool:
    exact_lower = state.get("exact_lower_dt")
    exact_upper = state.get("exact_upper_dt")
    if exact_lower is None or exact_upper is None:
        return True
    parsed: list[datetime] = []
    for field in state["time_fields"]:
        val = row.get(field)
        if isinstance(val, str) and val:
            dt = _parse_iso_bytes(val.encode("ascii", errors="ignore"), state)
            if dt is not None:
                parsed.append(dt)
    if not parsed:
        return True
    return max(parsed) >= exact_lower and min(parsed) <= exact_upper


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
        if not isinstance(row, dict) or not _row_within_exact_window(row, state):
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
        "max_read_bytes": max_read_bytes,
        "block_size": block_size,
        "byte_limit_hit": False,
        "truncated": False,
        "corrupt_lines": 0,
        "read_errors": 0 if target_path.exists() else 1,
        "files_read": 0,
        "oldest_b": None,
        "exact_lower_dt": exact_lower_dt,
        "exact_upper_dt": exact_upper_dt,
        "time_fields": time_fields,
    }
    for stream in _discover_streams(target_path):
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
        "read_errors": state["read_errors"],
        "relay_gap_overlap": False,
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
    gap_window: tuple[datetime, datetime] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read engine audit plugin records across rotated/segment files for [start_dt, end_dt]."""
    rows, coverage = read_jsonl_window(
        engine_audit_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_ENGINE_TIME_FIELDS,
        margin_s=margin_s,
        max_read_bytes=max_read_bytes,
        block_size=block_size,
        row_filter=row_filter,
    )
    g_start, g_end = gap_window if gap_window is not None else (start_dt, end_dt)
    gap_margin = 0.0 if gap_window is not None else margin_s
    gap_cov = read_relay_gap_coverage(engine_audit_path, start_dt=g_start, end_dt=g_end, margin_s=gap_margin)
    coverage["read_errors"] += gap_cov.pop("relay_gap_read_errors", 0)
    coverage.update(gap_cov)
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
    return read_jsonl_window(
        gateway_records_path,
        start_dt=start_dt,
        end_dt=end_dt,
        time_fields=_GATEWAY_TIME_FIELDS,
        margin_s=resolved_margin,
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


def gateway_clock_scope(
    rows: list[dict[str, Any]], pod: str | None, at: datetime,
) -> tuple[str, str] | None:
    """Use the latest Gateway session at the query end and a single routed target node."""
    sessions = [
        (when, row["observation_session_id"]) for row in rows
        if isinstance(row.get("observation_session_id"), str)
        and (when := timestamp(row.get("recorded_at"))) is not None and when <= at
    ]
    if not sessions:
        return None
    session = max(sessions, key=lambda pair: pair[0])[1]
    nodes = set()
    for row in rows:
        if row.get("observation_session_id") != session:
            continue
        delivery = row.get("delivery")
        backend = delivery.get("backend_pod") if isinstance(delivery, dict) else None
        if not isinstance(backend, dict) or backend.get("source") != "direct_pod" or delivery.get("attempted") is not True:
            continue
        if pod is not None and pod not in (backend.get("pod_name"), backend.get("pod_uid")):
            continue
        node = backend.get("node")
        if isinstance(node, str) and node:
            nodes.add(node)
    return (next(iter(nodes)), session) if len(nodes) == 1 else None


def clock_gap_window(start: datetime, end: datetime, sample: dict[str, Any] | None) -> tuple[datetime, datetime]:
    if not sample:
        return start, end
    margin = timedelta(milliseconds=max(abs(sample["offset_lower_ms"]), abs(sample["offset_upper_ms"])))
    return start - margin, end + margin


def load_latest_clock_sample(
    observation_path: str | Path | None,
    *,
    start_dt: datetime,
    end_dt: datetime,
    max_read_bytes: int = 8 * 1024 * 1024,
    scope: tuple[str, str] | None = None,
) -> dict[str, Any] | None:
    """Find the most recent valid clock_sample overlapping [start_dt, end_dt]."""
    if observation_path is None:
        return None
    target = Path(observation_path)
    if not target.exists():
        return None
    rows, _ = read_observation_window(
        target,
        start_dt=start_dt,
        end_dt=end_dt,
        margin_s=60.0,
        max_read_bytes=max_read_bytes,
    )
    for row in reversed(rows):
        identity = row.get("identity")
        sample = identity.get("clock_sample") if isinstance(identity, dict) else row.get("clock_sample")
        if not isinstance(sample, dict) or sample.get("schema_version") != "runtime-node-clock-sample/1.0":
            continue
        if scope is not None and (sample.get("node"), sample.get("gateway_observation_session_id")) != scope:
            continue
        lower, upper = sample.get("offset_lower_ms"), sample.get("offset_upper_ms")
        if type(lower) is not int or type(upper) is not int or not (-60_000 <= lower <= upper <= 60_000):
            continue
        if upper - lower > 5_000:
            continue
        vf_raw, vu_raw = sample.get("valid_from"), sample.get("valid_until")
        if not isinstance(vf_raw, str) or not isinstance(vu_raw, str):
            continue
        vf_dt = _parse_iso_bytes(vf_raw.encode("ascii", errors="ignore"), {})
        vu_dt = _parse_iso_bytes(vu_raw.encode("ascii", errors="ignore"), {})
        if vf_dt is None or vu_dt is None or vu_dt < vf_dt:
            continue
        if vf_dt + timedelta(milliseconds=lower) <= end_dt and start_dt <= vu_dt + timedelta(milliseconds=upper):
            return sample
    return None


_CPU_NS_RE = re.compile(rb'"cpu_ns"\s*:\s*(\d+)')
_ELAPSED_NS_RE = re.compile(rb'"elapsed_ns"\s*:\s*(\d+)')


def make_stage_latency_filter(
    min_stage_duration_ms: float,
    allowed_stages: frozenset[str],
    timestamp_fn: Callable[[object], datetime | None],
) -> Callable[[dict[str, Any]], bool]:
    min_ns = int(min_stage_duration_ms * 1_000_000.0)

    def _raw_bytes_filter(line: bytes) -> bool:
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


_GW_REQ_ID_RE = re.compile(rb'"request_id"\s*:\s*"([^"\\]+)"')
_GW_PHASE_RE = re.compile(rb'"phase"\s*:\s*"([^"\\]+)"')
_GW_UPSTREAM_RE = re.compile(rb'"upstream_request_id"\s*:\s*"([^"\\]+)"')
_GW_PRINCIPAL_RE = re.compile(rb'"principal_id"\s*:\s*"([^"\\]+)"')
_GW_POD_RE = re.compile(rb'"backend_pod"\s*:\s*(\{[^{}]*\})')


def _parse_pod_cached(raw_pod: bytes, pod_cache: dict[bytes, dict[str, Any] | None], state: dict[str, Any]) -> dict[str, Any] | None:
    if raw_pod in pod_cache:
        return pod_cache[raw_pod]
    try:
        parsed = json.loads(raw_pod.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        state["corrupt_lines"] += 1
        pod_cache[raw_pod] = None
        return None
    val = parsed if isinstance(parsed, dict) else None
    if len(pod_cache) < 4096:
        pod_cache[raw_pod] = val
    return val


def _accumulate_gw_line(
    line: bytes,
    ts_raw: bytes,
    acc: dict[str, list[Any]],
    pod_cache: dict[bytes, dict[str, Any] | None],
    state: dict[str, Any],
) -> None:
    m_rid = _GW_REQ_ID_RE.search(line)
    if m_rid is None:
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            state["corrupt_lines"] += 1
            return
        if not isinstance(row, dict) or not isinstance(row.get("request_id"), str) or not row["request_id"]:
            return
        rid = row["request_id"]
        phase = row.get("phase")
        upstream = row.get("upstream_request_id")
        auth = row.get("auth") if isinstance(row.get("auth"), dict) else {}
        principal = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else row.get("principal_id")
        delivery = row.get("delivery") if isinstance(row.get("delivery"), dict) else {}
        pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
    else:
        rid = m_rid.group(1).decode("ascii")
        m_phase = _GW_PHASE_RE.search(line)
        phase = m_phase.group(1).decode("ascii") if m_phase is not None else None
        m_up = _GW_UPSTREAM_RE.search(line)
        upstream = m_up.group(1).decode("utf-8") if m_up is not None else None
        m_pr = _GW_PRINCIPAL_RE.search(line)
        principal = m_pr.group(1).decode("utf-8") if m_pr is not None else None
        m_pod = _GW_POD_RE.search(line)
        pod_info = _parse_pod_cached(m_pod.group(1), pod_cache, state) if m_pod is not None else None

    ts_str = ts_raw.decode("ascii")
    entry = acc.get(rid)
    if entry is None:
        acc[rid] = [ts_str, ts_str, upstream, principal, pod_info, phase == "final"]
        return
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
            entry[5] = True


def _scan_gw_candidates_lines(
    lines: list[bytes],
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    acc: dict[str, list[Any]],
    pod_cache: dict[bytes, dict[str, Any] | None],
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
        if block_newest is None or prefix > block_newest:
            block_newest = prefix
        if block_oldest is None or prefix < block_oldest:
            block_oldest = prefix
        if state["oldest_b"] is None or prefix < state["oldest_b"]:
            state["oldest_b"] = prefix
        if prefix < lower_b or prefix > upper_b:
            continue
        _accumulate_gw_line(line, norm_ts, acc, pod_cache, state)
    return block_newest, block_oldest


def _scan_gw_candidates_file(
    path: Path,
    *,
    time_re: re.Pattern[bytes],
    lower_b: bytes,
    upper_b: bytes,
    acc: dict[str, list[Any]],
    pod_cache: dict[bytes, dict[str, Any] | None],
    state: dict[str, Any],
) -> bool:
    try:
        file_size = path.stat().st_size
    except OSError:
        state["read_errors"] += 1
        return False
    if file_size == 0:
        state["files_read"] += 1
        return False
    block_size, max_read_bytes = state["block_size"], state["max_read_bytes"]
    pos, tail, file_oldest = file_size, b"", None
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
                tail, complete = (parts[0], parts[1:]) if pos > 0 else (b"", parts)
                b_newest, b_oldest = _scan_gw_candidates_lines(
                    complete,
                    time_re=time_re,
                    lower_b=lower_b,
                    upper_b=upper_b,
                    acc=acc,
                    pod_cache=pod_cache,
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
        req_start, req_end, upstream, principal, pod_info, _ = acc[rid]
        if req_end < gw_start_iso or req_start > gw_end_iso or not _pod_matches(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": upstream,
                "principal_id": principal,
                "pod": pod_info,
                "started_at": req_start,
                "ended_at": req_end,
            }
        )
    oldest_b = state["oldest_b"]
    coverage = {
        "bytes_read": state["bytes_read"],
        "max_read_bytes": state["max_read_bytes"],
        "byte_limit_hit": state["byte_limit_hit"],
        "truncated": state["truncated"],
        "corrupt_lines": state["corrupt_lines"],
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
    """Stream-extract ALL Gateway requests overlapping [start_dt, end_dt] without full JSON parsing."""
    if max_read_bytes <= 0 or block_size <= 0:
        raise ValueError("max_read_bytes and block_size must be positive")
    resolved_margin = resolve_gateway_margin_s(request_deadline_s=margin_s)
    lower_dt = (start_dt - timedelta(seconds=resolved_margin + 1.0)).astimezone(timezone.utc)
    upper_dt = (end_dt + timedelta(seconds=resolved_margin + 1.0)).astimezone(timezone.utc)
    lower_b = lower_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    upper_b = upper_dt.strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")
    time_re = _compile_time_regex(_GATEWAY_TIME_FIELDS)
    acc: dict[str, list[Any]] = {}
    pod_cache: dict[bytes, dict[str, Any] | None] = {}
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
    for stream in _discover_streams(target_path):
        for path in stream:
            covered = _scan_gw_candidates_file(
                path,
                time_re=time_re,
                lower_b=lower_b,
                upper_b=upper_b,
                acc=acc,
                pod_cache=pod_cache,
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

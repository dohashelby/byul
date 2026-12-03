"""Select incident clocks from current Gateway session and target node evidence."""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.window_reader import read_observation_window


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
        vf_dt = timestamp(vf_raw)
        vu_dt = timestamp(vu_raw)
        if vf_dt is None or vu_dt is None or vu_dt < vf_dt:
            continue
        if vf_dt + timedelta(milliseconds=lower) <= end_dt and start_dt <= vu_dt + timedelta(milliseconds=upper):
            return sample
    return None


def keep_scoped_event_clocks(rows: list[dict[str, Any]], scope: tuple[str, str] | None) -> None:
    for row in rows:
        identity = row.get("identity")
        sample = identity.get("clock_sample") if isinstance(identity, dict) else None
        if isinstance(sample, dict) and (sample.get("node"), sample.get("gateway_observation_session_id")) != scope:
            row["identity"] = {key: value for key, value in identity.items() if key != "clock_sample"}

"""Select incident clocks from current Gateway session and target node evidence."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from serving_runtime.enforcement.attribution import (
    CLOCK_MAX_DRIFT_PPM, qualified_direct_clock_sample, resolve_clock_sample, timestamp,
)
from serving_runtime.enforcement.clock_history import clock_evidence_for_session, read_clock_snapshot
from serving_runtime.observation.window_reader import read_observation_window


def gateway_clock_session(rows: list[dict[str, Any]], at: datetime) -> str | None:
    sessions = [
        (when, row["observation_session_id"]) for row in rows
        if isinstance(row.get("observation_session_id"), str)
        and (when := timestamp(row.get("recorded_at"))) is not None and when <= at
    ]
    return max(sessions, key=lambda pair: pair[0])[1] if sessions else None


def gateway_clock_scope(
    rows: list[dict[str, Any]], pod: str | None, at: datetime,
) -> tuple[str, str] | None:
    """Use the Gateway session at the query end and a single routed target node."""
    session = gateway_clock_session(rows, at)
    if session is None:
        return None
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


def load_incident_clock_index(
    observation_path: str | Path | None,
    *,
    start_dt: datetime,
    end_dt: datetime,
    session: str | None,
    snapshot_path: str | Path | None = None,
    context: str | None = None,
    require_observation_index: bool = False,
) -> dict:
    snapshot = {}
    if snapshot_path is not None:
        if not context:
            raise ValueError("--clock-context is required with --clock-snapshot")
        snapshot = read_clock_snapshot(snapshot_path, context=context, archived=True)
    if not session or observation_path is None:
        return snapshot
    rows, coverage = read_observation_window(
        observation_path, start_dt=start_dt, end_dt=end_dt, margin_s=60, max_read_bytes=8 * 1024 * 1024,
        require_index=require_observation_index,
    )
    if coverage.get("truncated") or coverage.get("read_errors") or coverage.get("corrupt_lines"):
        return {} if require_observation_index else snapshot
    selected = clock_evidence_for_session(snapshot, session)
    samples = {
        sample["evidence_sha256"]: sample
        for sample in selected.get("clock_samples", ())
        if qualified_direct_clock_sample(sample)
        and sample.get("gateway_observation_session_id") == session
    }
    for row in rows:
        identity = row.get("identity")
        sample = identity.get("clock_sample") if isinstance(identity, dict) else row.get("clock_sample")
        if (qualified_direct_clock_sample(sample)
                and (not require_observation_index or isinstance(sample.get("measurement"), dict))
                and sample.get("gateway_observation_session_id") == session):
            samples.setdefault(sample["evidence_sha256"], sample)
    return {"clock_samples": list(samples.values())}


def load_latest_clock_sample(
    observation_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    scope: tuple[str, str] | None,
) -> dict | None:
    """Keep the single-sample API for readers that require a direct sample."""
    if scope is None or start_dt > end_dt:
        return None
    node, session = scope
    index = load_incident_clock_index(observation_path, start_dt=start_dt, end_dt=end_dt, session=session)
    midpoint = start_dt + (end_dt - start_dt) / 2
    sample, resolution = resolve_clock_sample(index, node=node, at=midpoint, session=session)
    if sample is None or resolution.get("derivation") != "direct":
        return None
    valid_from, valid_until = (timestamp(sample[key]) for key in ("valid_from", "valid_until"))
    return sample if valid_from <= start_dt and end_dt <= valid_until else None


@dataclass(frozen=True)
class IncidentClockWindow:
    lower_ms: int
    upper_ms: int
    derivations: tuple[str, ...]

    def engine_bounds(self, start: datetime, end: datetime) -> tuple[datetime, datetime]:
        return start - timedelta(milliseconds=self.upper_ms), end - timedelta(milliseconds=self.lower_ms)

    def gap_bounds(self, start: datetime, end: datetime) -> tuple[datetime, datetime]:
        return clock_gap_window(start, end, {"offset_lower_ms": self.lower_ms, "offset_upper_ms": self.upper_ms})


def resolve_incident_clock_window(
    index: dict, start: datetime, end: datetime, scope: tuple[str, str] | None,
) -> IncidentClockWindow | None:
    """Conservatively bound the query using the same resolver as individual events."""
    if scope is None:
        return None
    node, session = scope
    index = clock_evidence_for_session(index, session)
    samples = index.get("clock_samples")
    if not isinstance(samples, list) or len(samples) > 256:
        return None
    boundaries = {
        instant for row in samples if isinstance(row, dict)
        and (row.get("node"), row.get("gateway_observation_session_id")) == scope
        for field in ("valid_from", "valid_until")
        if (instant := timestamp(row.get(field))) is not None
    }
    walls = sorted(boundaries)
    segments = []
    spans = zip(walls, walls[1:]) if len(walls) != 1 else [(walls[0], walls[0])]
    for first, last in spans:
        anchor = first + (last - first) / 2
        sample, resolution = resolve_clock_sample(index, node=node, at=anchor, session=session)
        if sample is None:
            continue
        derivation = resolution["derivation"]
        lower, upper = sample["offset_lower_ms"], sample["offset_upper_ms"]
        if derivation == "bridged":
            # Widen the bound from its anchor to either end of this part.
            drift = int((last - first).total_seconds() * CLOCK_MAX_DRIFT_PPM / 1000) + 1
            lower, upper = lower - drift, upper + drift
        if first + timedelta(milliseconds=lower) <= end and start <= last + timedelta(milliseconds=upper):
            segments.append((first, last, lower, upper, derivation))
    components = []
    for left, right, lower, upper, derivation in sorted(segments):
        if not components or components[-1][1] < left:
            components.append((left, right, lower, upper, {derivation}))
        else:
            first, last, low, high, derivations = components[-1]
            components[-1] = (
                first, max(last, right), min(low, lower), max(high, upper), derivations | {derivation},
            )
    if len(components) != 1:
        return None
    first, last, low, high, derivations = components[0]
    # Every possible engine instant for the Gateway window must be covered.
    if first + timedelta(milliseconds=high) <= start and end <= last + timedelta(milliseconds=low):
        window = IncidentClockWindow(low, high, tuple(sorted(derivations)))
        left, right = window.engine_bounds(start, end)
        if all(resolve_clock_sample(index, node=node, at=edge, session=session)[0] is not None
               for edge in walls if left <= edge <= right):
            return window
    return None


def keep_scoped_event_clocks(rows: list[dict[str, Any]], session: str | None) -> None:
    for row in rows:
        identity = row.get("identity")
        sample = identity.get("clock_sample") if isinstance(identity, dict) else None
        # With no Gateway session in the query, a collected same-node sample
        # still describes the event clock. No Gateway interval can join it.
        if isinstance(sample, dict) and (sample.get("node") != identity.get("node")
                or (session is not None and sample.get("gateway_observation_session_id") != session)):
            row["identity"] = {key: value for key, value in identity.items() if key != "clock_sample"}

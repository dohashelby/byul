"""What the control-node relay's gap log (relay-gaps.jsonl) says about management access, for Gateway readers.

The relay writes one line per gap event next to the audit copies. A stretch of the management-access
stream that the relay lost leaves no records behind, so an empty or short list cannot show that nothing
happened there. This module reads the log (append only, the last line of a gap_id is its state) and says
which gaps touch a span of time, so the answer can say that absence cannot be confirmed.

Only gaps of the management-access stream and of the transport (no stream) count here; gaps of the engine
audit streams are not about management access. Times are the control node's UTC clock, the records' times
are the engine node's, so a margin covers the difference between the two clocks.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import Any

from serving_runtime.enforcement.events import ObservationQuery

GAP_LOG = "relay-gaps.jsonl"
GAP_SCHEMA = "node-observation-relay-gap/1.0"
MANAGEMENT_PREFIX = "management_access/"
MARGIN_S = 60.0
RECENT_S = 3600
MAX_BYTES = 4 * 1024 * 1024
MAX_LISTED = 50
NOTE = "이 구간은 유실이 있어 접근 없음을 확정할 수 없음"


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        moment: datetime | None = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        moment = None
    if moment is None:
        return None
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _readable(row: object) -> bool:
    if not isinstance(row, dict) or row.get("schema") != GAP_SCHEMA:
        return False
    cause = row.get("cause")
    return (
        isinstance(row.get("gap_id"), str) and bool(row["gap_id"])
        and (row.get("stream") is None or isinstance(row["stream"], str))
        and isinstance(cause, dict) and isinstance(cause.get("name"), str)
        and _time(row.get("opened_at")) is not None
        and (row.get("closed_at") is None or _time(row["closed_at"]) is not None)
    )


def _public(row: dict[str, Any]) -> dict[str, Any]:
    cause = row["cause"]
    return {
        "gap_id": row["gap_id"], "stream": row["stream"], "cause": {"name": cause["name"], "error": cause.get("error")},
        "opened_at": row["opened_at"], "closed_at": row["closed_at"],
        "segment_before": row.get("segment_before"), "segment_after": row.get("segment_after"),
    }


def _read(audit_path: str | Path | None) -> dict[str, Any]:
    """Final state of every management-access gap in the log: status, gaps, count of lines that cannot be read."""
    if audit_path is None:
        return {"status": "not_configured", "gaps": [], "unreadable": 0}
    target = Path(audit_path)
    path = (target if target.is_dir() else target.parent) / GAP_LOG
    try:
        size = os.stat(path).st_size
        with open(path, "rb") as handle:
            if size > MAX_BYTES:
                handle.seek(size - MAX_BYTES)
                handle.readline()
            raw = handle.read(MAX_BYTES)
    except FileNotFoundError:
        return {"status": "absent", "gaps": [], "unreadable": 0}
    except OSError:
        return {"status": "read_error", "gaps": [], "unreadable": 0}
    final: dict[str, dict[str, Any]] = {}
    unreadable = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            unreadable += 1
            continue
        if not _readable(row):
            unreadable += 1
            continue
        final[row["gap_id"]] = row
    gaps = [row for row in final.values() if row["stream"] is None or row["stream"].startswith(MANAGEMENT_PREFIX)]
    return {"status": "present", "gaps": gaps, "unreadable": unreadable}


def _reach(row: dict[str, Any], now: datetime) -> tuple[datetime, datetime]:
    return _time(row["opened_at"]), (now if row["closed_at"] is None else _time(row["closed_at"]))  # type: ignore[return-value]


def coverage_for_span(
    audit_path: str | Path | None, start: datetime | None, end: datetime, *, now: datetime | None = None
) -> dict[str, Any]:
    """Gaps touching [start, end] (start None: from the beginning of the journal)."""
    now = now or datetime.now(timezone.utc)
    read = _read(audit_path)
    margin = timedelta(seconds=MARGIN_S)
    touching = []
    for row in read["gaps"]:
        opened, closed = _reach(row, now)
        if opened <= end + margin and (start is None or start - margin <= closed):
            touching.append((opened, row))
    touching.sort(key=lambda item: item[0], reverse=True)
    status = read["status"]
    if status == "not_configured":
        confirmable: bool | None = None
    else:
        confirmable = not (touching or read["unreadable"] or status == "read_error")
    return {
        "relay_gap_status": status,
        "relay_gap_overlap": bool(touching) or status == "read_error",
        "relay_gaps": [_public(row) for _, row in touching[:MAX_LISTED]],
        "relay_gaps_total": len(touching),
        "relay_gap_unreadable_lines": read["unreadable"],
        "window": {"from": None if start is None else start.isoformat(), "until": end.isoformat()},
        "absence_confirmable": confirmable,
        "note": NOTE if confirmable is False else None,
    }


def recent_summary(audit_path: str | Path | None, *, now: datetime | None = None) -> dict[str, Any]:
    """How many management-access gaps touched the last hour, and the latest gap whenever it was."""
    now = now or datetime.now(timezone.utc)
    read = _read(audit_path)
    reached = sorted(((_reach(row, now), row) for row in read["gaps"]), key=lambda item: (item[0][1], item[0][0]))
    since = now - timedelta(seconds=RECENT_S)
    return {
        "status": read["status"],
        "recent_window_s": RECENT_S,
        "recent_count": sum(1 for (_, closed), _row in reached if closed >= since),
        "last": _public(reached[-1][1]) if reached else None,
        "unreadable_lines": read["unreadable"],
    }


class GapAwareObservationQuery(ObservationQuery):
    """The observation query; an answer about management access also says which relay gaps touch it."""

    def __init__(self, path: str | Path, *, gap_audit_path: str | Path | None = None) -> None:
        super().__init__(path)
        self.gap_audit_path = gap_audit_path

    def query(self, filters: dict[str, str] | None = None) -> dict[str, Any]:
        payload = super().query(filters)
        if (filters or {}).get("source") != "management_listener":
            return payload
        listed = payload["observations"]
        cut = payload["counts"]["total"] > len(listed) or payload["window"]["truncated"]
        times = [moment for moment in (_time(item.get("observed_at")) for item in listed) if moment is not None]
        end = _time(payload["generated_at"]) or datetime.now(timezone.utc)
        payload["coverage"] = coverage_for_span(self.gap_audit_path, min(times) if cut and times else None, end)
        return payload

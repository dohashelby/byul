"""Gap records of the control-node relay (tools/node_observation_relay.py).

A gap is a stretch of an observation stream that did not arrive. Two kinds:
- a lost stretch (source replaced, truncated, removed, a rotated generation missing): over the moment
  the relay sees it, so it is recorded already closed and never stays open;
- a broken transport: open until the saved streams have caught up.
Every event is also one line of `relay-gaps.jsonl` in the audit directory (append only). The lines are
queued in the relay state first, so a write that fails is tried again on a later cycle, also after a restart.
"""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any
import uuid

GAP_SCHEMA = "node-observation-relay-gap/1.0"
GAP_LOG = "relay-gaps.jsonl"
LOST_BACKFILL = "not_available"  # the bytes of a lost stretch are not coming back


def new_gap(cause: str, error: str, now: datetime, last_healthy_at: str | None, attempts: int = 0) -> dict:
    return {
        "gap_id": uuid.uuid4().hex, "opened_at": now.isoformat(), "backfill_since": now.isoformat(),
        "last_healthy_at": last_healthy_at, "cause": [{"name": cause, "error": error}],
        "attempts": attempts, "closed_at": None, "backfill": None,
    }


class GapLogMixin:
    """Needs `state`, `audit_dir`, `_append` and `_append_error` from the relay."""

    state: dict[str, Any]
    audit_dir: Any
    _append_error: type[Exception]

    def _open_gap(self, cause: str, error: str, now: datetime, attempts: int = 0) -> dict:
        gap = new_gap(cause, error, now, self.state["last_ok_at"], attempts)
        self.state["gaps"].append(gap)
        self._log_gap(gap, None, None, None)
        return gap

    def _transport_gap(self) -> dict | None:
        return next((g for g in self.state["gaps"] if g["cause"][0]["name"] == "transport"), None)

    def _transport_failed(self, code: str, now: datetime) -> None:
        gap = self._transport_gap()
        if gap is None:
            self._open_gap("transport", code, now, attempts=1)
        else:
            gap["attempts"] += 1
            gap["cause"][0]["error"] = code

    def _transport_recovered(self, now: datetime) -> None:
        gap = self._transport_gap()
        if gap is None:
            return
        gap.update(closed_at=now.isoformat(), backfill="resumed_from_saved_offset")
        self.state["gaps"].remove(gap)
        self.state["last_gap"] = gap
        self._log_gap(gap, None, None, None)
        self.state["reconnect_count"] += 1

    def _lose(self, key: str, cause: str, error: str, now: datetime, before: int, after: int) -> None:
        """A stretch of one stream is gone: record it as already closed (it does not stay open)."""
        began = self.state["last_ok_at"] or now.isoformat()
        gap = new_gap(cause, error, now, self.state["last_ok_at"])
        gap.update(opened_at=began, backfill_since=began, closed_at=now.isoformat(), backfill=LOST_BACKFILL)
        self.state["last_gap"] = gap
        self._log_gap(gap, key, before, after)

    def _log_gap(self, gap: dict, stream: str | None, before: int | None, after: int | None) -> None:
        if self.audit_dir is None:
            return
        cause = gap["cause"][0]
        self.state.setdefault("gap_lines", []).append({
            "schema": GAP_SCHEMA, "gap_id": gap["gap_id"], "stream": stream,
            "cause": {"name": cause["name"], "error": cause["error"]},
            "opened_at": gap["opened_at"], "closed_at": gap["closed_at"], "last_healthy_at": gap["last_healthy_at"],
            "segment_before": before, "segment_after": after,
        })

    def _flush_gap_lines(self) -> bool:
        pending = self.state.get("gap_lines") or []
        if not pending or self.audit_dir is None:
            return True
        try:
            self._append(self.audit_dir / GAP_LOG, b"".join((json.dumps(item, sort_keys=True) + "\n").encode() for item in pending))  # type: ignore[attr-defined]
        except self._append_error:
            return False
        self.state["gap_lines"] = []
        return True

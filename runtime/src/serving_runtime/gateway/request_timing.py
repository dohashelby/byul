"""Bounded opt-in Gateway timings for the existing authorized evidence endpoint."""

from __future__ import annotations

from collections import OrderedDict
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Lock
from time import monotonic_ns
from typing import Any


@dataclass
class RequestTiming:
    started_monotonic_ns: int = field(default_factory=monotonic_ns)
    offsets_ns: dict[str, int] = field(default_factory=dict)
    journal_appended: dict[str, bool] = field(default_factory=dict)
    gateway_slot: dict[str, int | bool] | None = None
    principal_limit: dict[str, int | None] | None = None
    rejection: dict[str, Any] | None = None

    def mark(self, name: str) -> None:
        self.offsets_ns[name] = monotonic_ns() - self.started_monotonic_ns

    def slot_decided(self, in_flight: int, limit: int, granted: bool, *, waiting: int = 0) -> None:
        self.mark("gateway_slot_decided")
        self.gateway_slot = {"in_flight_before": in_flight, "limit": limit, "waiting": waiting, "granted": granted}

    def principal_checked(self, in_flight: int | None, limit: int | None) -> None:
        self.mark("principal_limit_checked")
        self.principal_limit = {"in_flight_before": in_flight, "limit": limit}

    def rejected(self, decision, retry_after_s: int | str | None) -> None:
        self.rejection = {
            "http_status": 429, "reason_code": decision.reason_code, "rule_id": decision.rule_id,
            "source": decision.source, "retry_after_s": int(retry_after_s) if retry_after_s is not None else None,
        }

    def document(self) -> dict[str, Any]:
        return {
            "schema_version": "gateway-request-timing/1.0",
            "started_monotonic_ns": self.started_monotonic_ns,
            "offsets_ns": self.offsets_ns,
            "journal_appended": self.journal_appended,
            "gateway_slot": self.gateway_slot,
            "principal_limit": self.principal_limit,
            "rejection": self.rejection,
        }


current_request_timing: ContextVar[RequestTiming | None] = ContextVar("gateway_request_timing", default=None)


def mark_request_timing(name: str) -> None:
    timing = current_request_timing.get()
    if timing is not None:
        timing.mark(name)


class RequestTimings:
    """Process-local, completed requests only. Evict the oldest completion first."""

    def __init__(self, capacity: int = 4096) -> None:
        self._capacity = capacity
        self._items: OrderedDict[str, RequestTiming] = OrderedDict()
        self._lock = Lock()

    def remember(self, request_id: str, timing: RequestTiming) -> None:
        with self._lock:
            self._items[request_id] = timing
            if len(self._items) > self._capacity:
                self._items.popitem(last=False)

    def lookup(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            timing = self._items.get(request_id)
        return timing.document() if timing is not None else None

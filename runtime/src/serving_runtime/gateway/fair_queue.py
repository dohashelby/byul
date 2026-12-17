"""Fair waiting for Gateway-wide inference slots.

When every inference slot is busy the original Gateway refuses at once with
429. With a fair queue, a request may wait a short, bounded time instead, and
the next free slot goes to the waiting principal that has received the least
service so far. This is the Virtual Token Counter (VTC) idea from "Fairness in
Serving Large Language Models" (Sheng et al., OSDI 2024) applied at the
admission layer:

* every principal ("flow") has a counter of service it has been charged
  (input tokens plus requested output tokens, charged when the request starts);
* a free slot is handed to the earliest waiting request of the flow with the
  smallest counter;
* when a flow starts waiting after being idle, its counter is lifted to the
  smallest counter among waiting flows, so an idle flow cannot bank credit and
  then crowd the others out.

The Gateway only controls admission. It cannot reorder work already inside the
engine's continuous batch, so this bounds how much one principal can take from
the others at the door; it does not guarantee per-token latency.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
import threading
import time
from typing import Callable

from serving_runtime.gateway.request_timing import current_request_timing, mark_request_timing


ANONYMOUS_FLOW = "_anonymous"
REFUSED_QUEUE_FULL = "fair_queue_full"
REFUSED_QUEUE_TIMEOUT = "fair_queue_timeout"


@dataclass
class _Waiter:
    flow_id: str
    estimated_cost: int = 0
    event: threading.Event = field(default_factory=threading.Event)
    granted: bool = False
    abandoned: bool = False


class FairSlotPool:
    """Concurrency slots with optional VTC-ordered waiting.

    ``try_acquire`` / ``release`` / ``status`` match ``ConcurrencyLimiter`` so
    the pool can replace it. ``acquire_fair`` waits up to ``wait_s`` seconds.
    """

    def __init__(
        self,
        limit: int,
        *,
        wait_s: float = 0.0,
        max_waiting: int = 16,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        if not isinstance(max_waiting, int) or isinstance(max_waiting, bool) or max_waiting < 0:
            raise ValueError("max_waiting must be a non-negative integer")
        if not (wait_s >= 0.0) or wait_s == float("inf"):
            raise ValueError("wait_s must be a finite non-negative number")
        self._limit = limit
        self._wait_s = float(wait_s)
        self._max_waiting = max_waiting
        self._clock = clock
        self._lock = threading.Lock()
        self._in_flight = 0
        self._counters: dict[str, int] = {}
        self._queues: OrderedDict[str, deque[_Waiter]] = OrderedDict()
        self._waiting = 0
        self._floor = 0
        self._stats = {"granted_direct": 0, "granted_after_wait": 0, "refused_full": 0, "refused_timeout": 0}

    @property
    def waits(self) -> bool:
        return self._wait_s > 0.0 and self._max_waiting > 0

    # ConcurrencyLimiter-compatible surface -------------------------------
    def try_acquire(self) -> bool:
        with self._lock:
            granted = self._in_flight < self._limit and not self._waiting
            self._record_slot_decision(granted)
            if not granted:
                return False
            self._in_flight += 1
            self._stats["granted_direct"] += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._in_flight <= 0:
                raise RuntimeError("in-flight request counter underflow")
            self._in_flight -= 1
            mark_request_timing("gateway_slot_released")
            self._hand_off_locked()

    def status(self) -> dict[str, int]:
        with self._lock:
            return {"in_flight": self._in_flight, "limit": self._limit}

    # Fair waiting --------------------------------------------------------
    def acquire_fair(self, flow_id: str | None, *, estimated_cost: int = 0) -> bool | str:
        """Take a slot now, or wait in VTC order. Returns True or a refusal ID."""
        flow = flow_id or ANONYMOUS_FLOW
        reserve = max(0, int(estimated_cost))
        with self._lock:
            if self._in_flight < self._limit and not self._waiting:
                self._record_slot_decision(True)
                self._in_flight += 1
                if reserve > 0:
                    self._counters[flow] = self._counters.get(flow, 0) + reserve
                self._stats["granted_direct"] += 1
                return True
            if not self.waits or self._waiting >= self._max_waiting:
                self._record_slot_decision(False)
                self._stats["refused_full"] += 1
                return REFUSED_QUEUE_FULL if self.waits else False
            waiter = _Waiter(flow, estimated_cost=reserve)
            queue = self._queues.get(flow)
            if queue is None:
                # Lift an idle flow so it cannot bank credit while away.
                backlogged = [self._counters.get(name, 0) for name in self._queues]
                floor = min(backlogged) if backlogged else self._floor
                self._counters[flow] = max(self._counters.get(flow, 0), floor)
                queue = deque()
                self._queues[flow] = queue
            queue.append(waiter)
            self._waiting += 1
        waiter.event.wait(self._wait_s)
        with self._lock:
            if waiter.granted:
                mark_request_timing("gateway_slot_grant_observed")
                self._stats["granted_after_wait"] += 1
                return True
            self._record_slot_decision(False)
            waiter.abandoned = True
            self._remove_waiter_locked(waiter)
            self._stats["refused_timeout"] += 1
            return REFUSED_QUEUE_TIMEOUT

    def charge(self, flow_id: str | None, cost: int) -> None:
        """Add served cost (tokens) to a flow's virtual counter."""
        if cost <= 0:
            return
        flow = flow_id or ANONYMOUS_FLOW
        with self._lock:
            self._counters[flow] = self._counters.get(flow, 0) + cost

    def refund(self, flow_id: str | None, cost: int) -> None:
        """Remove reserved cost that was not served (never below zero)."""
        if cost <= 0:
            return
        flow = flow_id or ANONYMOUS_FLOW
        with self._lock:
            if flow in self._counters:
                self._counters[flow] = max(0, self._counters[flow] - cost)

    def settle(self, flow_id: str | None, reserved: int, actual: int) -> None:
        """Reconcile a previously reserved estimated cost with actual measured cost."""
        delta = int(actual) - max(0, int(reserved))
        if delta > 0:
            self.charge(flow_id, delta)
        elif delta < 0:
            self.refund(flow_id, -delta)

    def fair_status(self) -> dict[str, object]:
        with self._lock:
            return {
                "in_flight": self._in_flight,
                "limit": self._limit,
                "waiting": self._waiting,
                "wait_s": self._wait_s,
                "max_waiting": self._max_waiting,
                "counters": dict(self._counters),
                **self._stats,
            }

    # Internals -----------------------------------------------------------
    def _record_slot_decision(self, granted: bool) -> None:
        timing = current_request_timing.get()
        if timing is not None:
            timing.slot_decided(self._in_flight, self._limit, granted, waiting=self._waiting)

    def _hand_off_locked(self) -> None:
        while self._in_flight < self._limit and self._waiting:
            flow = min(self._queues, key=lambda name: (self._counters.get(name, 0), list(self._queues).index(name)))
            queue = self._queues[flow]
            waiter = queue.popleft()
            self._waiting -= 1
            if waiter.abandoned:
                if not queue:
                    del self._queues[flow]
                    self._floor = self._counters.get(flow, 0)
                continue
            waiter.granted = True
            self._in_flight += 1
            if waiter.estimated_cost > 0:
                self._counters[flow] = self._counters.get(flow, 0) + waiter.estimated_cost
            if not queue:
                del self._queues[flow]
                self._floor = self._counters.get(flow, 0)
            waiter.event.set()

    def _remove_waiter_locked(self, waiter: _Waiter) -> None:
        queue = self._queues.get(waiter.flow_id)
        if queue is None:
            return
        try:
            queue.remove(waiter)
        except ValueError:
            return
        self._waiting -= 1
        if not queue:
            del self._queues[waiter.flow_id]

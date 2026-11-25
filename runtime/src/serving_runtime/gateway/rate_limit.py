"""Thread-safe admission budgets for configured inference principals."""

from __future__ import annotations

from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns
from typing import Callable

from serving_runtime.gateway.auth import Principal, PrincipalRateLimit


_NANOSECONDS_PER_SECOND = 1_000_000_000
_REQUEST_CREDIT = 60 * _NANOSECONDS_PER_SECOND


@dataclass(frozen=True)
class _Budget:
    limit: PrincipalRateLimit
    updated_ns: int
    credit: int


class PrincipalRateLimiter:
    """Use one continuous-refill token bucket per configured principal ID."""

    def __init__(self, clock_ns: Callable[[], int] = monotonic_ns) -> None:
        self._clock_ns = clock_ns
        self._lock = Lock()
        self._budgets: dict[str, _Budget] = {}

    def admit(self, principal: Principal | None, acquire_slot: Callable[[], bool]) -> tuple[bool, int | None]:
        """Return admission and a retry delay when the principal budget is exhausted.

        Only consume rate credit when a concurrency slot is available. A rate
        refusal never tries to take a slot, and a slot refusal leaves the
        principal's available credit unchanged.
        """
        if principal is None or principal.rate_limit is None:
            return acquire_slot(), None
        limit = principal.rate_limit
        with self._lock:
            now = self._clock_ns()
            capacity = limit.burst * _REQUEST_CREDIT
            budget = self._budgets.get(principal.principal_id)
            credit = capacity
            if budget is not None and budget.limit == limit:
                credit = min(capacity, budget.credit + (now - budget.updated_ns) * limit.requests_per_minute)
            if credit < _REQUEST_CREDIT:
                deficit = _REQUEST_CREDIT - credit
                credit_per_second = limit.requests_per_minute * _NANOSECONDS_PER_SECOND
                retry_after = (deficit + credit_per_second - 1) // credit_per_second
                return False, retry_after
            if not acquire_slot():
                return False, None
            self._budgets[principal.principal_id] = _Budget(limit, now, credit - _REQUEST_CREDIT)
            return True, None

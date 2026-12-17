"""Thread-safe admission budgets for configured inference principals.

Besides the original per-principal request token bucket, a principal can opt in
to two fairness controls so one user cannot starve the others:

* ``max_concurrent`` caps how many requests one principal may hold at a time,
  so a single principal cannot fill every Gateway-wide inference slot.
* ``tokens_per_minute`` / ``token_burst`` add a token budget. Cost is charged
  after the input is counted (input tokens plus the requested ``max_tokens``),
  and a new request is refused while the balance is below one token. The
  balance may go negative, so overshoot is bounded by ``max_concurrent`` times
  the context limit.

Nothing changes for a principal whose rate limit lacks the optional keys.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from threading import Lock
from time import monotonic_ns
from typing import Callable

from serving_runtime.gateway.auth import Principal, PrincipalRateLimit
from serving_runtime.gateway.request_timing import current_request_timing
from serving_runtime.gateway.shared_budget import BudgetStore


_NANOSECONDS_PER_SECOND = 1_000_000_000
_REQUEST_CREDIT = 60 * _NANOSECONDS_PER_SECOND
_TOKEN_CREDIT = 60 * _NANOSECONDS_PER_SECOND

# Why a request was refused. ``None`` means the Gateway-wide slot pool was full.
REASON_PRINCIPAL_RATE = "principal_rate_limit"
REASON_PRINCIPAL_CONCURRENCY = "principal_max_concurrent"
REASON_PRINCIPAL_TOKENS = "principal_token_budget"


@dataclass(frozen=True)
class _Budget:
    limit: PrincipalRateLimit
    updated_ns: int
    credit: int


@dataclass(frozen=True)
class _TokenBudget:
    tokens_per_minute: int
    token_burst: int
    updated_ns: int
    credit: int


@dataclass(frozen=True)
class Admission:
    admitted: bool
    # None with admitted=False means the Gateway-wide concurrency pool is full.
    reason: str | None = None
    retry_after: int | None = None


class PrincipalRateLimiter:
    """Use one continuous-refill token bucket per configured principal ID."""

    def __init__(self, clock_ns: Callable[[], int] = monotonic_ns, *, store=None) -> None:
        self._clock_ns = clock_ns
        self._store = store if store is not None else BudgetStore(os.environ.get("BYUL_SHARED_BUDGET_DIR"), clock_ns)
        self._lock = Lock()
        self._budgets: dict[str, _Budget] = {}
        self._token_budgets: dict[str, _TokenBudget] = {}
        self._in_flight: dict[str, int] = {}

    def admit(self, principal: Principal | None, acquire_slot: Callable[[], bool]) -> tuple[bool, int | None]:
        """Return admission and a retry delay when the principal budget is exhausted.

        Only consume rate credit when a concurrency slot is available. A rate
        refusal never tries to take a slot, and a slot refusal leaves the
        principal's available credit unchanged.

        Kept for existing callers. A principal concurrency or token refusal is
        reported like a rate refusal, with a retry delay.
        """
        admission = self.admit_request(principal, acquire_slot)
        return admission.admitted, admission.retry_after

    def admit_request(
        self,
        principal: Principal | None,
        acquire_slot: Callable[[], bool | str],
    ) -> Admission:
        if principal is None or (not self._store.shared and not principal.group_id):
            return self._admit_local(principal, acquire_slot)
        refusal = self._store.change(principal, "reserve")
        if refusal:
            return Admission(False, *refusal)
        admitted = False
        try:
            if self._store.shared:
                granted = acquire_slot()
                result = Admission(granted is True, granted if isinstance(granted, str) else None)
                if result.admitted:
                    with self._lock:
                        pid = principal.principal_id
                        self._in_flight[pid] = self._in_flight.get(pid, 0) + 1
            else:
                result = self._admit_local(principal, acquire_slot)
            admitted = result.admitted
            return result
        finally:
            if not admitted:
                self._store.change(principal, "cancel")

    def _admit_local(
        self,
        principal: Principal | None,
        acquire_slot: Callable[[], bool | str],
    ) -> Admission:
        """Admit one request and say why it was refused.

        Order: request rate, token budget, principal concurrency, then the
        Gateway-wide slot. The principal's shares are reserved first and given
        back if the slot is not granted, so a slot refusal leaves the
        principal's credit unchanged. ``acquire_slot`` runs outside this
        limiter's lock because a fair queue may wait for a slot. It returns
        True when granted, False when the pool is full, or a refusal rule ID.
        """
        if principal is None:
            granted = acquire_slot()
            if granted is True:
                return Admission(True)
            return Admission(False, granted if isinstance(granted, str) else None, None)
        limit = principal.rate_limit
        principal_id = principal.principal_id
        # A cap can be enabled while these requests are still running.
        if limit is None:
            with self._lock:
                self._in_flight[principal_id] = self._in_flight.get(principal_id, 0) + 1
            granted = False
            try:
                granted = acquire_slot()
                return Admission(granted is True, granted if isinstance(granted, str) else None)
            finally:
                if granted is not True:
                    with self._lock:
                        self._drop_in_flight(principal_id)
        with self._lock:
            now = self._clock_ns()
            timing = current_request_timing.get()
            if timing is not None:
                count = self._in_flight.get(principal_id, 0) if limit.max_concurrent is not None else None
                timing.principal_checked(count, limit.max_concurrent)
            capacity = limit.burst * _REQUEST_CREDIT
            budget = self._budgets.get(principal_id)
            credit = capacity
            if budget is not None and budget.limit == limit:
                credit = min(capacity, budget.credit + (now - budget.updated_ns) * limit.requests_per_minute)
            if credit < _REQUEST_CREDIT:
                deficit = _REQUEST_CREDIT - credit
                credit_per_second = limit.requests_per_minute * _NANOSECONDS_PER_SECOND
                retry_after = (deficit + credit_per_second - 1) // credit_per_second
                return Admission(False, REASON_PRINCIPAL_RATE, retry_after)
            token_refusal = self._token_refusal(principal, limit, now)
            if token_refusal is not None:
                return token_refusal
            if limit.max_concurrent is not None and self._in_flight.get(principal_id, 0) >= limit.max_concurrent:
                return Admission(False, REASON_PRINCIPAL_CONCURRENCY, 1)
            # Reserve the principal's shares before asking for a slot.
            self._budgets[principal_id] = _Budget(limit, now, credit - _REQUEST_CREDIT)
            self._in_flight[principal_id] = self._in_flight.get(principal_id, 0) + 1
        granted = False
        try:
            granted = acquire_slot()
            return Admission(granted is True, granted if isinstance(granted, str) else None)
        finally:
            if granted is not True:
                with self._lock:
                    reserved = self._budgets.get(principal_id)
                    if reserved is not None and reserved.limit == limit:
                        self._budgets[principal_id] = _Budget(limit, reserved.updated_ns, reserved.credit + _REQUEST_CREDIT)
                    self._drop_in_flight(principal_id)

    def release(self, principal: Principal | None) -> None:
        """Give back the principal's concurrency share taken by ``admit_request``."""
        if principal is None:
            return
        with self._lock:
            if principal.principal_id not in self._in_flight and (
                principal.rate_limit is None or principal.rate_limit.max_concurrent is None
            ):
                return
            self._drop_in_flight(principal.principal_id)
            timing = current_request_timing.get()
            if timing is not None:
                timing.mark("principal_slot_released")
        self._store.change(principal, "release")

    def _drop_in_flight(self, principal_id: str) -> None:
        count = self._in_flight.get(principal_id, 0)
        if count <= 0:
            raise RuntimeError("principal in-flight request counter underflow")
        if count == 1:
            del self._in_flight[principal_id]
        else:
            self._in_flight[principal_id] = count - 1

    def charge_tokens(self, principal: Principal | None, tokens: int) -> Admission | None:
        """Charge a request's tokens to the principal's token budget, if configured."""
        if tokens > 0:
            refusal = self._store.change(principal, "tokens", tokens)
            if refusal:
                return Admission(False, *refusal)
        if self._store.shared:
            return None
        if principal is None or principal.rate_limit is None or principal.rate_limit.tokens_per_minute is None:
            return
        if tokens <= 0:
            return
        limit = principal.rate_limit
        with self._lock:
            now = self._clock_ns()
            credit = self._token_credit(principal.principal_id, limit, now)
            self._token_budgets[principal.principal_id] = _TokenBudget(
                limit.tokens_per_minute,
                limit.token_burst or limit.tokens_per_minute,
                now,
                credit - tokens * _TOKEN_CREDIT,
            )

    def refund_tokens(self, principal: Principal | None, tokens: int) -> None:
        """Give back reserved output tokens that the engine did not generate."""
        if tokens > 0:
            self._store.change(principal, "tokens", -tokens)
        if self._store.shared:
            return
        if principal is None or principal.rate_limit is None or principal.rate_limit.tokens_per_minute is None:
            return
        if tokens <= 0:
            return
        limit = principal.rate_limit
        with self._lock:
            now = self._clock_ns()
            credit = self._token_credit(principal.principal_id, limit, now)
            capacity = (limit.token_burst or limit.tokens_per_minute) * _TOKEN_CREDIT
            self._token_budgets[principal.principal_id] = _TokenBudget(
                limit.tokens_per_minute,
                limit.token_burst or limit.tokens_per_minute,
                now,
                min(capacity, credit + tokens * _TOKEN_CREDIT),
            )

    def status(self) -> dict[str, dict[str, int]]:
        """Return per-principal in-flight counts across live configuration changes."""
        with self._lock:
            return {"in_flight": dict(self._in_flight)}

    def _token_credit(self, principal_id: str, limit: PrincipalRateLimit, now: int) -> int:
        tokens_per_minute = limit.tokens_per_minute or 0
        capacity = (limit.token_burst or tokens_per_minute) * _TOKEN_CREDIT
        budget = self._token_budgets.get(principal_id)
        if budget is None or (budget.tokens_per_minute, budget.token_burst) != (
            tokens_per_minute,
            limit.token_burst or tokens_per_minute,
        ):
            return capacity
        return min(capacity, budget.credit + (now - budget.updated_ns) * tokens_per_minute)

    def _token_refusal(self, principal: Principal, limit: PrincipalRateLimit, now: int) -> Admission | None:
        if limit.tokens_per_minute is None:
            return None
        credit = self._token_credit(principal.principal_id, limit, now)
        if credit >= _TOKEN_CREDIT:
            return None
        deficit = _TOKEN_CREDIT - credit
        credit_per_second = limit.tokens_per_minute * _NANOSECONDS_PER_SECOND
        return Admission(False, REASON_PRINCIPAL_TOKENS, (deficit + credit_per_second - 1) // credit_per_second)

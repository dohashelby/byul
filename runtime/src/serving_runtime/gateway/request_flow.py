"""Validated chat request flow and concurrent-request accounting."""

from __future__ import annotations

from dataclasses import replace
import json
import socket
import threading
import time
from datetime import datetime
from typing import Callable

from serving_runtime.observation.account_activity import token_counts
from serving_runtime.policy.approval import ApprovalResult
from serving_runtime.gateway.agent_fields import summarize_response_tool_calls
from serving_runtime.gateway.auth import (
    CHAT_ROUTE,
    COMPLETIONS_ROUTE,
    AuthState,
    Principal as Principal,
    not_configured,
)
from serving_runtime.gateway.priority import compute_request_priority
from serving_runtime.gateway.cache_isolation import (
    CacheSaltKey,
    isolation_status as isolation_status,
    unavailable_message as unavailable_message,
)
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.engine_client import (
    RequestDeadlineExceeded as RequestDeadlineExceeded,
    TokenizeHTTPError as TokenizeHTTPError,
)
from serving_runtime.gateway.pod_dispatch import PodDispatch
from serving_runtime.gateway.fair_queue import REFUSED_QUEUE_FULL, REFUSED_QUEUE_TIMEOUT
from serving_runtime.gateway.rate_limit import (
    REASON_PRINCIPAL_CONCURRENCY,
    REASON_PRINCIPAL_RATE,
    REASON_PRINCIPAL_TOKENS,
    PrincipalRateLimiter,
)
from serving_runtime.policy.policy import PolicyState
from serving_runtime.policy.policy_state import RevocationState, evaluate_policy
from serving_runtime.policy.selected_profile import SAMPLING_FIELDS as SAMPLING_FIELDS
from serving_runtime.gateway.relay import Relay, StreamResponse as StreamResponse, engine_error
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.request_timing import (
    RequestTiming,
    RequestTimings,
    current_request_timing,
    mark_request_timing,
)
from serving_runtime.gateway.response_timeout import write_response_before
from serving_runtime.gateway.validator import (
    Decision,
    attach_image_meta as attach_image_meta,
    validate_request as validate_request,
)

from .request_types import (
    ChatIO,
    ContextCheckOptions,
    transport_decision,
    RequestCall as _RequestCall,
    PreparedRequest as _PreparedRequest,
)
from .request_validation import RequestValidation
from .request_delivery import RequestDelivery, principal_still_allowed


class ConcurrencyLimiter:
    """Non-blocking request slot accounting shared by buffered and stream calls."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._lock = threading.Lock()
        self._in_flight = 0

    def try_acquire(self) -> bool:
        with self._lock:
            granted = self._in_flight < self._limit
            timing = current_request_timing.get()
            if timing is not None:
                timing.slot_decided(self._in_flight, self._limit, granted)
            if granted:
                self._in_flight += 1
            return granted

    def release(self) -> None:
        with self._lock:
            if self._in_flight <= 0:
                raise RuntimeError("in-flight request counter underflow")
            self._in_flight -= 1
            mark_request_timing("gateway_slot_released")

    def status(self) -> dict[str, int]:
        with self._lock:
            return {"in_flight": self._in_flight, "limit": self._limit}


class RequestFlow(RequestValidation, RequestDelivery):
    """Run one chat request without depending on the application object."""

    @staticmethod
    def _monotonic():
        return time.monotonic()

    def __init__(
        self,
        backend: BackendConfig,
        policy_state: Callable[[], PolicyState],
        revocation_state: Callable[[], RevocationState],
        records: RequestRecords,
        engine_client: EngineClient,
        relay: Relay,
        concurrency: ConcurrencyLimiter,
        auth_state: Callable[[], AuthState] | None = None,
        target_hold: Callable[[str | None], tuple[str, str] | None] | None = None,
        approval_result: Callable[[], ApprovalResult | None] | None = None,
        cache_salt_key: CacheSaltKey | None = None,
        pod_dispatch: Callable[[str], PodDispatch | None] | None = None,
        sglang_cache_route_verified: Callable[[], bool] | None = None,
        auto_tool_choice_enabled: Callable[[], bool] | None = None,
        tool_call_parser_configured: Callable[[], bool] | None = None,
        scheduling_policy_priority: Callable[[], bool] | None = None,
        bundle_valid_until: datetime | None = None,
        remote_budget=None,
    ) -> None:
        self._pod_dispatch = pod_dispatch
        self._sglang_cache_route_verified = sglang_cache_route_verified or (lambda: False)
        self._auto_tool_choice_enabled = auto_tool_choice_enabled or (lambda: False)
        self._tool_call_parser_configured = tool_call_parser_configured or (lambda: False)
        self._scheduling_policy_priority = scheduling_policy_priority or (lambda: False)
        self._auth_state = auth_state or not_configured
        if remote_budget:
            self._stream_auth_state = remote_budget.stream_state
        self._target_hold = target_hold or (lambda _policy_target: None)
        self._backend = backend
        self._policy_state = policy_state
        self._bundle_valid_until = bundle_valid_until
        self._revocation_state = revocation_state
        self._approval_result = approval_result or (lambda: None)
        self._cache_salt_key = cache_salt_key or CacheSaltKey.from_environ({})
        self._records = records
        self._engine_client = engine_client
        self._relay = relay
        self._concurrency = concurrency
        self._principal_rates = PrincipalRateLimiter(store=remote_budget) if remote_budget else PrincipalRateLimiter()
        self.request_timings: RequestTimings | None = None

    def finish_without_relay(
        self,
        response: ChatIO,
        request_id: str,
        decision: Decision,
        *,
        close_connection: bool = False,
        stream: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._records.append(
            self._records.build(
                "final",
                request_id,
                decision,
                attempted=False,
                backend_receipt=self._engine_client.receipt_not_queried(),
                response="none",
                error_code=(decision.reason_code if decision.reason_code == "ENGINE_DEADLINE" else None),
                stream=stream,
                http_start_status=decision.http_status,
                final_outcome=decision.reason_code,
            )
        )
        response.send_error_decision(
            decision,
            request_id,
            close_connection=close_connection,
            extra_headers=extra_headers,
        )

    def record_without_relay(self, request_id: str, decision: Decision) -> None:
        """Record a transport rejection produced outside the normal chat path."""

        self._records.append(
            self._records.build(
                "final",
                request_id,
                decision,
                attempted=False,
                backend_receipt=self._engine_client.receipt_not_queried(),
                response="none",
                error_code=decision.reason_code,
                http_start_status=decision.http_status,
                final_outcome=decision.reason_code,
            )
        )

    def chat(self, response: ChatIO, request_id: str) -> None:
        self._handle(response, request_id, route=CHAT_ROUTE, request_kind="chat")

    def models(self, authorization: str | None) -> tuple[int, dict, dict[str, str] | None]:
        """List policy model aliases available to this inference principal."""

        auth_state = self._auth_state()
        auth = auth_state.authenticate(authorization)
        rejection = self._auth_rejection(auth_state, auth, CHAT_ROUTE)
        if rejection is not None:
            decision, headers = rejection
            return decision.http_status, {"error": {"code": decision.reason_code}}, headers
        if auth.principal is None:
            return 503, {"error": {"code": "AUTH_UNAVAILABLE"}}, None

        snapshot = self._policy_state()
        validity = evaluate_policy(snapshot, self._revocation_state(), approval=self._approval_result(),
                                   bundle_valid_until=self._bundle_valid_until)
        policy = snapshot.policy
        if not validity["gateway_active"] or policy is None:
            return 503, {"error": {"code": validity["reason_code"]}}, None
        hold = self._target_hold(policy.target_id)
        if hold is not None:
            return 503, {"error": {"code": hold[0]}}, None

        ids = set(policy.allowed_models)
        if auth.principal.allowed_models is not None:
            ids.intersection_update(auth.principal.allowed_models)
        data = [
            {"id": model, "object": "model", "created": 0, "owned_by": "byul"}
            for model in sorted(ids)
            if self._backend.mapped_model(model) is not None
        ]
        return 200, {"object": "list", "data": data}, {"Cache-Control": "no-store"}

    def completions(self, response: ChatIO, request_id: str) -> None:
        self._handle(
            response,
            request_id,
            route=COMPLETIONS_ROUTE,
            request_kind="completions",
        )

    def _handle(
        self,
        response: ChatIO,
        request_id: str,
        *,
        route: str,
        request_kind: str,
    ) -> None:
        call = _RequestCall(response, request_id, route, request_kind)
        timings = self.request_timings
        if timings is None:
            self._handle_call(call)
            return
        timing = RequestTiming()
        token = current_request_timing.set(timing)
        try:
            self._handle_call(call)
        finally:
            current_request_timing.reset(token)
            timings.remember(request_id, timing)

    def _handle_call(self, call: _RequestCall) -> None:
        response, request_id, route = call.response, call.request_id, call.route
        prepared = self._prepare_request(call)
        mark_request_timing("request_validation_finished")
        if prepared is None:
            return
        # Authorization precedes a potentially slow body read. Recheck before
        # consuming budget or sending the request to an upstream tokenizer.
        if not self._grant_current(call, prepared):
            return
        decision, stream = prepared.decision, prepared.stream
        use_priority = self._scheduling_policy_priority()
        wait_started = time.monotonic() if use_priority else 0.0
        reserved_cost = (decision.max_tokens or 0) if getattr(self._concurrency, "waits", False) else 0
        admission = self._principal_rates.admit_request(
            prepared.principal,
            self._slot_acquirer(prepared.principal, estimated_cost=reserved_cost),
        )
        if not admission.admitted:
            self._reject_limit(response, request_id, decision, stream, admission.retry_after, admission.reason)
            return

        flow_settled = False
        try:
            acquired_at = time.monotonic()
            if use_priority:
                waited_s = max(0.0, acquired_at - wait_started)
                fair_status_fn = getattr(self._concurrency, "fair_status", None)
                raw_counters = fair_status_fn().get("counters", {}) if fair_status_fn is not None else {}
                counters = dict(raw_counters) if isinstance(raw_counters, dict) else {}
                principal = prepared.principal
                pid = principal.principal_id if principal is not None else None
                if reserved_cost > 0 and pid is not None and pid in counters:
                    counters[pid] = max(0, counters[pid] - reserved_cost)
                prio = compute_request_priority(
                    principal.service_class if principal is not None else None,
                    pid,
                    counters,
                    waited_s,
                )
                self._records.set_priority(prio.record())
                prepared = replace(prepared, priority=prio.priority)
            if not self._recheck_policy_after_wait(response, request_id, prepared, stream, route=route):
                return
            if self._pod_dispatch is not None:
                dispatch = self._pod_dispatch(request_id)
                if dispatch is None:
                    self.finish_without_relay(
                        response,
                        request_id,
                        engine_error(
                            503,
                            "TARGET_UNAVAILABLE",
                            "no ready routing Pod can be confirmed",
                            decision,
                            source="gateway",
                        ),
                        stream=stream,
                    )
                    return
                prepared = replace(prepared, pod_dispatch=dispatch)
            if self._start_request(call, prepared, acquired_at, reserved_cost=reserved_cost) is None:
                return
            flow_settled = True
            if stream:
                self._relay_stream_and_record(call, prepared, acquired_at)
                return
            self._relay_buffered_and_record(call, prepared, acquired_at)
        finally:
            try:
                if reserved_cost > 0 and not flow_settled:
                    refund_flow = getattr(self._concurrency, "refund", None)
                    if refund_flow is not None:
                        refund_flow(prepared.principal.principal_id if prepared.principal is not None else None, reserved_cost)
            finally:
                try:
                    self._concurrency.release()
                finally:
                    self._principal_rates.release(prepared.principal)

    def _grant_current(self, call, prepared) -> bool:
        generation = getattr(prepared, "auth_generation", None)
        if generation is None or prepared.principal is None:
            return True
        current = self._auth_state()
        if current.state == "ok" and (
            current.sha256 == generation
            or (prepared.principal in current.principals
                and set(current.roles_for(call.route)).intersection(prepared.principal.roles))
        ):
            return True
        self.finish_without_relay(
            call.response, call.request_id,
            transport_decision(403, "AUTH_CHANGED", "request authorization changed before relay"),
            stream=prepared.stream, close_connection=True,
        )
        return False

    def _recheck_policy_after_wait(self, response, request_id, prepared, stream, *, route=CHAT_ROUTE) -> bool:
        if getattr(self._concurrency, "fair_status", None) is None:
            return True
        policy_runtime = evaluate_policy(
            prepared.policy_snapshot,
            self._revocation_state(),
            approval=self._approval_result(),
            bundle_valid_until=self._bundle_valid_until,
        )
        if policy_runtime["gateway_active"]:
            return self._recheck_admission_after_wait(response, request_id, prepared, stream, route)
        unavailable = Decision(
            result="ERROR",
            http_status=503,
            reason_code=str(policy_runtime["reason_code"]),
            rule_id=None,
            message=str(policy_runtime["reason_message"]),
            model=prepared.decision.model,
            max_tokens=prepared.decision.max_tokens,
        )
        self.finish_without_relay(response, request_id, unavailable, close_connection=True, stream=stream)
        return False

    def _recheck_admission_after_wait(self, response, request_id, prepared, stream, route):
        current = self._authenticate_request(response, request_id, route)
        if current is None:
            return False
        _, auth = current
        policy = prepared.policy_snapshot.policy
        if auth.principal != prepared.principal:
            rejection = transport_decision(403, "AUTH_CHANGED", "request authorization changed while waiting")
        elif (hold := self._target_hold(policy.target_id if policy else None)) is not None:
            rejection = engine_error(503, hold[0], hold[1], prepared.decision, source="gateway")
        else:
            return True
        self.finish_without_relay(response, request_id, rejection, close_connection=True, stream=stream)
        return False

    def _refund_unused_output(self, prepared, decision, usage) -> None:
        """True up the reservation with the engine's buffered completion count."""
        if not decision.max_tokens:
            return
        completion = usage.get("completion_tokens") if isinstance(usage, dict) else None
        if type(completion) is not int or completion < 0:
            return
        unused = decision.max_tokens - completion
        if unused <= 0:
            return
        self._principal_rates.refund_tokens(prepared.principal, unused)
        refund_flow = getattr(self._concurrency, "refund", None)
        if refund_flow is not None:
            refund_flow(prepared.principal.principal_id if prepared.principal is not None else None, unused)

    def _slot_acquirer(self, principal, estimated_cost: int = 0):
        """Return the slot request for this call: fair waiting when enabled."""
        acquire_fair = getattr(self._concurrency, "acquire_fair", None)
        if acquire_fair is None or not getattr(self._concurrency, "waits", False):
            return self._concurrency.try_acquire
        flow_id = principal.principal_id if principal is not None else None
        return lambda: acquire_fair(flow_id, estimated_cost=estimated_cost)

    def _reject_limit(self, response, request_id, decision, stream, retry_after, reason=None):
        if reason == "budget_unavailable":
            self.finish_without_relay(
                response, request_id,
                engine_error(503, "STORE_UNAVAILABLE", "shared admission budget unavailable", decision, source="gateway"),
                stream=stream,
            )
            return
        if reason in ("group_rate_limit", "group_max_concurrent", "group_token_budget"):
            reason_code = "CONCURRENCY_LIMIT" if reason == "group_max_concurrent" else "RATE_LIMIT"
            rule_id = reason
            message = "group admission budget exceeded"
            retry_after = retry_after or 1
        elif reason in (REFUSED_QUEUE_FULL, REFUSED_QUEUE_TIMEOUT):
            reason_code = "CONCURRENCY_LIMIT"
            rule_id = reason
            message = (
                "fair queue is full" if reason == REFUSED_QUEUE_FULL else "no inference slot became free in time"
            )
            retry_after = 1
        elif reason == REASON_PRINCIPAL_CONCURRENCY:
            reason_code = "CONCURRENCY_LIMIT"
            rule_id = REASON_PRINCIPAL_CONCURRENCY
            message = "principal concurrent request limit reached"
            retry_after = retry_after or 1
        elif reason == REASON_PRINCIPAL_TOKENS:
            reason_code = "RATE_LIMIT"
            rule_id = REASON_PRINCIPAL_TOKENS
            message = "principal token budget exceeded"
        elif retry_after is None:
            reason_code = "CONCURRENCY_LIMIT"
            rule_id = "max_concurrent_requests"
            message = "maximum concurrent requests reached"
            retry_after = 1
        else:
            reason_code = "RATE_LIMIT"
            rule_id = REASON_PRINCIPAL_RATE
            message = "principal request rate exceeded"
        limited = Decision(
            result="DENIED",
            http_status=429,
            reason_code=reason_code,
            rule_id=rule_id,
            message=message,
            model=decision.model,
            max_tokens=decision.max_tokens,
        )
        timing = current_request_timing.get()
        if timing is not None:
            timing.rejected(limited, retry_after)
        self.finish_without_relay(
            response,
            request_id,
            limited,
            stream=stream,
            extra_headers={"Retry-After": str(retry_after)},
        )

    def _needs_input_metering(self, principal) -> bool:
        rate_limit = getattr(principal, "rate_limit", None)
        return (
            getattr(rate_limit, "tokens_per_minute", None) is not None
            or getattr(getattr(principal, "shared_rate_limit", None), "tokens_per_minute", None) is not None
            or bool(getattr(self._concurrency, "waits", False))
        )

    def _settle_flow_tokens(self, principal, token_cost: int, reserved_cost: int) -> None:
        flow_id = principal.principal_id if principal is not None else None
        settle_flow = getattr(self._concurrency, "settle", None)
        if reserved_cost > 0 and settle_flow is not None:
            settle_flow(flow_id, reserved_cost, token_cost)
        else:
            charge_flow = getattr(self._concurrency, "charge", None)
            if charge_flow is not None:
                charge_flow(flow_id, token_cost)

    def _start_request(self, call, prepared, acquired_at, *, reserved_cost: int = 0):
        response, request_id, request_kind = call.response, call.request_id, call.request_kind
        policy_snapshot, decision, document, stream, cache_salt = (
            prepared.policy_snapshot,
            prepared.decision,
            prepared.document,
            prepared.stream,
            prepared.cache_salt,
        )
        check_options = ContextCheckOptions(
            request_kind=request_kind,
            deadline_at=acquired_at + self._relay.request_deadline_s,
            pod_dispatch=prepared.pod_dispatch,
        )
        counted_input: list[int] = []
        context_decision = self._context_decision(
            request_id,
            document,
            decision,
            policy_snapshot,
            check_options,
            on_input_tokens=counted_input.append,
        )
        if context_decision is not None:
            self.finish_without_relay(
                response,
                request_id,
                context_decision,
                close_connection=context_decision.reason_code == "ENGINE_DEADLINE",
                stream=stream,
            )
            return
        if not counted_input and self._needs_input_metering(prepared.principal) and policy_snapshot.policy is not None:
            metered, err_decision = self._count_request_input_tokens(
                request_id, document, decision, policy_snapshot.policy, check_options
            )
            if err_decision is not None:
                self.finish_without_relay(
                    response,
                    request_id,
                    err_decision,
                    close_connection=err_decision.reason_code == "ENGINE_DEADLINE",
                    stream=stream,
                )
                return
            if metered is not None:
                counted_input.append(metered)
        # Token counting and shared admission can both wait on other processes.
        if not self._grant_current(call, prepared):
            return
        token_cost = (counted_input[0] if counted_input else 0) + (decision.max_tokens or 0)
        refusal = self._principal_rates.charge_tokens(prepared.principal, token_cost)
        if refusal is not None:
            self._reject_limit(response, request_id, decision, stream, refusal.retry_after, refusal.reason)
            return
        if cache_salt is not None:
            self._records.mark_cache_isolation_applied()
        started = self._records.build(
            "started",
            request_id,
            decision,
            attempted=False,
            backend_receipt=self._engine_client.receipt_not_queried(),
            response="none",
            error_code=None,
            stream=stream,
        )
        if not self._records.append(started):
            self._principal_rates.refund_tokens(prepared.principal, token_cost)
            unavailable = engine_error(
                503,
                "STORE_UNAVAILABLE",
                "request record store is unavailable",
                decision,
                source="gateway",
            )
            self._records.append(
                self._records.build(
                    "final",
                    request_id,
                    unavailable,
                    attempted=False,
                    backend_receipt=self._engine_client.receipt_not_queried(),
                    response="failed",
                    error_code="STORE_UNAVAILABLE",
                    stream=stream,
                    http_start_status=503,
                    final_outcome="STORE_UNAVAILABLE",
                )
            )
            response.send_error_decision(unavailable, request_id)
            return
        self._settle_flow_tokens(prepared.principal, token_cost, reserved_cost)
        return True

    def _deliver_buffered_body(
        self, response, request_id, decision, engine_body, acquired_at, final_decision, completed
    ):
        delivery_attempted = False
        if completed:

            def deliver_body() -> None:
                nonlocal delivery_attempted
                delivery_attempted = True
                response.send_response_body(
                    200,
                    "application/json; charset=utf-8",
                    engine_body,
                    request_id=request_id,
                )

            try:
                write_response_before(
                    response,
                    acquired_at + self._relay.request_deadline_s,
                    deliver_body,
                )
            except OSError:
                expired = time.monotonic() >= acquired_at + self._relay.request_deadline_s
                final_decision = engine_error(
                    200 if delivery_attempted else 504,
                    "ENGINE_DEADLINE" if expired else "CLIENT_DISCONNECTED",
                    "response deadline exceeded" if expired else "client disconnected",
                    decision,
                    source="gateway" if expired else "client",
                )
                completed = False
        return final_decision, completed, delivery_attempted

    def _finish_buffered_record(
        self, call, final_decision, backend_receipt, completed, delivery_attempted, sglang_rid=None, token_usage=None
    ):
        response, request_id = call.response, call.request_id
        reset_before_headers = (not delivery_attempted and final_decision.http_status == 499
                                and final_decision.reason_code == "CLIENT_DISCONNECTED")
        final_outcome = "completed" if completed else final_decision.reason_code
        if reset_before_headers:
            final_outcome = "client_disconnected"
        pop_tools = getattr(self._relay, "pop_response_tool_calls", None)
        observed_tools = pop_tools(request_id) if pop_tools is not None else ()
        response_tool_calls = summarize_response_tool_calls(
            observed_tools,
            final_decision.allowed_response_tool_names,
            digest_key=getattr(self._relay, "audit_digest_key", None),
        )
        self._records.append(
            self._records.build(
                "final",
                request_id,
                final_decision,
                attempted=True,
                backend_receipt=backend_receipt,
                response="completed" if completed else "failed",
                error_code=None if completed else final_decision.reason_code,
                stream=False,
                http_start_status=None if reset_before_headers else final_decision.http_status,
                final_outcome=final_outcome,
                response_started=delivery_attempted,
                **({"sglang_response_rid": sglang_rid} if sglang_rid is not None else {}),
                **({"response_tool_calls": response_tool_calls} if response_tool_calls is not None else {}),
                **({"token_usage": token_usage} if completed and token_usage is not None else {}),
            )
        )
        if not delivery_attempted and not reset_before_headers:
            response.send_error_decision(
                final_decision,
                request_id,
                close_connection=final_decision.reason_code == "ENGINE_DEADLINE",
                extra_headers=(
                    {"Retry-After": final_decision.retry_after} if final_decision.retry_after is not None else None
                ),
            )

    def _relay_buffered_and_record(self, call, prepared, acquired_at):
        response, request_id, route = call.response, call.request_id, call.route
        document, decision, cache_salt = prepared.document, prepared.decision, prepared.cache_salt
        downstream = getattr(response, "connection", None)
        final_decision, engine_body = self._relay.relay(
            request_id,
            document,
            decision,
            route=route,
            cache_salt=cache_salt,
            **({"priority": prepared.priority} if prepared.priority is not None else {}),
            started_at=acquired_at,
            **({"downstream": downstream} if isinstance(downstream, socket.socket) else {}),
            **({"pod_dispatch": prepared.pod_dispatch} if prepared.pod_dispatch is not None else {}),
        )
        mark_request_timing("relay_finished")
        timing = current_request_timing.get()
        if timing is not None and final_decision.http_status == 429:
            timing.rejected(final_decision, final_decision.retry_after)
        backend_receipt, sglang_rid = self._backend_response_evidence(
            request_id, deadline=final_decision.reason_code == "ENGINE_DEADLINE"
        )
        usage = None
        if isinstance(engine_body, (bytes, bytearray)):
            try:
                usage = json.loads(engine_body).get("usage")
            except (ValueError, AttributeError, RecursionError):
                pass
        self._refund_unused_output(prepared, decision, usage)
        completed = final_decision.result == "ALLOWED" and engine_body is not None
        if completed and prepared.principal is not None and not principal_still_allowed(
            self._auth_state(), prepared.principal, route
        ):
            final_decision = engine_error(403, "AUTH_CHANGED", "request authorization changed", decision, source="gateway")
            completed = False
        final_decision, completed, delivery_attempted = self._deliver_buffered_body(
            response, request_id, decision, engine_body, acquired_at, final_decision, completed
        )
        self._finish_buffered_record(
            call, final_decision, backend_receipt, completed, delivery_attempted, sglang_rid, token_counts(usage),
        )

"""Validated chat request flow and concurrent-request accounting."""

from __future__ import annotations

from dataclasses import dataclass, replace
import json
import socket
import threading
import time
from datetime import datetime
from typing import Callable, Protocol

from serving_runtime.policy.approval import ApprovalResult
from serving_runtime.gateway.agent_fields import summarize_response_tool_calls
from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE, AuthState, Principal, not_configured
from serving_runtime.gateway.priority import compute_request_priority
from serving_runtime.gateway.cache_isolation import CacheSaltKey, isolation_status, unavailable_message
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.engine_client import RequestDeadlineExceeded, TokenizeHTTPError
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
from serving_runtime.policy.selected_profile import SAMPLING_FIELDS
from serving_runtime.gateway.relay import Relay, StreamResponse, engine_error
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.request_timing import RequestTiming, RequestTimings, current_request_timing, mark_request_timing
from serving_runtime.gateway.response_timeout import write_response_before
from serving_runtime.gateway.validator import Decision, attach_image_meta, validate_request


_INVALID_POLICY_BODY_LIMIT = 1024 * 1024


class ChatIO(StreamResponse, Protocol):
    """HTTP request/response operations needed by the chat flow."""

    def request_header(self, name: str) -> str | None: ...

    def read_request_body(self, length: int) -> bytes: ...

    def send_error_decision(
        self,
        decision: Decision,
        request_id: str,
        *,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None: ...

    def send_response_body(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        request_id: str | None = None,
    ) -> None: ...


@dataclass(frozen=True)
class ContextCheckOptions:
    request_kind: str
    deadline_at: float | None = None
    pod_dispatch: PodDispatch | None = None


def transport_decision(status: int, code: str, message: str) -> Decision:
    return Decision(
        result="INVALID",
        http_status=status,
        reason_code=code,
        rule_id=None,
        message=message,
        model=None,
        max_tokens=None,
    )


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


@dataclass(frozen=True)
class _RequestCall:
    response: ChatIO
    request_id: str
    route: str
    request_kind: str


@dataclass(frozen=True)
class _PreparedRequest:
    policy_snapshot: PolicyState
    decision: Decision
    document: dict[str, object]
    stream: bool
    cache_salt: str | None
    pod_dispatch: PodDispatch | None = None
    principal: Principal | None = None
    priority: int | None = None


class RequestFlow:
    """Run one chat request without depending on the application object."""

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
    ) -> None:
        self._pod_dispatch = pod_dispatch
        self._sglang_cache_route_verified = sglang_cache_route_verified or (lambda: False)
        self._auto_tool_choice_enabled = auto_tool_choice_enabled or (lambda: False)
        self._tool_call_parser_configured = tool_call_parser_configured or (lambda: False)
        self._scheduling_policy_priority = scheduling_policy_priority or (lambda: False)
        self._auth_state = auth_state or not_configured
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
        self._principal_rates = PrincipalRateLimiter()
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

    def _count_request_input_tokens(
        self,
        request_id: str,
        document: dict[str, object],
        decision: Decision,
        policy,
        options: ContextCheckOptions,
        *,
        context_limit: int | None = None,
    ) -> tuple[int | None, Decision | None]:
        request_kind, deadline_at, pod_dispatch = options.request_kind, options.deadline_at, options.pod_dispatch
        if pod_dispatch is not None and not pod_dispatch.is_current(pod_dispatch.pod):
            return None, engine_error(503, "TARGET_UNAVAILABLE", "selected Pod is no longer ready", decision, source="gateway")
        try:
            backend_model_id = self._backend.mapped_model(decision.model)
            if backend_model_id is None:
                raise ValueError("backend model is unavailable")
            input_field = "messages" if request_kind == "chat" else "prompt"
            input_value = document[input_field]
            if request_kind == "chat" and not isinstance(input_value, list):
                raise ValueError("validated messages are unavailable")
            if request_kind == "completions" and not isinstance(input_value, str):
                raise ValueError("validated prompt is unavailable")
            # Sampling controls affect decoding, while the count must keep
            # approved extra fields that can alter how the prompt is rendered.
            switches = getattr(policy, "feature_switches", None)
            excluded = frozenset() if policy.profile == "zeroday-lab" else SAMPLING_FIELDS
            if switches is not None:
                if switches.handles_tools:
                    excluded = excluded | {"parallel_tool_calls", "tool_choice"}
                if switches.handles_structured_output:
                    excluded = excluded | {"response_format"}
            extra_fields = {
                name: document[name]
                for name, _mode in decision.extra_fields
                if name in document and name not in excluded
            }
            engine_client = (
                EngineClient(pod_dispatch.backend, self._engine_client.timeout_s, pod_dispatch=pod_dispatch)
                if pod_dispatch is not None
                else self._engine_client
            )
            input_tokens = engine_client.count_input_tokens(
                request_id,
                input_value,
                backend_model_id,
                request_kind=request_kind,
                extra_fields=extra_fields,
                deadline_at=deadline_at,
            )
            if deadline_at is not None and time.monotonic() >= deadline_at:
                raise RequestDeadlineExceeded()
        except RequestDeadlineExceeded:
            return None, engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", decision)
        except Exception as error:
            if (
                deadline_at is not None
                and time.monotonic() >= deadline_at
                and isinstance(error, (TimeoutError, OSError))
            ):
                return None, engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", decision)
            # Store only the exception class; backend messages may contain secrets.
            message = "input token count is unavailable"
            if isinstance(error, TokenizeHTTPError):
                message += f" ({error.endpoint} HTTP {error.http_status})"
            if context_limit is not None:
                self._records.set_context(
                    {
                        "limit": context_limit,
                        "input_tokens": None,
                        "result": "unavailable",
                        "error": type(error).__name__,
                        "endpoint": error.endpoint if isinstance(error, TokenizeHTTPError) else None,
                        "http_status": error.http_status if isinstance(error, TokenizeHTTPError) else None,
                    }
                )
            return None, engine_error(503, "CONTEXT_CHECK_UNAVAILABLE", message, decision, source="gateway")
        if pod_dispatch is not None and not pod_dispatch.is_current(pod_dispatch.pod):
            return None, engine_error(503, "TARGET_UNAVAILABLE", "selected Pod is no longer ready", decision, source="gateway")
        return input_tokens, None

    def _context_decision(
        self,
        request_id: str,
        document: dict[str, object],
        decision: Decision,
        policy_snapshot: PolicyState,
        options: ContextCheckOptions | str,
        deadline_at: float | None = None,
        *,
        on_input_tokens: Callable[[int], None] | None = None,
    ) -> Decision | None:
        check_opts = (
            ContextCheckOptions(request_kind=options, deadline_at=deadline_at)
            if isinstance(options, str)
            else options
        )
        policy = policy_snapshot.policy
        if policy is None or policy.max_context_tokens is None:
            return None
        context_limit = policy.max_context_tokens
        input_tokens, err_decision = self._count_request_input_tokens(
            request_id, document, decision, policy, check_opts, context_limit=context_limit
        )
        if err_decision is not None:
            return err_decision
        assert input_tokens is not None
        total = input_tokens + (decision.max_tokens or 0)
        exceeded = total > context_limit
        if on_input_tokens is not None and not exceeded:
            on_input_tokens(input_tokens)
        self._records.set_context(
            {
                "limit": context_limit,
                "input_tokens": input_tokens,
                "requested_total": total,
                "result": "exceeded" if exceeded else "within_limit",
            }
        )
        if not exceeded:
            return None
        denied = Decision(
            result="DENIED",
            http_status=403,
            reason_code="CONTEXT_LIMIT_EXCEEDED",
            rule_id="max_context_tokens",
            message="input tokens plus max_tokens exceed the context limit",
            model=decision.model,
            max_tokens=decision.max_tokens,
        )
        return attach_image_meta(denied, decision.image_meta)

    @staticmethod
    def _auth_rejection(auth_state: AuthState, auth, route: str) -> tuple[Decision, dict[str, str] | None] | None:
        """Map an authentication outcome to a pre-body rejection, if any."""

        if auth.state == "not_configured":
            return None
        if auth.state == "unavailable":
            # A broken auth config is a Gateway error, not a successful block.
            return (
                Decision(
                    result="ERROR",
                    http_status=503,
                    reason_code="AUTH_UNAVAILABLE",
                    rule_id=None,
                    message="authentication configuration is unavailable",
                    model=None,
                    max_tokens=None,
                ),
                None,
            )
        if auth.state in {"missing", "invalid"}:
            code = "AUTH_REQUIRED" if auth.state == "missing" else "AUTH_INVALID"
            message = "authentication is required" if auth.state == "missing" else "authentication failed"
            return (
                Decision(
                    result="DENIED",
                    http_status=401,
                    reason_code=code,
                    rule_id="authentication",
                    message=message,
                    model=None,
                    max_tokens=None,
                ),
                {"WWW-Authenticate": 'Bearer realm="serving-runtime"'},
            )
        required = set(auth_state.roles_for(route))
        if auth.principal is None or not required & set(auth.principal.roles):
            return (
                Decision(
                    result="DENIED",
                    http_status=403,
                    reason_code="ROLE_NOT_ALLOWED",
                    rule_id="route_roles",
                    message="principal role is not allowed for this route",
                    model=None,
                    max_tokens=None,
                ),
                None,
            )
        return None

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
        flow_settled = False
        try:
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
            if reserved_cost > 0 and not flow_settled:
                refund_flow = getattr(self._concurrency, "refund", None)
                if refund_flow is not None:
                    refund_flow(prepared.principal.principal_id if prepared.principal is not None else None, reserved_cost)
            self._concurrency.release()
            self._principal_rates.release(prepared.principal)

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

    def _read_content_length(self, response, request_id):
        if response.request_header("Transfer-Encoding") is not None:
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(
                    400,
                    "UNSUPPORTED_TRANSFER_ENCODING",
                    "Transfer-Encoding is not supported",
                ),
                close_connection=True,
            )
            return

        raw_length = response.request_header("Content-Length")
        if raw_length is None or not raw_length or any(character not in "0123456789" for character in raw_length):
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(
                    400,
                    "INVALID_CONTENT_LENGTH",
                    "Content-Length must be a non-negative integer",
                ),
                close_connection=True,
            )
            return
        try:
            content_length = int(raw_length)
        except ValueError:
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(
                    400,
                    "INVALID_CONTENT_LENGTH",
                    "Content-Length must be a non-negative integer",
                ),
                close_connection=True,
            )
            return
        return content_length

    def _check_size_and_policy(self, response, request_id, content_length, policy_snapshot, policy_runtime):
        policy = policy_snapshot.policy
        body_limit = policy.max_body_bytes if policy_snapshot.ok and policy is not None else _INVALID_POLICY_BODY_LIMIT
        if content_length > body_limit:
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(
                    413,
                    "BODY_TOO_LARGE",
                    "request body exceeds the policy limit",
                ),
                close_connection=True,
            )
            return

        if not policy_runtime["gateway_active"]:
            unavailable = Decision(
                result="ERROR",
                http_status=503,
                reason_code=str(policy_runtime["reason_code"]),
                rule_id=None,
                message=str(policy_runtime["reason_message"]),
                model=None,
                max_tokens=None,
            )
            self.finish_without_relay(response, request_id, unavailable, close_connection=True)
            return
        return (policy,)

    def _authenticate_request(self, response, request_id, route):
        auth_state = self._auth_state()
        auth = auth_state.authenticate(response.request_header("Authorization"))
        self._records.set_auth(auth.record())
        auth_rejection = self._auth_rejection(auth_state, auth, route)
        if auth_rejection is not None:
            decision, headers = auth_rejection
            self.finish_without_relay(
                response,
                request_id,
                decision,
                close_connection=True,
                extra_headers=headers,
            )
            return
        return auth_state, auth

    def _check_target_and_cache(self, response, request_id, policy, auth_state):
        hold = self._target_hold(policy.target_id if policy is not None else None)
        if hold is not None:
            # Declared target conflicts hold the request; this is not a block result.
            self.finish_without_relay(
                response,
                request_id,
                Decision(
                    result="ERROR",
                    http_status=503,
                    reason_code=hold[0],
                    rule_id="target_registration",
                    message=hold[1],
                    model=None,
                    max_tokens=None,
                ),
                close_connection=True,
            )
            return
        self._records.mark_target_admitted()

        mode = policy.cache_isolation if policy is not None else None
        cache_status = isolation_status(
            mode,
            auth_state,
            self._backend.kind,
            self._cache_salt_key,
            sglang_route_verified=mode == "per_principal" and self._sglang_cache_route_verified(),
        )
        if not cache_status["ready"]:
            unavailable_reason = cache_status["unavailable_reason_code"]
            self.finish_without_relay(
                response,
                request_id,
                Decision(
                    result="ERROR",
                    http_status=503,
                    reason_code="CACHE_ISOLATION_UNAVAILABLE",
                    rule_id="cache_isolation",
                    message=unavailable_message(unavailable_reason),
                    model=None,
                    max_tokens=None,
                ),
                close_connection=True,
            )
            return
        return True

    def _read_validated_request(
        self, response, request_id, content_length, policy_snapshot, request_kind, principal=None
    ):
        body = response.read_request_body(content_length)
        incomplete = len(body) != content_length
        if incomplete:
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(
                    400,
                    "INVALID_CONTENT_LENGTH",
                    "request body is shorter than Content-Length",
                ),
                close_connection=True,
            )
            return
        switches = policy_snapshot.policy.feature_switches if policy_snapshot.policy is not None else None
        agent_kwargs = (
            {
                "principal_roles": frozenset(principal.roles) if principal is not None else None,
                "auto_tool_choice_enabled": self._auto_tool_choice_enabled(),
                "tool_call_parser_configured": self._tool_call_parser_configured(),
            }
            if switches is not None and switches.handles_agent_fields
            else {}
        )
        if switches is not None and (switches.handles_tools or switches.multimodal.enabled):
            agent_kwargs["audit_digest_key"] = getattr(self._relay, "audit_digest_key", None)
        decision = validate_request(
            body,
            response.request_header("Content-Type"),
            policy_snapshot,
            request_kind=request_kind,
            **agent_kwargs,
        )
        stream = False
        document: dict[str, object] | None = None
        try:
            parsed_document = json.loads(body.decode("utf-8"))
            if isinstance(parsed_document, dict):
                document = parsed_document
                stream = parsed_document.get("stream") is True
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            pass
        if decision.result != "ALLOWED":
            self.finish_without_relay(
                response,
                request_id,
                decision,
                close_connection=incomplete,
                stream=stream,
            )
            return
        if document is None:
            self.finish_without_relay(
                response,
                request_id,
                transport_decision(400, "MALFORMED_JSON", "invalid JSON"),
            )
            return
        return decision, document, stream

    def _check_principal_model(self, response, request_id, auth, decision, stream):
        principal = auth.principal
        if (
            principal is not None
            and principal.allowed_models is not None
            and decision.model not in principal.allowed_models
        ):
            self.finish_without_relay(
                response,
                request_id,
                Decision(
                    result="DENIED",
                    http_status=403,
                    reason_code="PRINCIPAL_MODEL_NOT_ALLOWED",
                    rule_id="principal_allowed_models",
                    message="model is not allowed for this principal",
                    model=decision.model,
                    max_tokens=decision.max_tokens,
                ),
                stream=stream,
            )
            return
        return (principal,)

    def _check_backend(self, response, request_id, decision, stream):
        if self._backend.external:
            if self._backend.credential_status == "missing":
                self.finish_without_relay(
                    response,
                    request_id,
                    engine_error(
                        503,
                        "BACKEND_CREDENTIAL_MISSING",
                        "backend credential is configured but unavailable",
                        decision,
                        source="gateway",
                    ),
                    stream=stream,
                )
                return
            if self._backend.credential_status in {"invalid", "insecure_file"}:
                self.finish_without_relay(
                    response,
                    request_id,
                    engine_error(
                        503,
                        "BACKEND_CREDENTIAL_INVALID",
                        "backend credential file has unsafe permissions"
                        if self._backend.credential_status == "insecure_file"
                        else "backend credential cannot be used as an HTTP header value",
                        decision,
                        source="gateway",
                    ),
                    stream=stream,
                )
                return
            if self._backend.mapped_model(decision.model) is None:
                self.finish_without_relay(
                    response,
                    request_id,
                    engine_error(
                        503,
                        "BACKEND_MODEL_UNMAPPED",
                        "allowed policy model has no backend mapping",
                        decision,
                        source="gateway",
                    ),
                    stream=stream,
                )
                return
        return True

    def _derive_request_cache_salt(self, response, request_id, policy, principal, decision, stream):
        cache_salt: str | None = None
        if policy is not None and policy.cache_isolation == "per_principal":
            if principal is None:
                self.finish_without_relay(
                    response,
                    request_id,
                    engine_error(
                        503,
                        "CACHE_ISOLATION_UNAVAILABLE",
                        "cache isolation authentication is unavailable",
                        decision,
                        source="gateway",
                    ),
                    stream=stream,
                )
                return
            try:
                cache_salt = self._cache_salt_key.derive(principal.principal_id)
            except RuntimeError:
                self.finish_without_relay(
                    response,
                    request_id,
                    engine_error(
                        503,
                        "CACHE_ISOLATION_UNAVAILABLE",
                        "cache isolation key is unavailable",
                        decision,
                        source="gateway",
                    ),
                    stream=stream,
                )
                return
        return (cache_salt,)

    def _prepare_request(self, call):
        response, request_id, route, request_kind = call.response, call.request_id, call.route, call.request_kind
        self._records.clear_context(route)
        policy_snapshot = self._policy_state()
        self._records.bind_context(policy_snapshot)
        policy_runtime = evaluate_policy(
            policy_snapshot,
            self._revocation_state(),
            approval=self._approval_result(),
            bundle_valid_until=self._bundle_valid_until,
        )
        content_length = self._read_content_length(response, request_id)
        if content_length is None:
            return
        checked_policy = self._check_size_and_policy(
            response, request_id, content_length, policy_snapshot, policy_runtime
        )
        if checked_policy is None:
            return
        (policy,) = checked_policy
        authenticated = self._authenticate_request(response, request_id, route)
        if authenticated is None:
            return
        auth_state, auth = authenticated
        if self._check_target_and_cache(response, request_id, policy, auth_state) is None:
            return
        validated = self._read_validated_request(
            response, request_id, content_length, policy_snapshot, request_kind, principal=auth.principal
        )
        if validated is None:
            return
        decision, document, stream = validated
        checked_principal = self._check_principal_model(response, request_id, auth, decision, stream)
        if checked_principal is None:
            return
        (principal,) = checked_principal
        if self._check_backend(response, request_id, decision, stream) is None:
            return
        derived = self._derive_request_cache_salt(response, request_id, policy, principal, decision, stream)
        if derived is None:
            return
        (cache_salt,) = derived
        return _PreparedRequest(policy_snapshot, decision, document, stream, cache_salt, principal=principal)

    def _refund_unused_output(self, prepared, decision, engine_body) -> None:
        """True up the token charge with the engine's reported completion tokens.

        Only a buffered JSON body with an integer ``usage.completion_tokens``
        is trusted; streams and unreadable bodies keep the full reservation.
        """
        if not decision.max_tokens or not isinstance(engine_body, (bytes, bytearray)):
            return
        try:
            usage = json.loads(engine_body).get("usage")
        except (ValueError, AttributeError, RecursionError):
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
        if reason in (REFUSED_QUEUE_FULL, REFUSED_QUEUE_TIMEOUT):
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
            or bool(getattr(self._concurrency, "waits", False))
        )

    def _charge_request_tokens(self, principal, token_cost: int, reserved_cost: int) -> None:
        self._principal_rates.charge_tokens(principal, token_cost)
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
        token_cost = (counted_input[0] if counted_input else 0) + (decision.max_tokens or 0)
        self._charge_request_tokens(prepared.principal, token_cost, reserved_cost)
        return True

    def _backend_response_evidence(self, request_id, *, deadline):
        if deadline:
            receipt = self._engine_client.receipt_not_queried()
            self._relay.response_id_receipt(request_id)
            return receipt, None
        if self._backend.kind == "sglang":
            return self._relay.response_id_evidence(request_id)
        if self._backend.external:
            return self._relay.response_id_receipt(request_id), None
        return self._engine_client.backend_receipt(request_id), None

    def _stream_receipts_and_cancel(self, request_id, final_outcome, response_started):
        backend_receipt, sglang_rid = self._backend_response_evidence(
            request_id, deadline=final_outcome == "deadline_exceeded"
        )
        abnormal_started = response_started and final_outcome not in {
            "completed",
            "backend_truncated",
        }
        if self._backend.external:
            backend_cancel = "not_observed"
        else:
            backend_cancel = (
                self._engine_client.mock_cancel_evidence(
                    request_id,
                    wait=final_outcome == "client_disconnected",
                )
                if abnormal_started and final_outcome != "deadline_exceeded"
                else "not_applicable"
            )
        if final_outcome not in ("completed", "client_disconnected"):
            sglang_rid = None
        return backend_receipt, backend_cancel, sglang_rid

    def _finish_stream_record(
        self, call, final_decision, final_outcome, response_started, backend_receipt, backend_cancel, sglang_rid=None
    ):
        response, request_id = call.response, call.request_id
        completed = final_outcome == "completed"
        disconnected_before_headers = not response_started and final_outcome == "client_disconnected"
        http_start_status = 200 if response_started else final_decision.http_status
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
                error_code=(None if completed else final_decision.reason_code),
                stream=True,
                http_start_status=None if disconnected_before_headers else http_start_status,
                final_outcome=final_outcome,
                response_started=response_started,
                backend_cancel=backend_cancel,
                **({"sglang_response_rid": sglang_rid} if sglang_rid is not None else {}),
                **({"response_tool_calls": response_tool_calls} if response_tool_calls is not None else {}),
            )
        )
        if not response_started and not disconnected_before_headers:
            response.send_error_decision(
                final_decision,
                request_id,
                extra_headers=(
                    {"Retry-After": final_decision.retry_after}
                    if final_decision.retry_after is not None
                    else None
                ),
            )

    def _relay_stream_and_record(self, call, prepared, acquired_at):
        response, request_id, route = call.response, call.request_id, call.route
        document, decision, cache_salt = prepared.document, prepared.decision, prepared.cache_salt

        def record_response_started() -> None:
            self._records.append(
                self._records.build(
                    "response_started",
                    request_id,
                    decision,
                    attempted=True,
                    backend_receipt=(self._engine_client.receipt_not_queried()),
                    response="streaming",
                    error_code=None,
                    stream=True,
                    http_start_status=200,
                    response_started=True,
                )
            )

        final_decision, final_outcome, response_started = self._relay.relay_stream(
            response,
            request_id,
            document,
            decision,
            acquired_at,
            record_response_started,
            route=route,
            cache_salt=cache_salt,
            **({"priority": prepared.priority} if prepared.priority is not None else {}),
            **({"pod_dispatch": prepared.pod_dispatch} if prepared.pod_dispatch is not None else {}),
        )
        mark_request_timing("relay_finished")
        timing = current_request_timing.get()
        if timing is not None and not response_started and final_decision.http_status == 429:
            timing.rejected(final_decision, final_decision.retry_after)
        backend_receipt, backend_cancel, sglang_rid = self._stream_receipts_and_cancel(
            request_id, final_outcome, response_started
        )
        self._finish_stream_record(
            call, final_decision, final_outcome, response_started, backend_receipt, backend_cancel, sglang_rid
        )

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
        self, call, final_decision, backend_receipt, completed, delivery_attempted, sglang_rid=None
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
        self._refund_unused_output(prepared, decision, engine_body)
        completed = final_decision.result == "ALLOWED" and engine_body is not None
        final_decision, completed, delivery_attempted = self._deliver_buffered_body(
            response, request_id, decision, engine_body, acquired_at, final_decision, completed
        )
        self._finish_buffered_record(call, final_decision, backend_receipt, completed, delivery_attempted, sglang_rid)

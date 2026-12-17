"""Validate request bodies, model access and context limits."""

from __future__ import annotations

import json
from typing import Callable

from serving_runtime.gateway.auth import AuthState
from serving_runtime.gateway.cache_isolation import isolation_status, unavailable_message
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.engine_client import RequestDeadlineExceeded, TokenizeHTTPError
from serving_runtime.policy.policy import PolicyState
from serving_runtime.policy.policy_state import evaluate_policy
from serving_runtime.policy.selected_profile import SAMPLING_FIELDS
from serving_runtime.gateway.relay import engine_error
from serving_runtime.gateway.validator import Decision, attach_image_meta, validate_request

from .request_types import INVALID_POLICY_BODY_LIMIT, ContextCheckOptions, transport_decision, PreparedRequest


class RequestValidation:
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
            if deadline_at is not None and self._monotonic() >= deadline_at:
                raise RequestDeadlineExceeded()
        except RequestDeadlineExceeded:
            return None, engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", decision)
        except Exception as error:
            if (
                deadline_at is not None
                and self._monotonic() >= deadline_at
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
        body_limit = policy.max_body_bytes if policy_snapshot.ok and policy is not None else INVALID_POLICY_BODY_LIMIT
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
                "principal_tools": principal.allowed_tools if principal is not None else None,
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
        if (principal is not None and principal.max_output_tokens is not None
                and decision.max_tokens is not None and decision.max_tokens > principal.max_output_tokens):
            self.finish_without_relay(
                response, request_id,
                Decision(result="DENIED", http_status=403, reason_code="PRINCIPAL_OUTPUT_LIMIT",
                         rule_id="principal_max_output_tokens", message="output exceeds principal limit",
                         model=decision.model, max_tokens=decision.max_tokens),
                stream=stream,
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
        return PreparedRequest(policy_snapshot, decision, document, stream, cache_salt, principal=principal,
                               auth_generation=getattr(auth_state, "sha256", None))

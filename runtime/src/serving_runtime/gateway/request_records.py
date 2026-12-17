"""Request record construction and fail-closed JSONL store state."""

from __future__ import annotations

from pathlib import Path
from copy import deepcopy
import logging
import threading
from typing import Any, Callable

from serving_runtime.common.clock import utc_now as _utc_now
from serving_runtime.common.request_ids import validated_sglang_response_rid
from serving_runtime.gateway.backend import upstream_request_id
from serving_runtime.gateway.request_timing import current_request_timing
from serving_runtime.policy.policy import PolicyState, policy_feature_status
from serving_runtime.observation.store import AppendRollbackError, JsonlStore
from serving_runtime.gateway.validator import Decision
from serving_runtime.gateway.response_evidence import safe_response_evidence


_LOG = logging.getLogger(__name__)


class RequestRecords:
    """Own request-local context and the gateway request record store."""

    def __init__(
        self,
        data_dir: str | Path,
        observation_session_id: str,
        policy_state: Callable[[], PolicyState],
        backend_kind: str,
        environment: str | None = None,
        run_id: str | None = None,
        target_context: Callable[[], dict[str, Any]] | None = None,
        policy_bundle: dict[str, Any] | None = None,
    ) -> None:
        self._target_context = target_context
        self._policy_bundle = deepcopy(policy_bundle)
        self.store = JsonlStore(Path(data_dir) / "gateway_records.jsonl", coalesce_appends=True)
        self._data_dir = str(data_dir)
        self._observation_session_id = observation_session_id
        self._policy_state = policy_state
        self._backend_kind = backend_kind
        self._environment = environment
        self._run_id = run_id
        self._state_lock = threading.Lock()
        self._store_state = "unknown"
        self._last_error: str | None = None
        self._last_error_at: str | None = None
        self._unresolved_phases: dict[str, int] = {}
        self._request_local = threading.local()
        self.check_store()

    def clear_context(self, route: str | None = None) -> None:
        self._request_local.context = None
        self._request_local.auth = None
        self._request_local.route = route
        self._request_local.cache_isolation_applied = False
        self._request_local.policy_snapshot = None
        self._request_local.target_snapshot = None
        self._request_local.target_admitted = False
        self._request_local.backend_pod = None
        self._request_local.backend_generation_sha256 = None
        self._request_local.priority = None

    def set_priority(self, priority: dict[str, Any] | None) -> None:
        self._request_local.priority = deepcopy(priority) if priority is not None else None

    def set_backend_pod(self, pod: dict[str, str], generation_sha256: str | None) -> None:
        self._request_local.backend_pod = dict(pod)
        self._request_local.backend_generation_sha256 = generation_sha256

    def bind_context(self, policy_state: PolicyState) -> None:
        """Freeze the admission policy and target generation for this request.

        Final records describe the request's admission context even if a policy
        reload or a container restart occurs while the upstream call runs.
        """
        self._request_local.policy_snapshot = deepcopy(policy_state)
        self._request_local.target_snapshot = deepcopy(
            self._target_context()
            if self._target_context is not None
            else {
                "registration": "not_configured",
                "target_id": None,
                "instance_id": None,
                "instance_state": "not_configured",
            }
        )

    def mark_cache_isolation_applied(self) -> None:
        self._request_local.cache_isolation_applied = True

    def mark_target_admitted(self) -> None:
        self._request_local.target_admitted = True

    def set_auth(self, auth: dict[str, Any]) -> None:
        """Attach the authentication outcome (never the credential) to this request."""

        self._request_local.auth = auth

    def set_context(self, context: dict[str, Any]) -> None:
        self._request_local.context = context

    def check_store(self) -> None:
        try:
            self.store.check_writable()
        except OSError as error:
            with self._state_lock:
                self._store_state = "error"
                self._last_error = str(error)
                self._last_error_at = _utc_now()
            return
        with self._state_lock:
            self._store_state = "ok"

    def status(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "data_dir": self._data_dir,
                "state": self._store_state,
                "ok": self._store_state == "ok",
                "last_error": self._last_error,
                "last_error_at": self._last_error_at,
                "current_session_unresolved_phases": dict(self._unresolved_phases),
            }

    def append(self, record: dict[str, Any]) -> bool:
        timing = current_request_timing.get()
        if timing is None:
            return self._append_record(record)
        phase = record["phase"]
        timing.mark(f"journal_{phase}_append_started")
        try:
            appended = self._append_record(record)
            timing.journal_appended[phase] = appended
            return appended
        finally:
            timing.mark(f"journal_{phase}_append_finished")

    def _append_record(self, record: dict[str, Any]) -> bool:
        phase = record["phase"]
        attempts = 1 if phase == "started" else 2
        for _ in range(attempts):
            try:
                self.store.append(record)
            except OSError as error:
                with self._state_lock:
                    self._store_state = "error"
                    self._last_error = str(error)
                    self._last_error_at = _utc_now()
                if isinstance(error, AppendRollbackError):
                    break
            else:
                with self._state_lock:
                    self._store_state = "ok"
                return True
        if phase != "started":
            with self._state_lock:
                self._unresolved_phases[phase] = self._unresolved_phases.get(phase, 0) + 1
            _LOG.error("Gateway audit phase missing: request_id=%s phase=%s", record["request_id"], phase)
        return False

    def build(
        self,
        phase: str,
        request_id: str,
        decision: Decision,
        *,
        attempted: bool,
        backend_receipt: str,
        response: str,
        error_code: str | None,
        stream: bool = False,
        http_start_status: int | None = None,
        final_outcome: str | None = None,
        response_started: bool = False,
        backend_cancel: str | None = None,
        sglang_response_rid: str | None = None,
        response_tool_calls: dict[str, Any] | None = None,
        token_usage: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        response_rid = (
            validated_sglang_response_rid(sglang_response_rid)
            if phase == "final" and attempted and self._backend_kind == "sglang"
            else None
        )
        policy_state = getattr(self._request_local, "policy_snapshot", None) or self._policy_state()
        policy = policy_state.policy
        target = (
            deepcopy(self._request_local.target_snapshot)
            if getattr(self._request_local, "target_snapshot", None) is not None
            else self._target_context()
            if self._target_context is not None
            else {"registration": "not_configured", "target_id": None, "instance_id": None, "instance_state": "not_configured"}
        )
        target_snapshot_stale = bool(
            getattr(self._request_local, "target_admitted", False) and target.get("target_snapshot_stale")
        )
        return {
            "schema_version": "runtime-mvp-record/1.0",
            "phase": phase,
            "request_id": request_id,
            "upstream_request_id": upstream_request_id(self._backend_kind, request_id),
            "route": getattr(self._request_local, "route", None),
            "observation_session_id": self._observation_session_id,
            "environment": self._environment,
            "run_id": self._run_id,
            "target_id": policy.target_id if policy else None,
            "target": target,
            "target_snapshot_stale": target_snapshot_stale,
            "target_snapshot_last_confirmed_at": (
                target.get("target_snapshot_last_confirmed_at") if target_snapshot_stale else None
            ),
            "recorded_at": _utc_now(),
            "policy": {
                "schema_version": policy.schema_version if policy else None,
                "profile": policy.profile if policy else None,
                "policy_id": policy.policy_id if policy else None,
                "policy_version": policy.policy_version if policy else None,
                "sha256": policy_state.sha256,
                "path": policy_state.path,
                **policy_feature_status(policy),
            },
            "policy_bundle": deepcopy(self._policy_bundle),
            "auth": getattr(self._request_local, "auth", None)
            or {"state": "not_evaluated", "method": None, "principal_id": None, "roles": []},
            "decision": {
                "result": decision.result,
                "reason_code": decision.reason_code,
                "rule_id": decision.rule_id,
                "message": (
                    "engine rejected request"
                    if decision.result == "ENGINE_REJECTED" and decision.source == "engine"
                    else decision.message
                ),
                "http_status": decision.http_status,
                "source": decision.source,
                "engine_http_status": decision.engine_http_status,
            },
            "request": {
                "model": decision.model,
                "max_tokens": decision.max_tokens,
                "n": decision.n,
                # Policy-approved extra fields: names and modes only, never values.
                "extra_fields": [{"name": name, "mode": mode} for name, mode in decision.extra_fields],
                "cache_isolation": {
                    "mode": policy.cache_isolation if policy else None,
                    "applied": bool(
                        getattr(
                            self._request_local,
                            "cache_isolation_applied",
                            False,
                        )
                    ),
                },
                "context": getattr(self._request_local, "context", None),
                **({"tools": deepcopy(decision.tools_meta)} if decision.tools_meta is not None else {}),
                **({"images": deepcopy(decision.image_meta)} if decision.image_meta is not None else {}),
                **(
                    {"tool_messages": deepcopy(decision.tool_messages_meta)}
                    if decision.tool_messages_meta is not None
                    else {}
                ),
                **(
                    {"tool_call_markers": deepcopy(decision.tool_call_markers_meta)}
                    if decision.tool_call_markers_meta is not None
                    else {}
                ),
                **(
                    {"structured_output": deepcopy(decision.schema_meta)}
                    if decision.schema_meta is not None
                    else {}
                ),
                **(
                    {"priority": deepcopy(self._request_local.priority)}
                    if getattr(self._request_local, "priority", None) is not None
                    else {}
                ),
            },
            "delivery": {
                "attempted": attempted,
                "backend_receipt": backend_receipt,
                "response": response,
                "error_code": error_code,
                **({"response_evidence": safe_response_evidence(decision.response_evidence)}
                   if phase == "final" and attempted and safe_response_evidence(decision.response_evidence) else {}),
                **({"sglang_response_rid": response_rid} if response_rid is not None else {}),
                **({"token_usage": token_usage.copy()} if phase == "final" and attempted and token_usage is not None else {}),
                **(
                    {"response_tool_calls": deepcopy(response_tool_calls)}
                    if phase == "final" and attempted and response_tool_calls is not None
                    else {}
                ),
                **(
                    {
                        "backend_pod": self._request_local.backend_pod.copy(),
                        "backend_generation_sha256": self._request_local.backend_generation_sha256,
                    }
                    if attempted and getattr(self._request_local, "backend_pod", None) is not None
                    else {}
                ),
            },
            "stream": stream,
            "http_start_status": http_start_status,
            "final_outcome": final_outcome,
            "response_started": response_started,
            "backend_cancel": (
                backend_cancel
                if backend_cancel is not None
                else ("not_applicable" if self._backend_kind == "mock" else "not_observed")
            ),
            "backend_kind": self._backend_kind,
            "data_origin": ("actual_test" if self._backend_kind == "mock" else "external_backend"),
        }

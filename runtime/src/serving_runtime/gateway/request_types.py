"""Shared contracts for request validation and relay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from serving_runtime.gateway.auth import Principal
from serving_runtime.gateway.pod_dispatch import PodDispatch
from serving_runtime.policy.policy import PolicyState
from serving_runtime.gateway.relay import StreamResponse
from serving_runtime.gateway.validator import Decision


INVALID_POLICY_BODY_LIMIT = 1024 * 1024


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


@dataclass(frozen=True)
class RequestCall:
    response: ChatIO
    request_id: str
    route: str
    request_kind: str


@dataclass(frozen=True)
class PreparedRequest:
    policy_snapshot: PolicyState
    decision: Decision
    document: dict[str, object]
    stream: bool
    cache_salt: str | None
    pod_dispatch: PodDispatch | None = None
    principal: Principal | None = None
    priority: int | None = None
    auth_generation: str | None = None

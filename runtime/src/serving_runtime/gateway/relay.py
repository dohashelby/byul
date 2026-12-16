"""Buffered and streaming chat-completion relay behavior."""

from __future__ import annotations

from http.client import HTTPException
import json
import socket
import threading
import time
from typing import Any, Callable

from serving_runtime.gateway.pod_dispatch import PodDispatch
from serving_runtime.common.request_ids import validated_sglang_response_rid as validated_sglang_response_rid
from serving_runtime.gateway.backend import BackendConfig, upstream_request_id as upstream_request_id
from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE
from serving_runtime.gateway.response_timeout import DeadlineWatchdog, set_response_timeout
from serving_runtime.gateway.request_timing import mark_request_timing
from serving_runtime.gateway.stream_liveness import ChatStreamLiveness, PendingChatReset
from serving_runtime.gateway.agent_audit import (
    AuditDigestKey,
    ObservedToolCall,
    ResponseToolCallAccumulator as ResponseToolCallAccumulator,
)
from serving_runtime.gateway.validator import (
    Decision,
    attach_agent_meta as attach_agent_meta,
    attach_image_meta as attach_image_meta,
)
from serving_runtime.gateway.response_privacy import sanitize_response_metadata, ResponsePrivacyError
from serving_runtime.gateway.response_evidence import note_response_evidence, response_decision
from serving_runtime.policy.policy import object_without_duplicates, reject_json_constant

from .relay_protocol import (
    StreamResponse,
    engine_error,
    ENGINE_ERROR_BODY_LIMIT as _ENGINE_ERROR_BODY_LIMIT,
    RelayDeadline as _RelayDeadline,
    PendingClientReset as _PendingClientReset,
    RelayOversize as _RelayOversize,
    RelayBadEvent as _RelayBadEvent,
    requested_response_fields as _requested_response_fields,
    validate_completion_response,
    validate_completion_stream as validate_completion_stream,
    retry_after_seconds as retry_after_seconds,
    engine_rejection,
    is_timeout,
    relay_payload,
    response_id_receipt as response_id_receipt,
    ResponseIds as _ResponseIds,
    StreamResponseId as _StreamResponseId,
    ResponseToolCalls as _ResponseToolCalls,
    StreamCall as _StreamCall,
    StreamTransport as _StreamTransport,
)
from .stream_delivery import StreamDelivery


_CHAT_SSE_LINE_LIMIT = 1024 * 1024
_CHAT_SSE_EVENT_LIMIT = 4 * 1024 * 1024
_COMPLETION_STREAM_BODY_LIMIT = 64 * 1024 * 1024
# A buffered response stays resident until JSON validation and client write.
# Match the existing completion stream cap to bound that retained body.
_COMPLETION_BODY_LIMIT = _COMPLETION_STREAM_BODY_LIMIT


def _sanitize_response_json(
    body: bytes,
    requested: frozenset[str],
    *,
    reject_error: bool = False,
    observe_response_id: Callable[[object], None] | None = None,
    observe_tool_calls: Callable[[dict[str, Any]], None] | None = None,
    observe_privacy: Callable[[str], None] | None = None,
) -> bytes:
    value = json.loads(
        body.decode("utf-8"), object_pairs_hook=object_without_duplicates, parse_constant=reject_json_constant
    )
    if not isinstance(value, dict):
        raise ValueError("successful response must be an object")
    if reject_error and "error" in value:
        # HTTP 200 does not make an upstream SSE error a successful chunk.
        # Keep raw engine error contents out of client output and records.
        raise ValueError("upstream stream error envelope")
    try:
        safe = sanitize_response_metadata(value, requested_fields=requested)
    except ResponsePrivacyError:
        if observe_privacy is not None:
            observe_privacy("failed")
        raise
    if observe_privacy is not None:
        observe_privacy("checked" if safe == value else "removed")
    encoded = body if safe == value else json.dumps(safe, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _COMPLETION_BODY_LIMIT:
        raise ValueError("sanitized response exceeds byte limit")
    if observe_response_id is not None:
        choices = value.get("choices")
        if isinstance(choices, list) and all(isinstance(choice, dict) for choice in choices):
            observe_response_id(value.get("id"))
    if observe_tool_calls is not None:
        observe_tool_calls(value)
    return encoded


def _sanitize_sse_event(
    event: bytes,
    requested: frozenset[str],
    *,
    chat: bool = False,
    allow_initial_bom: bool = False,
    observe_response_id: Callable[[object], None] | None = None,
    observe_tool_calls: Callable[[dict[str, Any]], None] | None = None,
    observe_privacy: Callable[[str], None] | None = None,
) -> tuple[bytes, bool]:
    # EventSource discards a leading UTF-8 BOM before interpreting field names.
    if allow_initial_bom:
        event = event.removeprefix(b"\xef\xbb\xbf")
    if event.startswith(b"\xef\xbb\xbf"):
        raise _RelayBadEvent()
    lines = event.splitlines(keepends=True)
    data = [line[5:].strip() for line in lines if line.startswith(b"data:")]
    if not data:
        return event, False
    joined = b"\n".join(data)
    if joined == b"[DONE]":
        return event, True
    try:
        safe = _sanitize_response_json(
            joined,
            requested,
            reject_error=True,
            observe_response_id=observe_response_id,
            observe_tool_calls=observe_tool_calls,
            observe_privacy=observe_privacy,
        )
    except (UnicodeError, ValueError, RecursionError) as error:
        raise _RelayBadEvent() from error
    if safe == joined:
        return event, False
    output = []
    replaced = False
    for line in lines:
        if line.startswith(b"data:"):
            if not replaced:
                ending = b"\r\n" if line.endswith(b"\r\n") else b"\r" if line.endswith(b"\r") else b"\n"
                output.append(b"data: " + safe + ending)
                replaced = True
        else:
            output.append(line)
    encoded = b"".join(output)
    if chat:
        try:
            _advance_chat_sse(b"", encoded, 0)
        except _RelayOversize as error:
            raise _RelayBadEvent() from error
    return encoded, False


def _advance_chat_sse(buffer: bytes, chunk: bytes, event_bytes: int) -> tuple[bytes, bool, int]:
    """Bound physical lines and events while retaining only a partial line.

    event_bytes counts completed lines, including LF. A partial line is
    checked against it on every read; a blank LF/CRLF line ends an event.
    """

    pending = buffer + chunk
    lines = pending.split(b"\n")
    remainder = lines.pop()
    done = False
    for line in lines:
        event_bytes += len(line) + 1
        if len(line) > _CHAT_SSE_LINE_LIMIT or event_bytes > _CHAT_SSE_EVENT_LIMIT:
            raise _RelayOversize()
        normalized = line.rstrip(b"\r")
        if not normalized:
            event_bytes = 0
        elif normalized.startswith(b"data:") and normalized[5:].strip() == b"[DONE]":
            done = True
    if len(remainder) > _CHAT_SSE_LINE_LIMIT or event_bytes + len(remainder) > _CHAT_SSE_EVENT_LIMIT:
        raise _RelayOversize()
    return remainder, done, event_bytes


def sse_done(buffer: bytes, chunk: bytes) -> tuple[bytes, bool]:
    remainder, done, _ = _advance_chat_sse(buffer, chunk, 0)
    return remainder, done


class Relay(StreamDelivery):
    """Relay validated completion requests to one fixed backend."""

    _sanitize_sse_event = staticmethod(_sanitize_sse_event)
    _advance_chat_sse = staticmethod(_advance_chat_sse)

    @staticmethod
    def _mark_request_timing(event):
        mark_request_timing(event)

    @property
    def _completion_stream_limit(self):
        return _COMPLETION_STREAM_BODY_LIMIT

    @staticmethod
    def _monotonic():
        return time.monotonic()

    def __init__(
        self,
        backend: BackendConfig,
        relay_timeout_s: float,
        stream_idle_timeout_s: float,
        request_deadline_s: float,
        *,
        stream_liveness_interval_s: float | None = None,
        audit_digest_key: AuditDigestKey | None = None,
        max_connect_workers: int = 64,
    ) -> None:
        self._backend = backend
        self._connect_slots = threading.BoundedSemaphore(max_connect_workers)
        self._relay_timeout_s = relay_timeout_s
        self._stream_idle_timeout_s = stream_idle_timeout_s
        self._request_deadline_s = request_deadline_s
        self._stream_liveness_interval_s = stream_liveness_interval_s
        self.audit_digest_key = audit_digest_key
        self._response_ids = _ResponseIds(backend_kind=backend.kind)
        self._response_tool_calls = _ResponseToolCalls(digest_key=audit_digest_key)

    def pop_response_tool_calls(self, request_id: str) -> tuple[ObservedToolCall, ...]:
        """Return and forget observed response tool calls for this request."""
        return self._response_tool_calls.pop(request_id)

    def _tool_call_observer(self, request_id: str) -> Callable[[dict[str, Any]], None]:
        return lambda payload: self._response_tool_calls.note_payload(request_id, payload)

    def response_id_receipt(self, request_id: str) -> str:
        """Return and forget the engine response ID classification (not_available if none)."""
        return self.response_id_evidence(request_id)[0]

    def response_id_evidence(self, request_id: str) -> tuple[str, str | None]:
        """Consume echo status and, when available, the same response's SGLang RID."""
        return self._response_ids.pop(request_id)

    def _sglang_response_id_observer(self, request_id: str) -> Callable[[object], None] | None:
        if self._backend.kind != "sglang":
            return None
        return lambda value: self._response_ids.note_sglang_response(request_id, value)

    def _backend_label(self) -> str:
        return "mock engine" if self._backend.kind == "mock" else "backend"

    @property
    def request_deadline_s(self) -> float:
        return self._request_deadline_s

    def relay(
        self,
        request_id: str,
        document: dict[str, Any],
        allowed: Decision,
        *,
        route: str = CHAT_ROUTE,
        cache_salt: str | None = None,
        priority: int | None = None,
        started_at: float | None = None,
        pod_dispatch: PodDispatch | None = None,
        downstream: socket.socket | None = None,
    ) -> tuple[Decision, bytes | None]:
        allowed = response_decision(allowed)
        started_at = time.monotonic() if started_at is None else started_at
        deadline_at = started_at + self._request_deadline_s
        remaining = deadline_at - time.monotonic()
        if remaining <= 0:
            return engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", allowed), None
        path = "/v1/chat/completions" if route == CHAT_ROUTE else "/v1/completions"
        upstream = pod_dispatch.backend if pod_dispatch is not None else self._backend
        connection, request_path = upstream.connection(path, min(self._relay_timeout_s, remaining))
        watchdog = DeadlineWatchdog(connection, deadline_at, connect_slots=self._connect_slots)
        watchdog.start()
        try:
            mark_request_timing("engine_connect_started")
            watchdog.connect()
            mark_request_timing("engine_connected")
            if pod_dispatch is not None:
                pod_dispatch.verify_peer(connection)
            connection.request(
                "POST",
                request_path,
                body=relay_payload(
                    self._backend,
                    document,
                    allowed,
                    stream=False,
                    route=route,
                    cache_salt=cache_salt,
                    **({"priority": priority} if priority is not None else {}),
                ),
                headers=self._backend.request_headers(request_id=request_id, content_type="application/json"),
            )
            mark_request_timing("engine_request_written")
            if pod_dispatch is not None:
                pod_dispatch.note_request_sent()
            mark_request_timing("engine_headers_wait_started")
            engine_response = self._read_upstream_headers(downstream, connection, watchdog)
            mark_request_timing("engine_headers_received")
            watchdog.watch_response(engine_response)
            if watchdog.expired():
                raise _RelayDeadline()
            response_socket = connection.sock or getattr(
                getattr(getattr(engine_response, "fp", None), "raw", None), "_sock", None
            )

            status = engine_response.status
            if 400 <= status < 500:
                try:
                    body = self._read_buffered_body(
                        engine_response, response_socket, watchdog, deadline_at, _ENGINE_ERROR_BODY_LIMIT
                    )
                    truncated = False
                except _RelayOversize:
                    body = b""
                    truncated = True
                return (
                    engine_rejection(
                        status,
                        body[:_ENGINE_ERROR_BODY_LIMIT],
                        allowed,
                        truncated=truncated,
                        retry_after=engine_response.getheader("Retry-After"),
                    ),
                    None,
                )
            if status != 200:
                message = f"{self._backend_label()} returned HTTP status {status}"
                return engine_error(502, "ENGINE_BAD_RESPONSE", message, allowed), None
            body = self._read_buffered_body(
                engine_response, response_socket, watchdog, deadline_at, _COMPLETION_BODY_LIMIT
            )
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                return (
                    engine_error(
                        502,
                        "ENGINE_BAD_RESPONSE",
                        f"{self._backend_label()} returned invalid JSON",
                        allowed,
                    ),
                    None,
                )
            if route == CHAT_ROUTE and (
                not isinstance(parsed, dict)
                or "error" in parsed
                or not isinstance(parsed.get("choices"), list)
                or not parsed["choices"]
                or not all(isinstance(choice, dict) for choice in parsed["choices"])
            ):
                return engine_error(
                    502, "ENGINE_BAD_RESPONSE", "backend returned an invalid chat response", allowed
                ), None
            if route == COMPLETIONS_ROUTE and not validate_completion_response(body):
                return (
                    engine_error(
                        502,
                        "ENGINE_BAD_RESPONSE",
                        f"{self._backend_label()} returned an invalid completion response",
                        allowed,
                    ),
                    None,
                )
            try:
                body = _sanitize_response_json(
                    body,
                    _requested_response_fields(document, allowed),
                    observe_tool_calls=(self._tool_call_observer(request_id) if route == CHAT_ROUTE else None),
                    observe_privacy=lambda state: note_response_evidence(allowed, state),
                )
            except (UnicodeError, ValueError, RecursionError):
                return engine_error(
                    502, "ENGINE_BAD_RESPONSE", "backend returned invalid response metadata", allowed
                ), None
            if watchdog.finish():
                raise _RelayDeadline()
            self._response_ids.note(request_id, parsed.get("id") if isinstance(parsed, dict) else None)
            if self._backend.kind == "sglang" and isinstance(parsed, dict) and "error" not in parsed:
                self._response_ids.note_sglang_response(request_id, parsed.get("id"))
            return allowed, body
        except _RelayOversize:
            return (engine_error(502, "ENGINE_BAD_RESPONSE", "backend returned an oversized response", allowed,
                                 rule_id="response_size_limit"), None)
        except _RelayDeadline:
            return (engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", allowed), None)
        except _PendingClientReset:
            return engine_error(499, "CLIENT_DISCONNECTED", "client connection reset before response headers",
                                allowed, source="client"), None
        except (TimeoutError, OSError, HTTPException) as error:
            if watchdog.expired():
                return (engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", allowed), None)
            if is_timeout(error):
                if time.monotonic() >= deadline_at:
                    return (engine_error(504, "ENGINE_DEADLINE", "deadline exceeded", allowed), None)
                return (
                    engine_error(
                        504,
                        "ENGINE_TIMEOUT",
                        f"{self._backend_label()} request timed out",
                        allowed,
                    ),
                    None,
                )
            return (
                engine_error(
                    502,
                    "ENGINE_UNREACHABLE",
                    f"{self._backend_label()} is unreachable",
                    allowed,
                ),
                None,
            )
        finally:
            watchdog.cancel()
            connection.close()

    def _read_buffered_body(self, engine_response, response_socket, watchdog, deadline_at, limit):
        chunks: list[bytes] = []
        size = 0
        while True:
            remaining = deadline_at - time.monotonic()
            if remaining <= 0 or watchdog.expired():
                raise _RelayDeadline()
            response_socket = set_response_timeout(response_socket, min(self._relay_timeout_s, remaining))
            try:
                chunk = engine_response.read1(min(4096, limit + 1 - size))
            except (AttributeError, ValueError):
                if watchdog.expired():
                    raise _RelayDeadline() from None
                return b"".join(chunks)
            except (socket.timeout, TimeoutError, OSError) as error:
                if watchdog.expired():
                    raise _RelayDeadline() from error
                raise
            if watchdog.expired():
                raise _RelayDeadline()
            if not chunk:
                return b"".join(chunks)
            size += len(chunk)
            if size > limit:
                raise _RelayOversize()
            chunks.append(chunk)

    def relay_stream(
        self,
        response: StreamResponse,
        request_id: str,
        document: dict[str, Any],
        allowed: Decision,
        started_at: float,
        on_response_started: Callable[[], None],
        *,
        route: str = CHAT_ROUTE,
        still_allowed: Callable[[], bool] | None = None,
        cache_salt: str | None = None,
        priority: int | None = None,
        pod_dispatch: PodDispatch | None = None,
    ) -> tuple[Decision, str, bool]:
        allowed = response_decision(allowed)
        path = "/v1/chat/completions" if route == CHAT_ROUTE else "/v1/completions"
        remaining = self._request_deadline_s - (time.monotonic() - started_at)
        if remaining <= 0:
            decision = engine_error(504, "ENGINE_TIMEOUT", f"{self._backend_label()} request timed out", allowed)
            return decision, "ENGINE_TIMEOUT", False
        upstream = pod_dispatch.backend if pod_dispatch is not None else self._backend
        connection, request_path = upstream.connection(path, min(self._relay_timeout_s, remaining))
        deadline_at = started_at + self._request_deadline_s
        watchdog = DeadlineWatchdog(connection, deadline_at, connect_slots=self._connect_slots)
        if still_allowed is None:
            watchdog.start()
        else:
            watchdog.start(still_allowed)
        response_started = False
        liveness = None

        def start_response() -> None:
            nonlocal response_started
            if watchdog.expired():
                raise _RelayDeadline()
            downstream = getattr(response, "connection", None)
            watchdog.watch_socket(downstream)
            set_response_timeout(downstream, deadline_at - time.monotonic())
            # Headers can be partially written before start_stream_response raises.
            response_started = True
            response.start_stream_response(request_id)
            on_response_started()

        call = _StreamCall(
            response,
            request_id,
            document,
            allowed,
            started_at,
            route,
            cache_salt,
            self._sglang_response_id_observer(request_id),
            self._tool_call_observer(request_id) if route == CHAT_ROUTE else None,
            priority=priority,
        )
        transport = _StreamTransport(connection, watchdog, start_response, lambda: response_started)
        try:
            opened = self._open_stream(call, transport, request_path, pod_dispatch)
            if len(opened) == 3:
                return opened
            (engine_response,) = opened
            if route == COMPLETIONS_ROUTE:
                return self._completion_stream(call, transport, engine_response)
            try:
                start_response()
            except (BrokenPipeError, ConnectionResetError):
                expired = watchdog.expired()
                return (
                    engine_error(
                        200,
                        "STREAM_DEADLINE" if expired else "CLIENT_DISCONNECTED",
                        "deadline exceeded" if expired else "client disconnected during streaming",
                        allowed,
                        source="gateway" if expired else "client",
                    ),
                    "deadline_exceeded" if expired else "client_disconnected",
                    response_started,
                )

            if self._stream_liveness_interval_s is not None:
                downstream = getattr(response, "connection", None)
                upstream_socket = self._upstream_stream_socket(connection, engine_response)
                if isinstance(downstream, socket.socket) and isinstance(upstream_socket, socket.socket):
                    probe = ChatStreamLiveness(
                        response.write_stream_chunk, downstream, upstream_socket,
                        self._stream_liveness_interval_s, watchdog.expired,
                    )
                    try:
                        probe.start()
                    except RuntimeError:
                        # Thread exhaustion must not change the established stream contract.
                        pass
                    else:
                        liveness = probe
            result = self._chat_stream(call, transport, engine_response, liveness=liveness)
        except _PendingClientReset:
            result = (
                engine_error(499, "CLIENT_DISCONNECTED", "client connection reset before response headers",
                             allowed, source="client"),
                "client_disconnected",
                False,
            )
        except (TimeoutError, OSError, HTTPException, AttributeError) as error:
            result = self._stream_exception(error, allowed, response_started, watchdog)
        finally:
            if liveness is not None:
                liveness.close()
            watchdog.cancel()
            connection.close()
        if liveness is not None and liveness.error is not None:
            return self._liveness_failure(liveness.error, allowed)
        return result

    @staticmethod
    def _upstream_stream_socket(connection, response):
        if connection.sock is not None:
            return connection.sock
        raw = getattr(getattr(response, "fp", None), "raw", None)
        return getattr(raw, "_sock", None)

    @staticmethod
    def _liveness_failure(error, allowed):
        if isinstance(error, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            code, outcome, source = "CLIENT_DISCONNECTED", "client_disconnected", "client"
        elif is_timeout(error):
            code, outcome, source = "STREAM_WRITE_TIMEOUT", "write_timeout", "gateway"
        else:
            code, outcome, source = "STREAM_RELAY_ERROR", "relay_error", "gateway"
        return engine_error(200, code, outcome.replace("_", " "), allowed, source=source), outcome, True

    def _open_stream(self, call, transport, request_path, pod_dispatch=None):
        request_id, document, allowed, route, cache_salt = (
            call.request_id,
            call.document,
            call.allowed,
            call.route,
            call.cache_salt,
        )
        connection, watchdog = (transport.connection, transport.watchdog)
        mark_request_timing("engine_connect_started")
        watchdog.connect()
        mark_request_timing("engine_connected")
        if pod_dispatch is not None:
            pod_dispatch.verify_peer(connection)
        connection.request(
            "POST",
            request_path,
            body=relay_payload(
                self._backend,
                document,
                allowed,
                stream=True,
                route=route,
                cache_salt=cache_salt,
                **({"priority": call.priority} if call.priority is not None else {}),
            ),
            headers=self._backend.request_headers(request_id=request_id, content_type="application/json"),
        )
        mark_request_timing("engine_request_written")
        if pod_dispatch is not None:
            pod_dispatch.note_request_sent()
        mark_request_timing("engine_headers_wait_started")
        engine_response = (
            self._read_upstream_headers(getattr(call.response, "connection", None), connection, watchdog)
            if route == CHAT_ROUTE else connection.getresponse()
        )
        mark_request_timing("engine_headers_received")
        watchdog.watch_response(engine_response)
        if watchdog.expired():
            return (
                engine_error(504, "ENGINE_TIMEOUT", f"{self._backend_label()} request timed out", allowed),
                "ENGINE_TIMEOUT",
                False,
            )
        content_type = engine_response.getheader("Content-Type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if 400 <= engine_response.status < 500:
            body = engine_response.read(_ENGINE_ERROR_BODY_LIMIT + 1)
            if watchdog.expired():
                return (
                    engine_error(504, "ENGINE_TIMEOUT", f"{self._backend_label()} request timed out", allowed),
                    "ENGINE_TIMEOUT",
                    False,
                )
            rejected = engine_rejection(
                engine_response.status,
                body[:_ENGINE_ERROR_BODY_LIMIT],
                allowed,
                truncated=len(body) > _ENGINE_ERROR_BODY_LIMIT,
                retry_after=engine_response.getheader("Retry-After"),
            )
            return rejected, rejected.reason_code, False
        if engine_response.status != 200 or media_type != "text/event-stream":
            return (
                engine_error(
                    502,
                    "ENGINE_BAD_RESPONSE",
                    f"{self._backend_label()} returned an invalid streaming response",
                    allowed,
                ),
                "ENGINE_BAD_RESPONSE",
                False,
            )
        return (engine_response,)

    def _read_upstream_headers(self, downstream, connection, watchdog):
        interval = self._stream_liveness_interval_s
        upstream = getattr(connection, "sock", None)
        if (
            interval is None
            or not isinstance(downstream, socket.socket)
            or not isinstance(upstream, socket.socket)
        ):
            return connection.getresponse()
        probe = PendingChatReset(downstream, upstream, interval, watchdog.expired)
        try:
            probe.start()
        except RuntimeError:
            return connection.getresponse()

        engine_response = None
        try:
            engine_response = connection.getresponse()
        finally:
            probe.close()
            if probe.reset:
                if engine_response is not None:
                    engine_response.close()
                raise _PendingClientReset() from None
        return engine_response

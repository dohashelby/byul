"""Validate and sanitize backend responses and collect response receipts."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from collections import OrderedDict
import socket
import threading
from typing import Any, Callable, Protocol
from urllib.error import URLError

from serving_runtime.common.request_ids import validated_sglang_response_rid
from serving_runtime.gateway.backend import BackendConfig, upstream_request_id
from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE
from serving_runtime.gateway.agent_audit import AuditDigestKey, ObservedToolCall, ResponseToolCallAccumulator
from serving_runtime.gateway.validator import Decision, attach_agent_meta, attach_image_meta
from serving_runtime.gateway.response_evidence import note_response_evidence, safe_response_evidence


class StreamResponse(Protocol):
    """The HTTP operations the stream relay is allowed to perform."""

    def start_stream_response(self, request_id: str) -> None: ...

    def write_stream_chunk(self, chunk: bytes) -> None: ...


def engine_error(
    status: int,
    code: str,
    message: str,
    allowed: Decision,
    *,
    source: str = "engine",
    rule_id: str | None = None,
) -> Decision:
    decision = attach_agent_meta(
        Decision(
            result="ERROR",
            http_status=status,
            reason_code=code,
            rule_id=rule_id,
            message=message,
            model=allowed.model,
            max_tokens=allowed.max_tokens,
            # Keep what was (or would have been) relayed so failure records stay accurate.
            extra_fields=allowed.extra_fields,
            n=allowed.n,
            source=source,
            response_evidence=safe_response_evidence(allowed.response_evidence),
        ),
        tools_meta=allowed.tools_meta,
        schema_meta=allowed.schema_meta,
        allowed_response_tool_names=allowed.allowed_response_tool_names,
        tool_messages_meta=allowed.tool_messages_meta,
        tool_call_markers_meta=allowed.tool_call_markers_meta,
    )
    return attach_image_meta(decision, allowed.image_meta)


ENGINE_ERROR_BODY_LIMIT = 64 * 1024
_RETRY_AFTER_SECONDS = re.compile(r"[0-9]{1,10}")


class RelayDeadline(TimeoutError):
    pass


class PendingClientReset(Exception):
    pass


class RelayOversize(ValueError):
    pass


class RelayBadEvent(ValueError):
    pass


def requested_response_fields(document: dict, allowed: Decision) -> frozenset[str]:
    return frozenset(
        name
        for name, _mode in allowed.extra_fields
        if name in document and document[name] is not None and document[name] is not False
    )


def valid_completion_choices(value: object) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(choice, dict) and isinstance(choice.get("text"), str) for choice in value)
    )


def validate_completion_response(body: bytes) -> bool:
    """Validate the minimal non-stream vLLM completions response shape."""

    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(document, dict) or document.get("object") != "text_completion":
        return False
    if not valid_completion_choices(document.get("choices")):
        return False
    usage = document.get("usage")
    if not isinstance(usage, dict):
        return False
    return all(
        isinstance(usage.get(name), int) and not isinstance(usage.get(name), bool)
        for name in ("prompt_tokens", "completion_tokens", "total_tokens")
    )


def validate_completion_stream(body: bytes) -> bool:
    """Validate completion SSE data chunks and require a terminal [DONE]."""

    saw_chunk = False
    saw_done = False
    # SSE joins all data fields within one blank-line-delimited event.
    # A partial trailing event is not a terminal response.
    events = re.split(rb"\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r", body)
    if events[-1]:
        return False
    for index, event in enumerate(events[:-1]):
        if index == 0:
            event = event.removeprefix(b"\xef\xbb\xbf")
        if event.startswith(b"\xef\xbb\xbf"):
            return False
        lines = [line[5:].strip() for line in event.splitlines() if line.startswith(b"data:")]
        if not lines:
            continue
        data = b"\n".join(lines)
        if data == b"[DONE]":
            if saw_done or not saw_chunk:
                return False
            saw_done = True
            continue
        if saw_done:
            return False
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            return False
        if not isinstance(document, dict) or not valid_completion_choices(document.get("choices")):
            return False
        saw_chunk = True
    return saw_chunk and saw_done


def retry_after_seconds(value: str | None) -> str | None:
    """Return a canonical bounded delta-seconds value, never an HTTP date."""

    if value is None:
        return None
    stripped = value.strip()
    if _RETRY_AFTER_SECONDS.fullmatch(stripped) is None:
        return None
    return str(int(stripped))


def engine_rejection(
    status: int,
    body: bytes,
    allowed: Decision,
    *,
    truncated: bool,
    retry_after: str | None = None,
) -> Decision:
    if status in {401, 403}:
        # This is the Gateway's upstream credential/configuration failure, not
        # a client authentication challenge. Preserve the engine status only in
        # the record and do not expose its response body to the client.
        decision = Decision(
            result="ERROR",
            http_status=502,
            reason_code="ENGINE_AUTHORIZATION_FAILED",
            rule_id=None,
            message="engine authorization failed",
            model=allowed.model,
            max_tokens=allowed.max_tokens,
            extra_fields=allowed.extra_fields,
            n=allowed.n,
            source="engine",
            engine_http_status=status,
        )
        note_response_evidence(decision, "error_projected")
        return attach_image_meta(decision, allowed.image_meta)
    if status == 429:
        code = "ENGINE_CAPACITY_REJECTED"
        classification = "engine capacity rejection"
        client_retry_after = retry_after_seconds(retry_after)
    else:
        code = "ENGINE_REJECTED_REQUEST"
        classification = "engine request rejection"
        client_retry_after = None
    # Upstream text can contain private prompts, paths, or credentials. Keep
    # the status and origin, but never copy that detail into the client error.
    message = f"{classification} (HTTP {status})"
    decision = Decision(
        result="ENGINE_REJECTED",
        http_status=status,
        reason_code=code,
        rule_id=None,
        message=message,
        model=allowed.model,
        max_tokens=allowed.max_tokens,
        extra_fields=allowed.extra_fields,
        n=allowed.n,
        source="engine",
        engine_http_status=status,
        retry_after=client_retry_after,
    )

    note_response_evidence(decision, "error_projected")
    return attach_image_meta(decision, allowed.image_meta)

def is_timeout(error: BaseException) -> bool:
    if isinstance(error, (socket.timeout, TimeoutError)):
        return True
    if isinstance(error, URLError):
        if isinstance(error.reason, BaseException):
            return is_timeout(error.reason)
        return "timed out" in str(error.reason).lower()
    return False


def relay_payload(
    backend: BackendConfig,
    document: dict[str, Any],
    allowed: Decision,
    *,
    stream: bool,
    route: str = CHAT_ROUTE,
    cache_salt: str | None = None,
    priority: int | None = None,
) -> bytes:
    relay_document: dict[str, Any] = {}
    # Policy-approved extra fields keep the client's original value; the
    # Gateway-owned fields below are written last so they always win.
    for name, mode in allowed.extra_fields:
        if name == "parallel_tool_calls" and mode == "inject_false":
            relay_document[name] = False
        else:
            relay_document[name] = document[name]
    input_field = "messages" if route == CHAT_ROUTE else "prompt"
    if route not in {CHAT_ROUTE, COMPLETIONS_ROUTE}:
        raise ValueError("unsupported relay route")
    relay_document.update(
        {
            "model": backend.mapped_model(allowed.model),
            input_field: document[input_field],
            # Each engine gets its own name for the output limit (SP2: the vLLM
            # schema is not applied to SGLang as-is).
            backend.output_tokens_field(route): allowed.max_tokens,
            "stream": stream,
        }
    )
    if allowed.n is not None and allowed.n > 1:
        relay_document["n"] = allowed.n
    # The client cannot supply these fields. Write the derived Gateway values
    # after every client-controlled field.
    if cache_salt is not None:
        relay_document["cache_salt"] = cache_salt
    if priority is not None:
        relay_document["priority"] = priority
    return json.dumps(relay_document, ensure_ascii=False).encode("utf-8")


def response_id_receipt(request_id: str, value: object, *, backend_kind: str = "unknown") -> str:
    """Classify the engine response ``id`` against the forwarded X-Request-ID.

    vLLM's OpenAI server names responses ``chatcmpl-<X-Request-Id>`` /
    ``cmpl-<X-Request-Id>`` when the header is honored; other engines may use
    their own IDs. Only exact forms count as an echo match.
    """
    if not isinstance(value, str) or not value:
        return "engine_response_id_absent"
    # Keep exact untagged echo forms for existing engines and recognize the
    # canonical vLLM callback ID actually forwarded by BackendConfig.
    forwarded_ids = (request_id,)
    if backend_kind == "vllm":
        forwarded_ids += (upstream_request_id("vllm", request_id),)
    for forwarded in forwarded_ids:
        if value in {forwarded, f"chatcmpl-{forwarded}", f"cmpl-{forwarded}"}:
            return "engine_response_id_matched"
    return "engine_response_id_mismatch"


@dataclass
class _ResponseId:
    echo_receipt: str | None = None
    sglang_rid: str | None = None
    sglang_response_seen: bool = False


class ResponseIds:
    """Bounded per-request response metadata; consumed once by the final record."""

    def __init__(self, limit: int = 4096, *, backend_kind: str = "unknown") -> None:
        self._backend_kind = backend_kind
        self._items: OrderedDict[str, _ResponseId] = OrderedDict()
        self._limit = limit
        self._lock = threading.Lock()

    def _slot(self, request_id: str) -> _ResponseId:
        entry = self._items.get(request_id)
        if entry is None:
            entry = _ResponseId()
            self._items[request_id] = entry
            if len(self._items) > self._limit:
                self._items.popitem(last=False)
        return entry

    def note(self, request_id: str, value: object) -> None:
        with self._lock:
            entry = self._slot(request_id)
            if entry.echo_receipt is None:
                entry.echo_receipt = response_id_receipt(request_id, value, backend_kind=self._backend_kind)

    def note_sglang_response(self, request_id: str, value: object) -> None:
        with self._lock:
            entry = self._slot(request_id)
            if not entry.sglang_response_seen:
                entry.sglang_response_seen = True
                entry.sglang_rid = validated_sglang_response_rid(value)
            elif value is not None and value != entry.sglang_rid:
                # A stream can contain multiple engine RIDs (e.g. n > 1).
                # A single RID would be ambiguous, even if it appeared first.
                entry.sglang_rid = None

    def pop(self, request_id: str) -> tuple[str, str | None]:
        with self._lock:
            entry = self._items.pop(request_id, None)
        return (entry.echo_receipt or "not_available", entry.sglang_rid) if entry else ("not_available", None)


class StreamResponseId:
    """Inspect the first chat SSE data line in memory, with bounded buffering."""

    LIMIT = 64 * 1024

    def __init__(self) -> None:
        self.pending = b""
        self.finished = False

    def feed(self, chunk: bytes) -> tuple[bool, object]:
        if self.finished:
            return False, None
        self.pending += chunk
        while b"\n" in self.pending:
            line, self.pending = self.pending.split(b"\n", 1)
            if len(line) > self.LIMIT:
                break
            if not line.startswith(b"data:"):
                continue
            try:
                value = json.loads(line[5:].strip())
            except (ValueError, UnicodeDecodeError, RecursionError):
                continue
            if isinstance(value, dict):
                self.finished, self.pending = True, b""
                return True, value.get("id")
        else:
            if len(self.pending) <= self.LIMIT:
                return False, None
        # An oversized first event cannot supply trustworthy ID evidence.
        self.finished, self.pending = True, b""
        return False, None


class ResponseToolCalls:
    """Bounded per-request observed response tool calls (names + arg sizes/HMAC-SHA256); consumed once."""

    def __init__(
        self,
        limit: int = 4096,
        max_names_per_request: int = 64,
        digest_key: AuditDigestKey | None = None,
    ) -> None:
        self._items: OrderedDict[str, ResponseToolCallAccumulator] = OrderedDict()
        self._limit = limit
        self._max_calls = max_names_per_request
        self._digest_key = digest_key
        self._lock = threading.Lock()

    def note_payload(self, request_id: str, payload: dict[str, Any]) -> None:
        with self._lock:
            acc = self._items.get(request_id)
            if acc is None:
                acc = ResponseToolCallAccumulator(max_calls=self._max_calls, digest_key=self._digest_key)
                self._items[request_id] = acc
                if len(self._items) > self._limit:
                    self._items.popitem(last=False)
            acc.note_payload(payload)

    def pop(self, request_id: str) -> tuple[ObservedToolCall, ...]:
        with self._lock:
            acc = self._items.pop(request_id, None)
        return acc.finalize() if acc is not None else ()


@dataclass
class StreamCompletion:
    """Observe model aborts without altering stream bytes or transport errors."""

    aborted: bool = False

    def observe(self, payload: dict[str, Any]) -> None:
        choices = payload.get("choices")
        if isinstance(choices, list):
            self.aborted = self.aborted or any(
                isinstance(choice, dict) and choice.get("finish_reason") == "abort" for choice in choices
            )

    def result(self, allowed: Decision, response_started: bool):
        if self.aborted:
            return engine_error(200, "ENGINE_ABORTED", "engine aborted generation", allowed), "engine_aborted", response_started
        return allowed, "completed", response_started


@dataclass(frozen=True)
class StreamCall:
    response: StreamResponse
    request_id: str
    document: dict[str, Any]
    allowed: Decision
    started_at: float
    route: str
    cache_salt: str | None
    observe_response_id: Callable[[object], None] | None = None
    observe_tool_calls: Callable[[dict[str, Any]], None] | None = None
    priority: int | None = None
    completion: StreamCompletion = field(default_factory=StreamCompletion)

    def observe_payload(self, payload: dict[str, Any]) -> None:
        self.completion.observe(payload)
        if self.observe_tool_calls is not None:
            self.observe_tool_calls(payload)


@dataclass(frozen=True)
class StreamTransport:
    connection: Any
    watchdog: Any
    start_response: Callable[[], None]
    response_started: Callable[[], bool]

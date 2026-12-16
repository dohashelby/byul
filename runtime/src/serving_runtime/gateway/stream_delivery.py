"""Read, validate and forward chat and completion stream events."""

from __future__ import annotations

from http.client import HTTPException
import json
import re
import socket

from serving_runtime.gateway.response_timeout import set_response_timeout
from serving_runtime.gateway.response_evidence import note_response_evidence

from .relay_protocol import (
    engine_error,
    RelayOversize,
    RelayBadEvent,
    requested_response_fields,
    valid_completion_choices as _completion_choices,
    is_timeout,
    StreamResponseId,
)


class StreamDelivery:
    def _read_completion_chunk(self, call, transport, engine_response, last_chunk_at, response_socket):
        started_at = call.started_at
        watchdog = transport.watchdog
        now = self._monotonic()
        deadline_remaining = self._request_deadline_s - (now - started_at)
        idle_remaining = self._stream_idle_timeout_s - (now - last_chunk_at)
        if deadline_remaining <= 0 or watchdog.expired():
            code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            return None, response_socket, code, outcome
        if idle_remaining <= 0:
            code, outcome = "STREAM_IDLE_TIMEOUT", "idle_timeout"
            return None, response_socket, code, outcome
        response_socket = set_response_timeout(response_socket, min(deadline_remaining, idle_remaining))
        try:
            chunk = engine_response.read1(1024)
        except (AttributeError, ValueError):
            if watchdog.expired():
                return None, response_socket, "STREAM_DEADLINE", "deadline_exceeded"
            return (b"", response_socket)
        except (socket.timeout, TimeoutError):
            if watchdog.expired():
                code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            else:
                code, outcome = "STREAM_IDLE_TIMEOUT", "idle_timeout"
            return None, response_socket, code, outcome
        except (OSError, HTTPException):
            code, outcome = (
                ("STREAM_DEADLINE", "deadline_exceeded")
                if watchdog.expired()
                else ("STREAM_RELAY_ERROR", "relay_error")
            )
            return None, response_socket, code, outcome
        if watchdog.expired():
            code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            return None, response_socket, code, outcome
        return (chunk, response_socket)

    def _read_chat_chunk(self, call, transport, engine_response, last_chunk_at, response_socket):
        started_at = call.started_at
        watchdog = transport.watchdog
        now = self._monotonic()
        deadline_remaining = self._request_deadline_s - (now - started_at)
        idle_remaining = self._stream_idle_timeout_s - (now - last_chunk_at)
        if deadline_remaining <= 0 or watchdog.expired():
            code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            return None, response_socket, code, outcome
        if idle_remaining <= 0:
            code, outcome = "STREAM_IDLE_TIMEOUT", "idle_timeout"
            return None, response_socket, code, outcome
        response_socket = set_response_timeout(response_socket, min(deadline_remaining, idle_remaining))
        try:
            chunk = engine_response.read1(1024)
        except (AttributeError, ValueError):
            if watchdog.expired():
                return None, response_socket, "STREAM_DEADLINE", "deadline_exceeded"
            return (b"", response_socket)
        except (socket.timeout, TimeoutError):
            if watchdog.expired():
                code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            else:
                code, outcome = "STREAM_IDLE_TIMEOUT", "idle_timeout"
            return None, response_socket, code, outcome
        except (OSError, HTTPException):
            code, outcome = (
                ("STREAM_DEADLINE", "deadline_exceeded")
                if watchdog.expired()
                else ("STREAM_RELAY_ERROR", "relay_error")
            )
            return None, response_socket, code, outcome
        if watchdog.expired():
            code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
            return None, response_socket, code, outcome
        return (chunk, response_socket)

    def _write_completion_comment(self, call, transport, event, emitted_size, stop_stream):
        response = call.response
        watchdog = transport.watchdog
        try:
            emitted_size += len(event)
            if emitted_size > self._completion_stream_limit:
                raise RelayBadEvent()
            response.write_stream_chunk(event)
        except RelayBadEvent:
            code, outcome = "ENGINE_BAD_RESPONSE", "oversized_completion_stream"
            stop_stream = True
            return emitted_size, (code, outcome), stop_stream
        except (BrokenPipeError, ConnectionResetError):
            code, outcome = (
                ("STREAM_DEADLINE", "deadline_exceeded")
                if watchdog.expired()
                else ("CLIENT_DISCONNECTED", "client_disconnected")
            )
            stop_stream = True
            return emitted_size, (code, outcome), stop_stream
        return (emitted_size, None, stop_stream)

    def _check_completion_data(self, request_id, data_lines, saw_done, saw_chunk, stop_stream):
        for data in data_lines:
            if data == b"[DONE]":
                if saw_done or not saw_chunk:
                    code, outcome = "ENGINE_BAD_RESPONSE", "invalid_completion_stream"
                    stop_stream = True
                    break
                saw_done = True
            elif saw_done:
                code, outcome = "ENGINE_BAD_RESPONSE", "invalid_completion_stream"
                stop_stream = True
                break
            else:
                try:
                    item = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                    item = None
                if not isinstance(item, dict) or not _completion_choices(item.get("choices")):
                    code, outcome = "ENGINE_BAD_RESPONSE", "invalid_completion_stream"
                    stop_stream = True
                    break
                if not saw_chunk:
                    self._response_ids.note(request_id, item.get("id"))
                saw_chunk = True
        if stop_stream:
            return saw_done, saw_chunk, stop_stream, (code, outcome)
        return (saw_done, saw_chunk, stop_stream, None)

    def _write_completion_event(self, call, transport, event, emitted_size, stop_stream):
        response, document, allowed = (call.response, call.document, call.allowed)
        watchdog, start_response = (transport.watchdog, transport.start_response)
        _response_started = transport.response_started
        try:
            safe_event, _ = self._sanitize_sse_event(
                event,
                requested_response_fields(document, allowed),
                observe_response_id=call.observe_response_id,
                observe_tool_calls=call.observe_payload,
                observe_privacy=lambda state: note_response_evidence(allowed, state),
            )
            emitted_size += len(safe_event)
            if emitted_size > self._completion_stream_limit:
                return emitted_size, ("ENGINE_BAD_RESPONSE", "oversized_completion_stream"), True
            if not _response_started():
                start_response()
            response.write_stream_chunk(safe_event)
        except RelayBadEvent:
            code, outcome = "ENGINE_BAD_RESPONSE", "invalid_completion_stream"
            stop_stream = True
            return emitted_size, (code, outcome), stop_stream
        except (BrokenPipeError, ConnectionResetError):
            code, outcome = (
                ("STREAM_DEADLINE", "deadline_exceeded")
                if watchdog.expired()
                else ("CLIENT_DISCONNECTED", "client_disconnected")
            )
            stop_stream = True
            return emitted_size, (code, outcome), stop_stream
        return (emitted_size, None, stop_stream)

    def _completion_events(self, call, transport, progress):
        request_id = call.request_id
        pending, emitted_size, first_sse_event, saw_chunk, saw_done, stop_stream = progress
        _response_started = transport.response_started
        while True:
            # Forward only complete, validated SSE events. A partial
            # JSON event is never exposed to the client.
            match = re.search(rb"\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r", pending)
            if match is None:
                break
            event, pending = pending[: match.end()], pending[match.end() :]
            if first_sse_event:
                event = event.removeprefix(b"\xef\xbb\xbf")
                first_sse_event = False
            if event.startswith(b"\xef\xbb\xbf"):
                code, outcome = "ENGINE_BAD_RESPONSE", "invalid_completion_stream"
                stop_stream = True
                break
            data_lines = [line[5:].strip() for line in event.splitlines() if line.startswith(b"data:")]
            if not data_lines:
                if _response_started():
                    emitted_size, failure, stop_stream = self._write_completion_comment(
                        call, transport, event, emitted_size, stop_stream
                    )
                    if failure is not None:
                        code, outcome = failure
                        break
                continue
            saw_done, saw_chunk, stop_stream, failure = self._check_completion_data(
                request_id, (b"\n".join(data_lines),), saw_done, saw_chunk, stop_stream
            )
            if failure is not None:
                code, outcome = failure
            if stop_stream:
                break
            emitted_size, failure, stop_stream = self._write_completion_event(
                call, transport, event, emitted_size, stop_stream
            )
            if failure is not None:
                code, outcome = failure
                break
        if stop_stream:
            return pending, emitted_size, first_sse_event, saw_chunk, saw_done, stop_stream, (code, outcome)
        return (pending, emitted_size, first_sse_event, saw_chunk, saw_done, stop_stream, None)

    def _completion_result(self, call, transport, code, outcome):
        allowed = call.allowed
        _response_started = transport.response_started
        if not _response_started():
            if code == "CLIENT_DISCONNECTED":
                return engine_error(200, code, "client disconnected", allowed, source="client"), outcome, False
            status = 504 if code in {"STREAM_DEADLINE", "STREAM_IDLE_TIMEOUT"} else 502
            return engine_error(status, code, outcome.replace("_", " "), allowed,
                                rule_id="response_size_limit" if outcome == "oversized_completion_stream" else None), outcome, False
        return (
            engine_error(
                200,
                code,
                outcome.replace("_", " "),
                allowed,
                source=("client" if code == "CLIENT_DISCONNECTED" else "engine"),
                rule_id="response_size_limit" if outcome in {"oversized_completion_stream", "oversized_chat_stream"} else None,
            ),
            outcome,
            True,
        )

    def _completion_stream(self, call, transport, engine_response):
        allowed = call.allowed
        connection, watchdog = (transport.connection, transport.watchdog)
        _response_started = transport.response_started
        pending = b""
        total_size = 0
        emitted_size = 0
        first_sse_event = True
        saw_chunk = False
        saw_done = False
        last_chunk_at = self._monotonic()
        response_socket = connection.sock or getattr(
            getattr(getattr(engine_response, "fp", None), "raw", None), "_sock", None
        )
        while True:
            read = self._read_completion_chunk(call, transport, engine_response, last_chunk_at, response_socket)
            if len(read) == 4:
                _, response_socket, code, outcome = read
                break
            chunk, response_socket = read
            if not chunk:
                if saw_done and not pending:
                    if watchdog.finish():
                        code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
                        break
                    return call.completion.result(allowed, _response_started())
                code, outcome = "STREAM_TRUNCATED", "backend_truncated"
                break
            last_chunk_at = self._monotonic()
            total_size += len(chunk)
            if total_size > self._completion_stream_limit:
                code, outcome = "ENGINE_BAD_RESPONSE", "oversized_completion_stream"
                break
            pending += chunk
            stop_stream = False
            pending, emitted_size, first_sse_event, saw_chunk, saw_done, stop_stream, failure = self._completion_events(
                call, transport, (pending, emitted_size, first_sse_event, saw_chunk, saw_done, stop_stream)
            )
            if failure is not None:
                code, outcome = failure
            if stop_stream:
                break
        return self._completion_result(call, transport, code, outcome)

    def _chat_events(
        self, call, transport, chunk, pending_event, first_sse_event, saw_done, saw_chunk, *, liveness=None
    ):
        response, document, allowed = (call.response, call.document, call.allowed)
        watchdog = transport.watchdog
        pending_event += chunk
        try:
            while True:
                boundary = re.search(rb"\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r", pending_event)
                if boundary is None:
                    break
                event, pending_event = pending_event[: boundary.end()], pending_event[boundary.end() :]
                safe_event, terminal = self._sanitize_sse_event(
                    event,
                    requested_response_fields(document, allowed),
                    chat=True,
                    allow_initial_bom=first_sse_event,
                    observe_response_id=call.observe_response_id,
                    observe_tool_calls=call.observe_payload,
                    observe_privacy=lambda state: note_response_evidence(allowed, state),
                )
                first_sse_event = False
                has_data = any(line.startswith(b"data:") for line in safe_event.splitlines())
                if (terminal and (saw_done or not saw_chunk)) or (saw_done and has_data):
                    raise RelayBadEvent()
                if liveness is None:
                    response.write_stream_chunk(safe_event)
                else:
                    liveness.write(safe_event, terminal=terminal)
                if terminal:
                    self._mark_request_timing("chat_done_flushed")
                elif has_data and not saw_chunk:
                    self._mark_request_timing("chat_first_data_flushed")
                saw_done = saw_done or terminal
                saw_chunk = saw_chunk or (has_data and not terminal)
        except RelayBadEvent:
            code, outcome = "ENGINE_BAD_RESPONSE", "invalid_chat_stream"
            return pending_event, first_sse_event, saw_done, saw_chunk, (code, outcome)
        except (BrokenPipeError, ConnectionResetError):
            code, outcome = (
                ("STREAM_DEADLINE", "deadline_exceeded")
                if watchdog.expired()
                else ("CLIENT_DISCONNECTED", "client_disconnected")
            )
            return pending_event, first_sse_event, saw_done, saw_chunk, (code, outcome)
        return (pending_event, first_sse_event, saw_done, saw_chunk, None)

    def _chat_result(self, allowed, code, outcome):
        return (
            engine_error(
                200,
                code,
                outcome.replace("_", " "),
                allowed,
                source=("client" if code == "CLIENT_DISCONNECTED" else "engine"),
                rule_id="response_size_limit" if outcome in {"oversized_completion_stream", "oversized_chat_stream"} else None,
            ),
            outcome,
            True,
        )

    def _chat_stream(self, call, transport, engine_response, *, liveness=None):
        request_id, allowed = (call.request_id, call.allowed)
        connection, watchdog = (transport.connection, transport.watchdog)
        line_buffer = b""
        stream_id = StreamResponseId()
        pending_event = b""
        first_sse_event = True
        event_bytes = 0
        saw_done = False
        saw_chunk = False
        last_chunk_at = self._monotonic()
        response_socket = self._upstream_stream_socket(connection, engine_response)
        while True:
            read = self._read_chat_chunk(call, transport, engine_response, last_chunk_at, response_socket)
            if len(read) == 4:
                _, response_socket, code, outcome = read
                break
            chunk, response_socket = read
            if not chunk:
                if saw_done and not pending_event:
                    if watchdog.finish():
                        code, outcome = "STREAM_DEADLINE", "deadline_exceeded"
                        break
                    return call.completion.result(allowed, True)
                code, outcome = "STREAM_TRUNCATED", "backend_truncated"
                break
            last_chunk_at = self._monotonic()
            found_id, value = stream_id.feed(chunk)
            if found_id:
                self._response_ids.note(request_id, value)
            try:
                line_buffer, found_done, event_bytes = self._advance_chat_sse(line_buffer, chunk, event_bytes)
            except RelayOversize:
                code, outcome = "ENGINE_BAD_RESPONSE", "oversized_chat_stream"
                break
            pending_event, first_sse_event, saw_done, saw_chunk, failure = self._chat_events(
                call, transport, chunk, pending_event, first_sse_event, saw_done, saw_chunk, liveness=liveness
            )
            if failure is not None:
                code, outcome = failure
                break
        return self._chat_result(allowed, code, outcome)

    def _stream_exception(self, error, allowed, response_started, watchdog):
        if watchdog.expired():
            return (
                engine_error(
                    200 if response_started else 504,
                    "STREAM_DEADLINE" if response_started else "ENGINE_TIMEOUT",
                    "deadline exceeded",
                    allowed,
                ),
                "deadline_exceeded" if response_started else "ENGINE_TIMEOUT",
                response_started,
            )
        if is_timeout(error):
            return (
                engine_error(
                    200 if response_started else 504,
                    "STREAM_WRITE_TIMEOUT" if response_started else "ENGINE_TIMEOUT",
                    f"{self._backend_label()} request timed out",
                    allowed,
                ),
                "write_timeout" if response_started else "ENGINE_TIMEOUT",
                response_started,
            )
        return (
            engine_error(
                200 if response_started else 502,
                "CLIENT_DISCONNECTED" if response_started else "ENGINE_UNREACHABLE",
                "client disconnected during streaming"
                if response_started
                else f"{self._backend_label()} is unreachable",
                allowed,
                source="client" if response_started else "engine",
            ),
            "client_disconnected" if response_started else "ENGINE_UNREACHABLE",
            response_started,
        )

"""Tests for closed-connection AttributeError handling in relay.py and guaranteed final records."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import types
import unittest

from serving_runtime.gateway.auth import CHAT_ROUTE
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.relay import Relay, _StreamCall, _StreamTransport
from serving_runtime.gateway.request_flow import ConcurrencyLimiter, RequestFlow, _PreparedRequest, _RequestCall
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.validator import Decision
from serving_runtime.policy.policy import Policy, PolicyState
from serving_runtime.policy.policy_state import RevocationState


class _DummyWatchdog:
    def __init__(self, *, expired: bool = False) -> None:
        self._expired = expired

    def expired(self) -> bool:
        return self._expired

    def finish(self) -> bool:
        return self._expired


class _ClosedHTTPResponse:
    """Mimics http.client.HTTPResponse after close() sets fp=None and read1 raises AttributeError."""

    def __init__(self, initial_chunks: list[bytes] | None = None) -> None:
        self._chunks = list(initial_chunks or [])
        self.fp = None

    def read1(self, _n: int) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        raise AttributeError("'NoneType' object has no attribute 'read1'")


class _DummyStreamResponse:
    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self.errors: list[Decision] = []

    def start_stream_response(self, _request_id: str) -> None:
        return None

    def write_stream_chunk(self, chunk: bytes) -> None:
        self.chunks.append(chunk)

    def send_error_decision(self, decision: Decision, _request_id: str, **_kw: object) -> None:
        self.errors.append(decision)


def _allowed_decision() -> Decision:
    return Decision("ALLOWED", 200, "REQUEST_ALLOWED", None, "ok", "test-model", 64)


class RelayClosedReadTests(unittest.TestCase):
    def _make_relay(self) -> Relay:
        return Relay(BackendConfig.mock(("127.0.0.1", 18088)), 5.0, 5.0, 10.0)

    def test_read_chat_chunk_attribute_error_treated_as_upstream_eof(self) -> None:
        relay = self._make_relay()
        stream_resp = _DummyStreamResponse()
        call = _StreamCall(
            stream_resp,
            "a" * 32,
            {"model": "test-model", "messages": [{"role": "user", "content": "hi"}]},
            _allowed_decision(),
            time.monotonic(),
            CHAT_ROUTE,
            None,
        )
        transport = _StreamTransport(
            types.SimpleNamespace(sock=None),
            _DummyWatchdog(expired=False),
            lambda: None,
            lambda: True,
        )
        closed_resp = _ClosedHTTPResponse()
        result = relay._read_chat_chunk(call, transport, closed_resp, time.monotonic(), None)
        self.assertEqual(result, (b"", None))

        # Full _chat_stream ends cleanly as STREAM_TRUNCATED when closed before [DONE]
        decision, outcome, started = relay._chat_stream(call, transport, _ClosedHTTPResponse())
        self.assertEqual((decision.reason_code, outcome, started), ("STREAM_TRUNCATED", "backend_truncated", True))

        # When [DONE] was already received before fp became None, stream completes cleanly
        done_then_closed = _ClosedHTTPResponse(
            [b'data: {"id":"chatcmpl-1","choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n']
        )
        decision2, outcome2, started2 = relay._chat_stream(call, transport, done_then_closed)
        self.assertEqual((decision2.result, outcome2, started2), ("ALLOWED", "completed", True))

    def test_read_chat_chunk_attribute_error_respects_expired_watchdog(self) -> None:
        relay = self._make_relay()
        call = _StreamCall(
            _DummyStreamResponse(),
            "b" * 32,
            {"model": "test-model", "messages": [{"role": "user", "content": "hi"}]},
            _allowed_decision(),
            time.monotonic(),
            CHAT_ROUTE,
            None,
        )
        transport = _StreamTransport(
            types.SimpleNamespace(sock=None),
            _DummyWatchdog(expired=True),
            lambda: None,
            lambda: True,
        )
        result = relay._read_chat_chunk(call, transport, _ClosedHTTPResponse(), time.monotonic(), None)
        self.assertEqual(result, (None, None, "STREAM_DEADLINE", "deadline_exceeded"))

    def test_read_buffered_body_attribute_error_returns_eof(self) -> None:
        relay = self._make_relay()
        body = relay._read_buffered_body(
            _ClosedHTTPResponse([b'{"ok":true}']),
            None,
            _DummyWatchdog(expired=False),
            time.monotonic() + 5.0,
            4096,
        )
        self.assertEqual(body, b'{"ok":true}')

    def test_unexpected_relay_exception_still_writes_final_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            policy = Policy(
                schema_version="runtime-mvp/1.2",
                policy_id="p1",
                policy_version="1",
                target_id="t1",
                allowed_models=("test-model",),
                output_default_tokens=64,
                output_max_tokens=128,
                max_body_bytes=65536,
            )
            policy_state = PolicyState(True, policy, "p.json", "0" * 64, "2026-11-29T00:00:00+00:00", None, None)
            backend = BackendConfig.mock(("127.0.0.1", 18088))
            records = RequestRecords(directory, "sess1", lambda: policy_state, "mock")
            engine_client = EngineClient(backend, 5.0)

            class _ExplodingRelay:
                request_deadline_s = 10.0

                def relay_stream(self, *_a, **_kw):
                    raise RuntimeError("unexpected stream failure")

                def relay(self, *_a, **_kw):
                    raise RuntimeError("unexpected buffered failure")

                def pop_response_tool_calls(self, _rid: str):
                    return ()

                def response_id_receipt(self, _rid: str):
                    return "not_available"

            flow = RequestFlow(
                backend,
                lambda: policy_state,
                lambda: RevocationState("not_configured", None, None, "2026-11-29T00:00:00+00:00", frozenset()),
                records,
                engine_client,
                _ExplodingRelay(),  # type: ignore[arg-type]
                ConcurrencyLimiter(2),
            )
            decision = _allowed_decision()
            doc = {"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}
            prepared_stream = _PreparedRequest(policy_state, decision, doc, True, None)
            prepared_buf = _PreparedRequest(policy_state, decision, doc, False, None)

            stream_io = _DummyStreamResponse()
            buf_io = _DummyStreamResponse()
            flow._relay_stream_and_record(_RequestCall(stream_io, "1" * 32, CHAT_ROUTE, "chat"), prepared_stream, time.monotonic())
            flow._relay_buffered_and_record(_RequestCall(buf_io, "2" * 32, CHAT_ROUTE, "chat"), prepared_buf, time.monotonic())

            finals = [
                json.loads(line)
                for line in (Path(directory) / "gateway_records.jsonl").read_text(encoding="utf-8").splitlines()
                if json.loads(line).get("phase") == "final"
            ]
            self.assertEqual(len(finals), 2)
            self.assertEqual(finals[0]["request_id"], "1" * 32)
            self.assertEqual(finals[0]["decision"]["reason_code"], "STREAM_RELAY_ERROR")
            self.assertEqual(finals[0]["final_outcome"], "relay_error")
            self.assertEqual(finals[1]["request_id"], "2" * 32)
            self.assertEqual(finals[1]["decision"]["reason_code"], "ENGINE_RELAY_ERROR")
            self.assertEqual(finals[1]["delivery"]["response"], "failed")


if __name__ == "__main__":
    unittest.main()

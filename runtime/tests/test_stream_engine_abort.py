"""Engine aborts preserve SSE transport while recording an abnormal model finish."""
from contextlib import closing
import http.client
import json
import unittest
from unittest.mock import patch

from serving_runtime.gateway.backend import BackendConfig
from test_mvp_request_boundaries import BackendConnection, BackendResponse
import test_mvp_stream as stream_tests


class EngineAbortAuditTests(unittest.TestCase):
    start_pair = stream_tests.StreamingHttpTests.start_pair
    final = staticmethod(stream_tests.StreamingHttpTests.final)

    def test_finish_reason_is_audited_without_changing_sse(self):
        _, gateway, data = self.start_pair()
        for endpoint in ("chat/completions", "completions"):
            for reason in ("abort", "stop", "length", "tool_calls", "content_filter", None):
                with self.subTest(endpoint=endpoint, reason=reason):
                    choice = {"index": 0, "finish_reason": reason}
                    choice.update({"delta": {"content": "abort is ordinary text"}} if endpoint == "chat/completions"
                                  else {"text": "abort is ordinary text"})
                    event = ("data: " + json.dumps({"id": "fixture", "choices": [choice]}) + "\n\n").encode()
                    payload = event + b"data: [DONE]\n\n"
                    upstream = BackendConnection(BackendResponse([payload[i:i+3] for i in range(0, len(payload), 3)],
                                                                  stream=True))
                    document = {"model": "test-model", "max_tokens": 8, "stream": True}
                    document.update({"messages": [{"role": "user", "content": "local test"}]}
                                    if endpoint == "chat/completions" else {"prompt": "local test"})
                    with patch.object(BackendConfig, "connection", return_value=(upstream, "/fixture")):
                        with closing(http.client.HTTPConnection(*gateway.address, timeout=3)) as conn:
                            conn.request("POST", "/v1/" + endpoint, json.dumps(document),
                                         {"Content-Type": "application/json"})
                            response = conn.getresponse()
                            request_id = response.getheader("X-Request-ID")
                            self.assertEqual(response.status, 200)
                            self.assertEqual(response.read(), payload)
                        record = self.final(data, request_id)
                    self.assertIsNotNone(record)
                    self.assertEqual(record["final_outcome"], "engine_aborted" if reason == "abort" else "completed")
                    self.assertEqual(record["delivery"]["response"], "failed" if reason == "abort" else "completed")
                    self.assertEqual(record["delivery"]["error_code"], "ENGINE_ABORTED" if reason == "abort" else None)

    def test_abort_without_done_remains_truncated(self):
        _, gateway, data = self.start_pair()
        payload = b'data: {"id":"fixture","choices":[{"index":0,"delta":{},"finish_reason":"abort"}]}\n\n'
        upstream = BackendConnection(BackendResponse([payload], stream=True))
        document = {"model": "test-model", "max_tokens": 8, "stream": True,
                    "messages": [{"role": "user", "content": "local test"}]}
        with patch.object(BackendConfig, "connection", return_value=(upstream, "/fixture")):
            with closing(http.client.HTTPConnection(*gateway.address, timeout=3)) as conn:
                conn.request("POST", "/v1/chat/completions", json.dumps(document),
                             {"Content-Type": "application/json"})
                response = conn.getresponse()
                request_id = response.getheader("X-Request-ID")
                self.assertEqual(response.read(), payload)
            record = self.final(data, request_id)
        self.assertEqual(record["final_outcome"], "backend_truncated")


def test_abort_state_is_sticky_and_ignores_generated_text():
    from serving_runtime.gateway.relay_protocol import StreamCompletion
    state = StreamCompletion()
    state.observe({"choices": [{"delta": {"content": "abort", "finish_reason": "abort"}, "finish_reason": "stop"}]})
    assert not state.aborted
    state.observe({"choices": [{"finish_reason": "length"}, {"finish_reason": "abort"}]})
    state.observe({"choices": [{"finish_reason": "stop"}]})
    assert state.aborted
    assert not StreamCompletion().aborted


def test_engine_abort_retains_verified_sglang_receipt():
    from types import SimpleNamespace
    from serving_runtime.gateway.request_delivery import RequestDelivery
    delivery = RequestDelivery()
    delivery._backend = SimpleNamespace(external=True, kind="sglang")
    delivery._backend_response_evidence = lambda request_id, deadline: ("engine_response_id_matched", "verified-rid")
    receipt, cancel, rid = delivery._stream_receipts_and_cancel("request", "engine_aborted", True)
    assert (receipt, cancel, rid) == ("engine_response_id_matched", "not_observed", "verified-rid")

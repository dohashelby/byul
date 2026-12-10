"""Owned REQ-13 Gateway boundary is opt-in and acts before client delivery."""
import json
from inspect import currentframe
import os
from pathlib import Path
from types import SimpleNamespace

from guard_sglang import req13_response_boundary as boundary
import pytest

from guard_sglang.req13_gateway_entry import (
    _Audit, _BoundFlow, _BoundIO, _BoundRelay, make_gateway_class, original_selected_handler,
)
from serving_runtime.gateway.validator import Decision


def _reply():
    return json.dumps({"id": "r", "object": "chat.completion", "created": 1,
        "model": "test-model", "choices": [{"index": 0, "finish_reason": "stop",
        "matched_stop": "internal", "message": {"role": "assistant", "content": "answer",
        "reasoning_content": "internal"}}], "usage": {"prompt_tokens": 2,
        "completion_tokens": 1, "total_tokens": 3}, "metadata": {"weight_version": "internal"}}).encode()


def test_selected_relay_filters_actual_delivery_and_audits_without_values(tmp_path):
    raw = _reply()
    class Relay:
        request_deadline_s = 10
        def relay(self, *_args, **_kwargs):
            return SimpleNamespace(http_status=200), raw
    owned = _BoundRelay(Relay(), boundary, _Audit(tmp_path))
    decision, delivered = owned.relay("request-1", {}, None)
    assert decision.http_status == 200
    assert "reasoning_content" not in delivered.decode()
    record = json.loads((tmp_path / "req13-delivery-boundary.jsonl").read_bytes())
    assert record["source_sha256"] != record["delivered_sha256"]
    assert "choices[].message.reasoning_content" in record["removed_leaf_names"]
    assert "internal" not in json.dumps(record)
    if os.name == "posix":
        assert (tmp_path / "req13-delivery-boundary.jsonl").stat().st_mode & 0o077 == 0


def test_app_wraps_only_its_own_relay_and_flow(tmp_path):
    class Relay:
        request_deadline_s = 10
        def relay(self, *_args, **_kwargs):
            return SimpleNamespace(http_status=200), _reply()
    class Flow:
        def chat(self, response, request_id):
            response.send_response_body(200, "application/json", _reply(), request_id=request_id)
    class Base:
        def _init_clients(self, config):
            self._relay = Relay()
        def _init_request_flow_and_retention(self, config):
            self._request_flow = Flow()
    app = make_gateway_class(Base, boundary)()
    app._init_clients(SimpleNamespace(data_dir=tmp_path))
    app._init_request_flow_and_retention(None)
    assert isinstance(app._relay, _BoundRelay)
    assert app._request_flow.original.__class__ is Flow


def test_bad_response_is_not_delivered(tmp_path):
    class Relay:
        def relay(self, *_args, **_kwargs):
            return SimpleNamespace(http_status=200), b'{"error":{}}'
    # Runtime's real engine_error returns a decision rather than a response body.
    allowed = Decision(result="ALLOWED", http_status=200, reason_code="OK",
                       rule_id=None, message="", model="test-model", max_tokens=1)
    decision, delivered = _BoundRelay(Relay(), boundary, _Audit(tmp_path)).relay(
        "request-2", {}, allowed)
    assert delivered is None
    assert decision.http_status == 502
    assert not (tmp_path / "req13-delivery-boundary.jsonl").exists()


def test_safe_error_is_projected_before_client_send(tmp_path):
    class Handler:
        def __init__(self):
            self.sent = []
        def _send(self, *args, **kwargs):
            self.sent.append((args, kwargs))
    Handler.__module__ = "serving_runtime.gateway.http_handler"
    handler = Handler()
    decision = Decision(result="INVALID", http_status=400, reason_code="INVALID_REQUEST",
                        rule_id=None, message="private filesystem path", model=None, max_tokens=None)
    _BoundIO(handler, boundary, _Audit(tmp_path)).send_error_decision(decision, "request-3")
    assert len(handler.sent) == 1
    args, kwargs = handler.sent[0]
    assert args[0] == 400 and kwargs["request_id"] == "request-3"
    assert json.loads(args[2]) == {"error": {"code": "INVALID_REQUEST", "message": "request rejected"}}
    assert "private filesystem path" not in (tmp_path / "req13-delivery-boundary.jsonl").read_text()


@pytest.mark.parametrize(("method", "route"), (("chat", "POST /v1/chat/completions"),
                                                ("completions", "POST /v1/completions")))
def test_exact_live_owner_frame_resolves_the_original_handler(tmp_path, method, route):
    original = object()

    def inspect_bound_response(response, request_id):
        frame = currentframe().f_back
        assert original_selected_handler(response, frame, request_id, route) is original
        assert original_selected_handler(response, frame, "another-request", route) is None
        assert original_selected_handler(response, frame, request_id, "GET /api/*") is None
        assert original_selected_handler(_BoundIO(original, boundary, audit), frame, request_id, route) is None

    audit = _Audit(tmp_path)
    flow = _BoundFlow(SimpleNamespace(**{method: inspect_bound_response}), boundary, audit)
    getattr(flow, method)(original, "selected-request")
    facade = _BoundIO(original, boundary, audit)
    assert original_selected_handler(facade, currentframe(), "selected-request", route) is None

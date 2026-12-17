"""Exercise operational deadlines without network access or kubeconfig credentials."""
from contextlib import nullcontext
import io
import json
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest

from serving_runtime.cli.incident import _read_options
from serving_runtime.operations import bundle_tools as tools


def test_incident_node_config_and_backend_precedence(tmp_path):
    node = tmp_path / "gateway.toml"
    options = SimpleNamespace(max_read_mb=128, gateway_config=node)
    node.write_text("request_deadline_s = 425\n")
    assert _read_options(options).gateway_margin_s == 425
    backend = tmp_path / "backend.json"
    config = {"schema_version": "runtime-backend/1.0", "kind": "vllm", "base_url": "http://localhost:8249",
              "model_map": {}, "timeouts": {"request_deadline_s": 615}}
    backend.write_text(json.dumps(config))
    node.write_text(f'backend = "vllm"\nrequest_deadline_s = 425\nbackend_config_path = "{backend}"\n')
    assert _read_options(options).gateway_margin_s == 615
    config["timeouts"]["request_deadline_s"] = False
    backend.write_text(json.dumps(config))
    with pytest.raises(ValueError):
        _read_options(options)


@pytest.mark.parametrize("contents", [
    "bad = [", "request_deadline_s = -1", "request_deadine = 500", None,
    'backend = "vllm"\nbackend_config_path = "backend.json"',
    'backend = "mock"\nbackend_config_path = "unrelated.json"',
])
def test_incident_rejects_invalid_explicit_node_config(tmp_path, contents):
    path = tmp_path / "gateway.toml"
    if contents is not None:
        path.write_text(contents)
    with pytest.raises(ValueError):
        _read_options(SimpleNamespace(max_read_mb=128, gateway_config=path))


def test_auth_retry_uses_remaining_status_budget(monkeypatch):
    clock = [0.]
    calls = []
    monkeypatch.setattr(tools, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def reply(req, *, timeout):
        calls.append(timeout)
        if len(calls) == 1:
            clock[0] += .75
            raise HTTPError(req.full_url, 401, "viewer required", {}, None)
        return io.BytesIO(b'{}')

    monkeypatch.setattr(tools, "urlopen", reply)
    assert tools._gateway_status("ctx", "ns", None, 8080, "fixture", status_url="http://localhost", timeout=1) == {}
    assert calls == [1, .25]


@pytest.mark.parametrize("checked", [False, True])
def test_forward_and_status_reject_late_success(monkeypatch, checked):
    clock = [0.]
    budgets = []
    monkeypatch.setattr(tools, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def forward(*args, **kwargs):
        clock[0] += .25
        return nullcontext("http://localhost")

    def reply(req, *, timeout):
        budgets.append(timeout)
        clock[0] += .8
        return io.BytesIO(b'{"policy_bundle":{"bundle_id":"b"},"policy":{"approval":{"state":"verified"}}}')

    monkeypatch.setattr(tools, "_port_forward", forward)
    monkeypatch.setattr(tools, "urlopen", reply)
    with pytest.raises(tools.StatusUnavailable):
        if checked:
            tools._checked_status("ctx", "ns", None, 8080, None, "b", timeout=1)
        else:
            tools._gateway_status("ctx", "ns", None, 8080, None, timeout=1)
    assert budgets == [.75]


def test_canary_uses_remainder_and_rejects_late_reply(monkeypatch):
    clock = [0.]
    timeouts = []
    monkeypatch.setattr(tools, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(tools, "_port_forward", lambda *a, **kw: nullcontext("http://localhost"))

    def reply(request, *, timeout):
        timeouts.append(timeout)
        if request.full_url.endswith("/api/status"):
            clock[0] += .75
            return io.BytesIO(b'{"policy_bundle":{"bundle_id":"b"},"policy":{"approval":{"state":"verified"}}}')
        clock[0] += .25
        response = io.BytesIO(b'{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}')
        response.status = 200
        response.headers = {}
        return response

    monkeypatch.setattr(tools, "urlopen", reply)
    with pytest.raises(tools.StatusUnavailable):
        tools._checked_status("ctx", "ns", None, 8080, None, "b", timeout=1, canary_model="mock")
    assert timeouts == [1, .25]


def test_expired_forward_does_not_launch_kubectl(monkeypatch):
    monkeypatch.setattr(tools, "time", SimpleNamespace(monotonic=lambda: 4.0))
    monkeypatch.setattr(tools.subprocess, "Popen", lambda *a, **kw: pytest.fail("expired launch"))
    with pytest.raises(TimeoutError):
        with tools._port_forward("ctx", "ns", None, 8080, deadline=4.0):
            pytest.fail("expired port forward")

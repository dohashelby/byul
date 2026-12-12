"""Bounded REQ-08 permit diagnostics never include the signed permit or token."""

import json
import base64
from hashlib import sha256
from threading import Event
from types import SimpleNamespace

import pytest

from guard_sglang.req08_permit_relay import Req08PermitRelay


@pytest.mark.parametrize("failure,expected", [
    (None, ("gateway_read", "request_finished", None)),
    (OSError, ("gateway_read", "error", "OSError")),
])
def test_permit_relay_preserves_bounded_missing_or_error_stage(failure, expected):
    relay = object.__new__(Req08PermitRelay)
    relay._scopes = {"0-before": {}}
    relay._session = "selected-session"
    relay._routes = SimpleNamespace(target_sha256="a" * 64)
    relay.receipts = {}
    retained = []
    relay._preserve = lambda name, raw: retained.append((name, json.loads(raw)))

    def request(role, operation, **inputs):
        assert (role, operation, inputs) == ("gateway", "read", {"case": "0-before"})
        if failure is not None:
            raise failure("private detail must not be retained")
        return {"permit": None}

    relay._request = request
    with relay.forward("0-before"):
        pass

    assert relay.receipts == {}
    assert [name for name, _ in retained] == ["permit-status-0-before"]
    value = retained[0][1]
    assert (value["stage"], value["outcome"], value.get("error_type")) == expected
    assert set(value) == {"schema", "case_id", "stage", "outcome"} | ({"error_type"} if failure else set())
    assert "private detail" not in json.dumps(value)


@pytest.mark.parametrize("failure_stage,expected", [
    (None, ("gateway_ack", "verified", None)),
    ("engine_commit", ("engine_commit", "error", "OSError")),
    ("gateway_ack", ("gateway_ack", "error", "KubernetesBindingError")),
])
def test_permit_relay_reports_exact_commit_or_ack_stage(monkeypatch, failure_stage, expected):
    import guard_sglang.req08_permit_relay as module

    relay = object.__new__(Req08PermitRelay)
    relay._scopes = {"0-before": {}}
    relay._session = "selected-session"
    relay._routes = SimpleNamespace(target_sha256="a" * 64)
    relay._key = b"private key is never retained"
    relay.receipts = {}
    retained = []
    relay._preserve = lambda name, body: retained.append((name, json.loads(body)))
    value = {key: "b" * 64 for key in (
        "header_sha256", "registration_sha256", "verification_receipt_sha256", "attempt_hmac_sha256")}
    wire = json.dumps({"value": value}, separators=(",", ":")).encode()
    monkeypatch.setattr(module, "signed_case_permit", lambda **_: wire)
    digest = sha256(wire).hexdigest()
    read_started = Event()

    def request(role, operation, **inputs):
        if (role, operation) == ("gateway", "read"):
            read_started.set()
            return {"permit": base64.b64encode(wire).decode()}
        if (role, operation) == ("engine", "commit"):
            if failure_stage == "engine_commit":
                raise OSError("private engine detail")
            return {"permit_sha256": digest}
        if (role, operation) == ("gateway", "ack"):
            return {} if failure_stage == "gateway_ack" else {"permit_sha256": digest}
        raise AssertionError((role, operation))

    relay._request = request
    with relay.forward("0-before"):
        assert read_started.wait(1)

    status = [body for name, body in retained if name == "permit-status-0-before"]
    assert len(status) == 1
    assert (status[0]["stage"], status[0]["outcome"], status[0].get("error_type")) == expected
    assert "private" not in json.dumps(status[0])
    assert ("0-before" in relay.receipts) is (failure_stage is None)

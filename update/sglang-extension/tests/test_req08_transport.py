"""Exercise the selected wire and independent readback on a local test server."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard_sglang import req08_http_wire, req08_transport
from guard_sglang.native_a.sglang_reuse_a_field_inputs import token_fixture_from_original
from guard_sglang.native_a.sglang_reuse_a_field_review import case_binding
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import HEADER
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from test_native_a_exact_asgi import fixture as exact_scope
from test_native_a_field_inputs import check, values


RID = "4" * 32
CHAT = "Bearer example-inference"
READ = "Bearer example-read"
EXPECT = {"environment": "S", "run_id": "EXAMPLE", "observation_session_id": "EXAMPLE",
          "target_id": "owned-target", "target_sha256": "a" * 64,
          "runtime_policy_sha256": "b" * 64, "principal_sha256": "c" * 64}


@contextmanager
def server(*, status, loss):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _reply(self, http_status, body, request_id=None):
            raw = canonical_json(body)
            self.send_response(http_status)
            if request_id is not None:
                self.send_header("X-Request-ID", request_id)
                if loss == "duplicate-header":
                    self.send_header("X-Request-ID", request_id)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, body, self.headers.get("Authorization"), self.headers.get(HEADER)))
            if self.path == "/tokenize":
                self._reply(200, {"tokens": [17], "count": 1, "max_model_len": 512})
            else:
                self._reply(status, {"status": status}, None if loss == "no-header" else RID)

        def do_GET(self):
            seen.append((self.path, None, self.headers.get("Authorization"), self.headers.get(HEADER)))
            self._reply(404 if loss == "no-journal" else 200, {
                "request_id": RID, "same_observation_session": True,
                "window": {"gateway_search_complete": True},
                "gateway_records": [{"request_id": RID,
                                     "upstream_request_id": "9" * 32 if loss == "wrong-journal" else RID}],
            })

    service = HTTPServer(("127.0.0.1", 0), Handler)
    worker = Thread(target=service.serve_forever, daemon=True)
    worker.start()
    try:
        yield urlsplit(f"http://127.0.0.1:{service.server_port}"), seen
    finally:
        service.shutdown()
        worker.join(2)
        service.server_close()


def route(target):
    verified = []

    def call(args, *, payload, **kwargs):
        spec = strict_json(payload, limit=128 * 1024)
        expected_pod = "engine-client" if spec["operation"] == "tokenizer" else "external-client"
        assert args[3] == expected_pod and args[5:8] == ["--", "python3", "-c"]
        assert CHAT not in args[8] and READ not in args[8]
        return req08_http_wire.probe(spec, 2)

    pods = {
        "probe": {"namespace": "owned", "pod": "engine-client", "container": "client"},
        "external_probe": {"namespace": "owned", "pod": "external-client", "container": "client"},
    }
    return SimpleNamespace(
        engine=target, gateway=target, api_model="owned-model", target_sha256="a" * 64,
        base=SimpleNamespace(deadline=30, clock=lambda: 1, _call=call), binding=pods,
        _verify=lambda: verified.append(True),
    ), verified


def transport(target, scope, **sources):
    routes, verified = route(target)
    receipts = []
    private = req08_transport.Req08KubernetesTransport(
        routes, {"0-before": {**scope, "attempt_id": scope["attempt_id"] + "/0-before"}},
        check=check("REQ-08"), values=values("REQ-08"), expected=EXPECT, engine_window=512,
        inference_authorization=CHAT, journal_authorization=READ,
        qualify_gateway=sources.get("gateway", lambda **_: "1" * 64),
        qualify_tokenizer=sources.get("tokenizer", lambda **_: "2" * 64),
        preserve=lambda receipt, **extra: receipts.append((receipt, extra)),
    )
    return private, receipts, verified


def prepared_case(wire, phase):
    name = f"0-{phase}"
    plan = wire._field_plan
    body = plan.build_body(name)
    encoded = canonical_json(body)
    return SglangReuseAPrivateFieldRequest(name, case_binding(plan, name, EXPECT), "POST",
                                           "/v1/chat/completions", sha256_hex(encoded), body), encoded


@pytest.mark.parametrize(("version", "phase", "status"), [
    ("0.5.22", "before", 200), ("0.5.23", "challenge", 400),
])
def test_verified_probe_routes_preserve_response_and_fetch_decision_separately(version, phase, status):
    scope = exact_scope(version)[0].scope
    with server(status=status, loss=None) as (target, seen):
        wire, retained, verified = transport(target, scope)
        request = req08_transport.tokenizer_control_request(scope, model_alias="owned-model")
        raw, receipt = wire.send_tokenizer_control(request)
        fixture = token_fixture_from_original(raw, scope, model_alias="owned-model", receipt=receipt,
                                              expected_engine_window=512)
        assert fixture.token_ids == (17,)
        case, encoded = prepared_case(wire, phase)
        headers = {HEADER: "EXAMPLE"} if phase == "before" else {}
        with pytest.raises(ValueError, match="WIRE_CASE_INVALID"):
            wire.dispatch_case(case, encoded + b" ", headers)
        original = wire.dispatch_case(case, encoded, headers)
        assert original.capture.response_status == status
        assert original.capture.request_id_sha256 == sha256_hex(RID.encode())
        assert seen == [
            ("/tokenize", canonical_json(request["body"]), None, None),
            ("/v1/chat/completions", encoded, CHAT, headers.get(HEADER)),
            ("/api/requests/" + RID, None, READ, None),
        ]
        assert len(verified) == 6
        assert retained[-1][1]["decision_original"] == original.journal
        assert retained[-1][0]["response_body_sha256"] == sha256_hex(retained[-1][1]["decision_export"])
        assert retained[1][0]["response_body_sha256"] == sha256_hex(canonical_json({"status": status}))
        assert "example-inference" not in repr(retained) and "example-read" not in repr(retained)
        with pytest.raises(ValueError, match="WIRE_ALREADY_ATTEMPTED"):
            wire.dispatch_case(case, encoded, headers)


@pytest.mark.parametrize("loss", ["no-header", "duplicate-header", "no-journal", "wrong-journal", "no-source"])
def test_absent_or_unqualified_original_never_issues_field_capture(loss):
    scope = exact_scope("0.5.23")[0].scope
    with server(status=200, loss=loss) as (target, seen):
        wire, retained, _ = transport(target, scope, gateway=lambda **_: None if loss == "no-source" else "1" * 64)
        wire.send_tokenizer_control(req08_transport.tokenizer_control_request(scope, model_alias="owned-model"))
        case, encoded = prepared_case(wire, "before")
        original = wire.dispatch_case(case, encoded, {HEADER: "EXAMPLE"})
        assert original.capture is None and retained[1][0]["status"] == 200
        assert bool(original.journal) is (loss == "no-source")
        assert len(seen) == (2 if loss in {"no-header", "duplicate-header"} else 3)

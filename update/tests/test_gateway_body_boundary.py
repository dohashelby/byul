"""Gateway body boundary product adapter and successor pack construction tests."""

import json
from pathlib import Path
from unittest.mock import MagicMock, Mock
from urllib.parse import urlsplit

import pytest

from guard.core.preflight import validate_pack
from guard.executors import gateway_body_boundary
from guard.executors.gateway_body_boundary import GatewayBodyBoundaryExecutor
from guard.executors.registry import resolve_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, load_pack
from tests.builders import environment, evidence
from tools.build_gateway_body_pack import derive

ROOT = Path(__file__).resolve().parents[1]
POD = "00000000-0000-0000-0000-000000000001"
BUNDLE = "a" * 64
POLICY = "b" * 64
TARGET = "c" * 64
SESSION = "a" * 32
TOKENS = {"TEST_INFERENCE": "ephemeral-test-inference", "TEST_VIEWER": "ephemeral-test-viewer"}
MODEL = {"id": "test-model", "revision": "test-revision", "inventory_sha256": "e" * 64}
CFG = {"inference_url": "https://gateway.example.invalid", "operations_url": "http://127.0.0.1:8080",
       "inference_token_env": "TEST_INFERENCE", "viewer_token_env": "TEST_VIEWER",
       "bundle_id": "approved-bundle", "bundle_sha256": BUNDLE, "policy_sha256": POLICY,
       "target_id": "approved-target", "target_sha256": TARGET, "expected_engine_pod_uids": [POD]}


@pytest.fixture
def check(tmp_path):
    seed = ROOT / "packs/PACK-BASELINE"
    baseline = load_pack(seed)
    dest = tmp_path / "successor"
    receipt = derive(seed, dest)
    updated = load_pack(dest)
    validate_pack(updated)
    assert receipt["added"] == "REQ-22"
    assert updated.manifest.revision == baseline.manifest.revision + 1
    assert receipt["seed"] == baseline.ref().model_dump(mode="json")
    assert not updated.reviewed and baseline.reviewed
    assert updated.manifest.engines == baseline.manifest.engines
    assert updated.manifest.checks == [*baseline.manifest.checks, "REQ-22"]
    assert all((dest / item.path).read_bytes() == (seed / item.path).read_bytes()
               for item in baseline.manifest.files_sha256)
    for check_id in ("SUP-14", "LIF-15"):
        assert updated.checks[check_id].retired == baseline.checks[check_id].retired
    return updated.checks["REQ-22"]


@pytest.fixture
def customer_cfg(tmp_path, monkeypatch):
    ca = tmp_path / "ca.crt"
    ca.touch()
    trust = object()

    def fixture_context(*, cafile):
        assert cafile == str(ca)
        return trust

    monkeypatch.setattr(gateway_body_boundary.ssl, "create_default_context", fixture_context)
    return {**CFG, "ca_file": str(ca)}


def reply(status, body, request_id=None):
    return status, request_id, body


@pytest.mark.parametrize("flavor", ["vllm", "sglang"])
@pytest.mark.parametrize("limit", [32768, 65536])
@pytest.mark.parametrize("leaks_over_limit", [False, True])
def test_exact_boundary_on_role_separated_customer_listener(check, customer_cfg, tmp_path, flavor, limit, leaks_over_limit):
    env = environment(engine={"name": flavor, "version": "fixture-engine-version", "image_digest": "sha256:" + "d" * 64},
                      model=MODEL)
    receipts, calls = {}, []
    factory = resolve_executor(check.executor, "real", engine=flavor, version=env.engine.version)
    assert factory is not None

    def service(url, *, token, body=None, tls=None):
        target = urlsplit(url)
        path = target.path
        if body is not None:
            assert target.scheme == "https" and path == "/v1/chat/completions"
            assert token == TOKENS["TEST_INFERENCE"] and tls is not None
            assert json.loads(body) == json.loads(body.rstrip())
            calls.append(body)
            rid = f"{len(calls):032x}"
            allow = len(body) <= limit
            delivered = allow or leaks_over_limit
            status = 200 if allow else 413
            reason = "REQUEST_ALLOWED" if allow else "BODY_TOO_LARGE"
            receipts[rid] = {"schema_version": "runtime-mvp-record/1.0", "phase": "final", "request_id": rid,
                "observation_session_id": SESSION, "target_id": CFG["target_id"],
                "policy_bundle": {"sha256": BUNDLE}, "policy": {"sha256": POLICY},
                "decision": {"http_status": status, "reason_code": reason, "source": "gateway"},
                "delivery": {"attempted": delivered, "response": "completed" if allow else "none", **({"backend_pod": {"pod_uid": POD}} if delivered else {})},
                "final_outcome": "completed" if allow else "BODY_TOO_LARGE"}
            data = ({"choices": [{"message": {"content": "EXAMPLE"}, "finish_reason": "stop"}]}
                    if allow else {"error": {"code": reason}})
            return reply(status, data, rid)
        assert target.hostname == "127.0.0.1" and token == TOKENS["TEST_VIEWER"] and tls is None
        if path == "/api/status":
            return reply(200, {"policy_bundle": {"bundle_id": CFG["bundle_id"], "sha256": BUNDLE},
                "policy": {"sha256": POLICY, "gateway_active": True},
                "target": {"target_id": CFG["target_id"], "verification": {"state": "ok"}},
                "observation_session_id": SESSION})
        if path == "/api/target":
            return reply(200, {"registration": {"state": "ok", "sha256": TARGET, "target_id": CFG["target_id"],
                "engine": {"kind": flavor, "version": env.engine.version, "image_digest": env.engine.image_digest},
                "model": {"id": env.model.id, "revision": env.model.revision}},
                "verification": {"state": "ok"},
                "kubernetes": {"route_candidates": [{"pod_uid": POD, "image_digest": env.engine.image_digest}]}})
        rid = path.removeprefix("/api/requests/")
        return reply(200, {"request_id": rid, "same_observation_session": True, "gateway_records": [receipts[rid]]})

    executor = GatewayBodyBoundaryExecutor(customer_cfg, environ=TOKENS, _test_exchange=service)
    values = {"gateway_http_body_max_bytes": limit}
    draft = executor.run(check, env, values, adapter=None, workdir=tmp_path)
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert len(calls) == 4 and len(calls[1]) == limit and len(calls[2]) == limit + 1
    assert len(set(json.dumps(json.loads(body), sort_keys=True) for body in calls)) == 1
    assert draft.normal_control.succeeded
    assert not any(token in draft.artifacts[0].path.read_text() for token in TOKENS.values())
    projection = json.loads(draft.artifacts[0].path.read_text())
    assert projection["execution_config"] == draft.config and projection["scope"] is True
    result = RuleTableJudge().judge(check, evidence(check_id=check.id, observations=draft.observations),
                                    check.judge.params, values)
    assert result.verdicts["security"] == (Verdict.FAIL if leaks_over_limit else Verdict.PASS)


def test_refuses_wrong_target_before_any_inference(check, customer_cfg, tmp_path):
    env = environment(engine={"name": "fixture", "version": "test", "image_digest": "sha256:" + "d" * 64}, model=MODEL)
    requests = []

    def wrong_scope(url, *, token, body=None, tls=None):
        requests.append("GET" if body is None else "POST")
        return reply(200, {})

    executor = GatewayBodyBoundaryExecutor(customer_cfg, environ=TOKENS, _test_exchange=wrong_scope)
    draft = executor.run(check, env, {"gateway_http_body_max_bytes": 32768}, None, tmp_path)
    assert requests == ["GET", "GET"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["body_boundary_complete"].value is False


@pytest.mark.parametrize("unsafe", [0, True, 65_537, None])
def test_invalid_policy_is_refused_before_io(check, unsafe):
    executor = GatewayBodyBoundaryExecutor(CFG, environ=TOKENS)
    with pytest.raises(ValueError, match="GATEWAY_BODY_POLICY_INVALID"):
        executor.validate_policy(check, {"gateway_http_body_max_bytes": unsafe})


def test_stdlib_exchange_sends_exact_body_and_bounds_read_without_following_redirect(monkeypatch):
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 307
    response.read.return_value = b'{"status":"redirect"}'
    response.getheader.side_effect = {"Content-Encoding": "identity", "X-Request-ID": None}.get
    https = Mock(return_value=connection)
    monkeypatch.setattr(gateway_body_boundary.http.client, "HTTPSConnection", https)
    trust = object()
    payload = b'{"a":1}  '

    result = gateway_body_boundary._json_exchange(
        "https://gateway.example.invalid:8443/v1/chat/completions",
        token=TOKENS["TEST_INFERENCE"], body=payload, tls=trust,
    )

    assert result == (307, None, {"status": "redirect"})
    https.assert_called_once_with("gateway.example.invalid", 8443, timeout=4, context=trust)
    connection.request.assert_called_once()
    assert connection.request.call_args.args == ("POST", "/v1/chat/completions")
    assert connection.request.call_args.kwargs["body"] == payload
    assert connection.request.call_args.kwargs["headers"]["Content-Length"] == str(len(payload))
    response.read.assert_called_once_with(gateway_body_boundary.MAX_REPLY + 1)
    connection.close.assert_called_once()


def test_tls_bridge_dials_only_loopback_and_keeps_the_customer_sni(monkeypatch):
    context = gateway_body_boundary.ssl.create_default_context()
    raw = Mock()
    wrapped = Mock()
    dial = Mock(return_value=raw)
    handshake = Mock(return_value=wrapped)
    monkeypatch.setattr(gateway_body_boundary.socket, "create_connection", dial)
    monkeypatch.setattr(context, "wrap_socket", handshake)
    connection = gateway_body_boundary._LoopbackHTTPSConnection(
        "gateway.example.invalid", 443, bridge_port=18443, timeout=4, context=context,
    )
    connection.connect()
    dial.assert_called_once_with(("127.0.0.1", 18443), 4)
    handshake.assert_called_once_with(raw, server_hostname="gateway.example.invalid")
    assert connection.sock is wrapped and connection.host == "gateway.example.invalid"
    assert context.check_hostname

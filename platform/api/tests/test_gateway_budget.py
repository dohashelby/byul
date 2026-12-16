"""No external services: a real loopback Platform and separately configured Gateways."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import threading
import time
from uuid import uuid4

import httpx
import pytest
import uvicorn

from byul_platform.config import Settings
from byul_platform.main import create_app
from byul_platform.operations import load_tokens
from test_auth import make


BASE = "/api/runtime/operations/gateways/"
APPLICATION = {"a": "example-inference-token-a", "b": "example-inference-token-b"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def headers(name):
    return {"Authorization": "Bearer " + ("gateway-example-" + name) * 2}


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[3] / "runtime"
    monkeypatch.syspath_prepend(str(root / "src"))
    monkeypatch.syspath_prepend(str(root / "tests"))
    tokens = []
    for server, role in (("a", "gateway"), ("b", "gateway"), ("other", "agent")):
        secret = headers(server)["Authorization"][7:]
        tokens.append({"role": role, "id": "credential-" + server, "server": server, "sha256": digest(secret.encode())})
        key = tmp_path / server
        key.write_text(secret)
        key.chmod(0o600)
    path = tmp_path / "auth.json"
    document = {
        "schema_version": "runtime-auth/1.0", "auth_ref": "remote-v1",
        "route_roles": {"POST /v1/chat/completions": ["inference"], "GET /api/*": ["reader"]},
        "principals": [
            {"principal_id": name, "token_sha256": digest(token.encode()), "roles": ["inference"],
             "group_id": "shared", "shared_rate_limit": {
                 "requests_per_minute": 1, "burst": 10, "max_concurrent": 1, "tokens_per_minute": 1, "token_burst": 18}}
            for name, token in APPLICATION.items()
        ],
    }
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    return dict(operation_tokens=load_tokens(json.dumps(tokens)), runtime_auth_file=path)


def test_bound_credentials_no_secret_export_or_other_operations(tmp_path, deployment):
    with make(tmp_path, **deployment) as client:
        url = BASE + "a/snapshot"
        assert client.get(url).status_code == 401
        for name in ("b", "other"):
            assert client.get(url, headers=headers(name)).status_code == 403
        assert client.get("/api/runtime/operations", headers=headers("a")).status_code == 403
        a = client.get(url, headers=headers("a"))
        b = client.get(BASE + "b/snapshot", headers=headers("b"))
        assert a.status_code == b.status_code == 200
        assert "no-store" in a.headers["cache-control"] and a.content != b.content
        for secret in (*APPLICATION.values(), headers("a")["Authorization"][7:]):
            assert secret not in a.text and digest(secret.encode()) not in a.text
        deployment["runtime_auth_file"].chmod(0o644)
        assert client.get(url, headers=headers("a")).status_code == 503


def test_retries_expiry_and_generation_conflict(tmp_path, deployment, monkeypatch):
    with make(tmp_path, **deployment) as client:
        version = digest(client.get(BASE + "a/snapshot", headers=headers("a")).content)
        base = dict(ticket=uuid4().hex, version=version, principal="a", amount=0, lifetime=20, operation="reserve")

        def change(name="a", **kwargs):
            return client.post(BASE + name + "/admission", headers=headers(name), json={**base, **kwargs})

        assert change().json()["accepted"] and change().json()["accepted"]
        assert change(principal="b").status_code == 409
        b = digest(client.get(BASE + "b/snapshot", headers=headers("b")).content)
        assert change("b", version=b, principal="b").status_code == 409
        assert change("b", version=b, principal="b", ticket=uuid4().hex).json()["reason"] == "group_max_concurrent"
        assert change(operation="tokens", amount=15).json()["accepted"]
        assert change(operation="tokens", amount=15).json()["accepted"]
        assert change(operation="tokens", amount=14).status_code == 409
        assert change(operation="cancel").status_code == 409
        assert change(operation="refund", amount=16).status_code == 409
        assert change(operation="refund", amount=4).json()["accepted"]
        assert change(operation="refund", amount=4).json()["accepted"]
        assert change(operation="release").json()["accepted"]

        assert change(operation="release").json()["accepted"]
        assert change().status_code == 409
        base["ticket"] = uuid4().hex
        assert change().json()["accepted"]
        assert change(operation="tokens", amount=8).json()["reason"] == "group_token_budget"
        from byul_platform.routes import gateway_budget
        from types import SimpleNamespace
        later = time.monotonic_ns() + 21_000_000_000
        monkeypatch.setattr(gateway_budget, "time", SimpleNamespace(monotonic_ns=lambda: later))
        assert change().status_code == 409
        base["ticket"] = uuid4().hex
        assert change().json()["accepted"]
        path = deployment["runtime_auth_file"]
        path.write_text(path.read_text().replace("remote-v1", "remote-v2"))
        assert change(operation="tokens", amount=1).status_code == 409
        assert change(operation="release").json()["accepted"]
        database = path.parent / ".auth.json.access/gateway-budgets/admission.sqlite3"
        database.rename(database.with_suffix(".old"))
        assert change(operation="release").status_code == 503


def test_stream_refresh_is_shared_and_expiry_never_waits(deployment, monkeypatch):
    from serving_runtime.gateway import remote_budget as remote
    entered, unblock = threading.Event(), threading.Event()
    clock = [0.]
    monkeypatch.setattr(remote, "monotonic", lambda: clock[0])

    class Client:
        calls = 0

        def derive_key(self, domain):
            return b"example"

        def request(self, *args, **kwargs):
            self.calls += 1
            if self.calls > 1:
                entered.set()
                assert unblock.wait(3)
            return deployment["runtime_auth_file"].read_bytes()

    client = Client()
    reader = remote.RemoteBudget(client, "a", 2.1, 1)
    assert reader.lifetime == 14
    assert reader.current().state == "ok"
    clock[0] = .16
    try:
        with ThreadPoolExecutor(8) as pool:
            assert set(pool.map(lambda _: reader.stream_state().state, range(200))) == {"ok"}
        assert entered.wait(1) and client.calls == 2
        clock[0] = .51
        start = time.monotonic()
        assert reader.stream_state().state == "error"
        assert time.monotonic() - start < .1
    finally:
        unblock.set()
    assert reader._refresh.acquire(timeout=1)
    reader._refresh.release()


def test_tls_gateways_share_limits_and_fail_closed_on_outage(tmp_path, deployment, monkeypatch):
    from serving_runtime.gateway.app import GatewayApp
    from serving_runtime.gateway.remote_budget import RemoteBudget
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.devtools.mock_engine import MockEngine
    from serving_runtime.policy.policy import load_policy
    from test_mvp_auth import chat, policy_document

    cert, key = tmp_path / "cert.pem", tmp_path / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(policy_document()))
    api = create_app(Settings(platform_data_dir=tmp_path / "platform", login_enabled=True, **deployment))
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(api, log_level="error", ssl_keyfile=str(key), ssl_certfile=str(cert)))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        stack.callback(worker.join, 5)
        stack.callback(setattr, server, "should_exit", True)
        deadline = time.monotonic() + 6
        while not server.started:
            assert time.monotonic() < deadline
            time.sleep(.02)
        engine = MockEngine(port=0, receipts_path=tmp_path / "receipts.jsonl").start()
        stack.callback(engine.stop)
        address = "https://127.0.0.1:" + str(listener.getsockname()[1])
        monkeypatch.setenv("BYUL_GATEWAY_PLATFORM_URL", address)
        endpoints = {}
        for name in APPLICATION:
            monkeypatch.setenv("BYUL_GATEWAY_SERVER_ID", name)
            monkeypatch.setenv("BYUL_GATEWAY_TOKEN_FILE", str(tmp_path / name))
            cfg = MVPConfig(gateway_port=0, engine_port=0, data_dir=str(tmp_path / ("records-" + name)),
                            policy_path=str(policy), auth_config_path=str(deployment["runtime_auth_file"]))
            if name == "a":
                assert RemoteBudget.configured(cfg, 2).current().state == "error"
                monkeypatch.setenv("BYUL_GATEWAY_PLATFORM_CA", str(cert))
            gateway = GatewayApp(cfg, load_policy(policy), engine.address).start()
            stack.callback(gateway.stop)
            endpoints[name] = "http://%s:%s/v1/chat/completions" % gateway.address

        def send(name):
            return httpx.post(endpoints[name], content=chat(), headers={
                "Content-Type": "application/json", "Authorization": "Bearer " + APPLICATION[name]}, timeout=8)

        with ThreadPoolExecutor(2) as pool:
            assert sorted(response.status_code for response in pool.map(send, APPLICATION)) == [200, 429]
        assert len(engine.receipts) == 1
        path = deployment["runtime_auth_file"]
        document = json.loads(path.read_bytes())
        for row in document["principals"]:
            row["group_id"] = "second"
        path.write_text(json.dumps(document))
        time.sleep(.2)
        engine.stall_after_events = 1
        stack.callback(engine.release_stalled_streams)
        with httpx.stream("POST", endpoints["a"], json=dict(json.loads(chat()), stream=True),
                          headers={"Authorization": "Bearer " + APPLICATION["a"]}, timeout=4) as response:
            assert response.status_code == 200
            lines = response.iter_lines()
            assert next(lines).startswith("data: {")
            for row in document["principals"]:
                row["disabled"] = True
            start = time.monotonic()
            path.write_text(json.dumps(document))
            assert "[DONE]" not in "".join(lines)
            assert time.monotonic() - start < 1.5
        time.sleep(.2)
        path.write_text(json.dumps(document))
        assert [send(name).status_code for name in APPLICATION] == [401, 401]
        server.should_exit = True
        worker.join(5)
        assert not worker.is_alive()
        time.sleep(.2)
        for row in document["principals"]:
            row["disabled"] = False
        path.write_text(json.dumps(document))
        assert [send(name).status_code for name in APPLICATION] == [503, 503]
        assert len(engine.receipts) == 2

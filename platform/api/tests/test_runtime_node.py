import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
import time
from urllib.request import urlopen

import pytest

from test_auth import make
from test_policy_write_roles import session_headers

BASE = "/api/runtime/node"
RUNTIME = Path(__file__).resolve().parents[3] / "runtime"


def test_backend_and_backup_integrity(tmp_path):
    path = tmp_path / "node.toml"
    raw = b'# preserve\nbackend = "mock"\nmax_connections = 87 # hello\n[observation_feeds]\nhubble = "private-path"\n'
    path.write_bytes(raw)
    with make(tmp_path, node_config_file=path) as client:
        headers, _ = session_headers(client, "admin")
        response = client.get(BASE)
        assert response.status_code == 200, response.text
        assert "private-path" not in response.text
        initial = response.json()
        revision = initial["revision"]
        body = dict(revision=revision, settings=initial["settings"])
        assert client.put(BASE, json=body).status_code == 403
        backup = client.post(BASE + "/backup", headers=headers, json=dict(revision=revision)).json()
        assert backup["backups"] == [revision]
        for fields in [dict(backend="vllm"), dict(gateway_port=9000), dict(collector_interval_s=20),
                       dict(engine_port=8080), dict(max_connections=0), dict(auth_config_path="/tmp/x")]:
            invalid = dict(body, settings=body["settings"] | fields)
            assert client.put(BASE, json=invalid, headers=headers).status_code in (409, 422)
            assert path.read_bytes() == raw
        body["settings"].update(max_connections=101)
        response = client.put(BASE, json=body, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["settings"]["max_connections"] == 101
        assert "private-path" in path.read_text() and "# hello" in path.read_text()
        assert client.put(BASE, json=body, headers=headers).status_code == 409
        saved = path.read_bytes()
        restore = dict(revision=response.json()["revision"], backup=revision)
        assert client.post(BASE + "/restore", json=restore, headers=headers).status_code == 200
        assert path.read_bytes() == raw
        path.write_bytes(saved)
        (tmp_path / ".node.toml.backups" / revision).write_bytes(b"changed")
        assert client.post(BASE + "/restore", json=restore, headers=headers).status_code == 409
        assert path.read_bytes() == saved
        request = dict(revision=restore["revision"], confirmation="GATEWAY_RESTART")
        assert client.post(BASE + "/restart", json=request, headers=headers).status_code == 409


@pytest.mark.parametrize("role", ["admin", "viewer", "runtime_operator"])
def test_explicit_node_connection(tmp_path, role):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, role)
        result = client.get(BASE)
        if role == "admin":
            assert result.json()["status"] == "not_configured"
        else:
            assert result.status_code == 403
        for action in ("backup", "restore", "restart"):
            payload = dict(revision="a" * 64)
            if action == "restart":
                payload["confirmation"] = "GATEWAY_RESTART"
            if action == "restore":
                payload["backup"] = "b" * 64
            assert client.post(BASE + "/" + action, json=payload, headers=headers).status_code == (
                409 if role == "admin" else 403)


def test_admin_restart_changes_real_loopback_gateway(tmp_path):
    with socket.socket() as one, socket.socket() as two:
        one.bind(("127.0.0.1", 0))
        two.bind(("127.0.0.1", 0))
        gateway, engine = one.getsockname()[1], two.getsockname()[1]
    url = f"http://127.0.0.1:{gateway}"
    path = tmp_path / "node.toml"
    path.write_text(f'gateway_port = {gateway}\nengine_port = {engine}\nbackend = "mock"\n')
    hook = tmp_path / "restart"
    hook.write_text('#!/bin/sh\nset -e\ntest -f "$BYUL_NODE_CONFIG_FILE"\ntouch requested\n'
                    'while ! test -f ready; do sleep 0.1; done\n')
    hook.chmod(0o700)
    processes = []

    def start():
        process = subprocess.Popen(
            [sys.executable, "-B", "-m", "serving_runtime", "mvp", "--config", str(path),
             "--data-dir", str(tmp_path / "data-gateway")], cwd=RUNTIME, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": str(RUNTIME / "src")},
        )
        processes.append(process)
        for _ in range(100):
            if process.poll() is not None:
                pytest.fail(process.stderr.read())
            try:
                with urlopen(url + "/api/status", timeout=1) as response:
                    return json.load(response)
            except OSError:
                time.sleep(0.1)
        pytest.fail("Gateway did not start")

    def stop():
        if processes and processes[-1].poll() is None:
            processes[-1].terminate()
            try:
                processes[-1].wait(timeout=4)
            except subprocess.TimeoutExpired:
                processes[-1].kill()
                processes[-1].wait(timeout=4)

    def supervise():
        try:
            for _ in range(100):
                if (tmp_path / "requested").exists():
                    stop()
                    start()
                    return
                time.sleep(0.1)
        finally:
            (tmp_path / "ready").touch()

    try:
        assert start()["node_settings"]["max_connections"] == 64
        with make(tmp_path, node_config_file=path, node_restart_hook=hook, runtime_base_url=url) as client:
            headers, _ = session_headers(client, "admin")
            before = client.get(BASE).json()
            assert before["status"] == "applied" and before["restart_available"]
            updated = before["settings"] | dict(max_connections=73, collector_interval_s=7, asset_interval_s=64)
            saved = client.put(BASE, headers=headers, json=dict(revision=before["revision"], settings=updated)).json()
            assert saved["status"] == "pending" and saved["current"]["max_connections"] == 64
            thread = Thread(target=supervise)
            thread.start()
            restarted = client.post(BASE + "/restart", headers=headers,
                                    json=dict(revision=saved["revision"], confirmation="GATEWAY_RESTART"))
            thread.join()
            assert restarted.status_code == 200, restarted.text
            assert restarted.json()["status"] == "applied"
            assert restarted.json()["current"] == updated
    finally:
        stop()


def test_external_backend_timeouts_cannot_be_overwritten_from_node_editor(tmp_path):
    path = tmp_path / "node.toml"
    backend = RUNTIME / "examples/mvp/backend-vllm.example.json"
    path.write_text(f'backend = "vllm"\nbackend_config_path = "{backend}"\nrequest_deadline_s = 11\n')
    with make(tmp_path, node_config_file=path) as client:
        headers, _ = session_headers(client, "admin")
        initial = client.get(BASE).json()
        settings = initial["settings"]
        assert settings["engine_port"] == 8000
        assert settings["request_deadline_s"] == 300
        assert "request_deadline_s" in settings["backend_overrides"]
        for changes in (dict(request_deadline_s=17), dict(backend_overrides=[]), dict(fair_queue_wait_s=61)):
            body = dict(revision=initial["revision"], settings=settings | changes)
            assert client.put(BASE, json=body, headers=headers).status_code in (409, 422)
        updated = dict(revision=initial["revision"], settings=settings | {"fair_queue_wait_s": 0.0})
        assert client.put(BASE, json=updated, headers=headers).status_code == 200
        assert "request_deadline_s = 11" in path.read_text()

def test_snapshot_timing_rejects_stale_updates_but_allows_repair(tmp_path):
    path = tmp_path / "node.toml"
    raw = b'target_pod_snapshot = "/mnt/target-pods.json"\ncollector_interval_s = 5\ncollector_stale_after_s = 8\n'
    path.write_bytes(raw)
    with make(tmp_path, node_config_file=path) as client:
        headers, _ = session_headers(client, "admin")
        current = client.get(BASE).json()
        body = dict(revision=current["revision"], settings=current["settings"])
        body["settings"]["collector_stale_after_s"] = 14
        invalid = client.put(BASE, json=body, headers=headers)
        assert invalid.status_code == 422
        assert "Pod" in invalid.json()["detail"]
        assert path.read_bytes() == raw
        body["settings"]["collector_stale_after_s"] = 15
        accepted = client.put(BASE, json=body, headers=headers)
        assert accepted.status_code == 200, accepted.text
        assert client.get(BASE).json()["settings"]["collector_stale_after_s"] == 15

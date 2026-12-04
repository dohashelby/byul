"""E1 routing admission and local HTTP dispatch evidence."""

from __future__ import annotations

from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch
from uuid import UUID

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import token_digest
from serving_runtime.gateway.cache_isolation import (
    CACHE_SALT_KEY_ENV,
    SGLANG_CACHE_ISOLATION_IMAGE,
    SGLANG_CACHE_ISOLATION_VERSION,
)
from serving_runtime.gateway.backend import load_backend_config
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.relay import Relay
from serving_runtime.gateway.response_timeout import DeadlineWatchdog
from serving_runtime.observation.store import JsonlStore
from serving_runtime.policy.policy import load_policy
from serving_runtime.target.pod_routes import pod_generation_sha256, ready_pod_routes, select_pod_route
from serving_runtime.target.target import (
    POD_SNAPSHOT_SCHEMA,
    KubernetesSelector,
    KubernetesTargetCollector,
    TargetPodSnapshotCollector,
    TargetSnapshotInvalidError,
)
from tools.k8s_observation_feed import _reduce_pod
from test_gpu_lab_split_full_overlay import FULL, render, spec, value_of

POLICY = Path(__file__).resolve().parents[1] / "examples/mvp/policy-v1.1-context.json"
NAMESPACE = "engine-test"
SELECTOR = {"app": "serving-engine"}
DIGEST = "sha256:" + "a" * 64


def pod(number, address, **status_overrides):
    return {
        "metadata": {
            "name": f"engine-{number}",
            "namespace": NAMESPACE,
            "labels": SELECTOR.copy(),
            "uid": str(UUID(int=number)),
        },
        "spec": {"nodeName": f"node-{number}"},
        "status": {
            "phase": "Running",
            "podIP": address,
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [
                {
                    "name": "engine",
                    "ready": True,
                    "state": {"running": {}},
                    "imageID": f"registry/engine@{DIGEST}",
                    "containerID": f"containerd://{number:064x}",
                    "restartCount": 0,
                }
            ],
            **status_overrides,
        },
    }


def approved_routes(*items):
    return ready_pod_routes(
        list(items), namespace=NAMESPACE, selector=SELECTOR, container_name="engine", image_digest=DIGEST
    )


def test_only_approved_ready_replicas_are_routed():
    first = pod(1, "10.11.0.2")
    second = pod(2, "10.11.0.3")
    wrong_image = pod(3, "10.11.0.4")
    wrong_image["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "b" * 64
    host_network = pod(4, "10.11.0.5")
    host_network["spec"]["hostNetwork"] = True
    terminating = pod(5, "10.11.0.6")
    terminating["metadata"]["deletionTimestamp"] = "2026-11-25T00:00:00Z"
    other_namespace = pod(6, "10.11.0.7")
    other_namespace["metadata"]["namespace"] = "other"
    unavailable = pod(7, "10.11.0.8", conditions=[{"type": "Ready", "status": "False"}])
    local = pod(8, "127.0.0.1")
    duplicate_first = deepcopy(first)
    duplicate_first["metadata"]["name"] = "duplicate"
    assert [route.pod_name for route in approved_routes(first, duplicate_first, second)] == ["engine-2"]

    routes = approved_routes(first, second, wrong_image, host_network, terminating, other_namespace, unavailable, local)
    assert [(route.pod_name, route.node) for route in routes] == [("engine-1", "node-1"), ("engine-2", "node-2")]
    assert {select_pod_route(routes, str(i)).pod_uid for i in range(32)} == {route.pod_uid for route in routes}
    assert select_pod_route(routes, "same") == select_pod_route(routes, "same")
    assert select_pod_route((), "missing") is None


def test_host_snapshot_keeps_routing_identity_and_rejects_writeable_input(tmp_path):
    selector = KubernetesSelector("unit-cluster", NAMESPACE, tuple(SELECTOR.items()), "engine")
    now = datetime.now(timezone.utc)
    snapshot_path = tmp_path / "target-pods.json"
    snapshot_path.write_text(
        json.dumps(
            {
                "schema": POD_SNAPSHOT_SCHEMA,
                "context": selector.context,
                "namespace": selector.namespace,
                "selector": SELECTOR,
                "collected_at": now.isoformat(),
                "state": "ok",
                "error": None,
                "items": [_reduce_pod(pod(1, "10.11.0.2"), "engine")],
            }
        )
    )
    snapshot_path.chmod(0o640)
    collector = TargetPodSnapshotCollector(
        snapshot_path, selector, stale_after_s=5, route_image_digest=DIGEST, now=lambda: now
    )
    view, origin = collector.collect()
    assert origin == "kubernetes_api"
    assert [(route["address"], route["node"]) for route in view["route_candidates"]] == [("10.11.0.2", "node-1")]

    snapshot_path.chmod(0o660)
    with pytest.raises(TargetSnapshotInvalidError, match="group or world writable"):
        collector.collect()


def wait_until(predicate, message):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(0.01)
    pytest.fail(message)


def final_record(store, request_id):
    return wait_until(
        lambda: next(
            (row for row in store.read_all()[0] if row["request_id"] == request_id and row["phase"] == "final"), None,
        ),
        "final Gateway record was not written",
    )


def post(gateway, stream, token=None):
    body = json.dumps(
        {
            "model": "test-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": stream,
        }
    ).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        f"http://{gateway.address[0]}:{gateway.address[1]}/v1/chat/completions",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            return response.status, response.headers["X-Request-ID"], response.read()
    except HTTPError as error:
        with closing(error):
            return error.code, error.headers["X-Request-ID"], error.read()


@pytest.mark.parametrize(
    ("kind", "qualified", "withdraw_at", "split_full"),
    [
        ("vllm", True, None, False),
        pytest.param("vllm", True, None, True, id="split-full-snapshot"),
        ("sglang", True, None, False),
        ("sglang", False, None, False),
        ("vllm", True, "tokenizer_connected", False),
        ("sglang", True, "tokenizer_counted", False),
    ],
)
def test_e1_uses_the_same_direct_peer_for_tokenization_and_inference(tmp_path, request, kind, qualified, withdraw_at, split_full):
    route_port = 0
    snapshot_path = None
    if split_full:
        args = spec(render(FULL))["containers"][0]["args"]
        assert value_of(args, "--target-pod-snapshot") == ["/srv/serving/observation/target-pods.json"]
        assert value_of(args, "--target-pod-route-port") == ["8000"]
        route_port = int(value_of(args, "--target-pod-route-port")[0])
        snapshot_path = tmp_path / "target-pods.json"
    version = SGLANG_CACHE_ISOLATION_VERSION if kind == "sglang" else "fake-vllm-test-0"
    digest = SGLANG_CACHE_ISOLATION_IMAGE if kind == "sglang" and qualified else DIGEST
    try:
        service = FakeBackend(port=0, version=version, flavor=kind).start()
        request.addfinalizer(service.stop)
        direct = FakeBackend(port=route_port, version=version, flavor=kind).start()
        request.addfinalizer(direct.stop)
    except PermissionError as error:
        pytest.skip(f"local sockets are unavailable: {error}")

    backend_path = tmp_path / "backend.json"
    target_path = tmp_path / "target.json"
    backend_path.write_text(
        json.dumps(
            {
                "schema_version": "runtime-backend/1.0",
                "kind": kind,
                "version_path": "/server_info" if kind == "sglang" else "/version",
                "base_url": service.base_url,
                "model_map": {"test-model": direct.model_id},
            }
        )
    )
    target_path.write_text(
        json.dumps(
            {
                "schema_version": "runtime-target/1.0",
                "target_id": "mock-engine-001",
                "engine": {"kind": kind, "version": direct.version, "image_digest": digest},
                "model": {"id": direct.model_id},
                "kubernetes": {
                    "context": "unit-cluster",
                    "namespace": NAMESPACE,
                    "selector": SELECTOR,
                    "container": "engine",
                },
            }
        )
    )

    admitted = pod(1, "127.0.0.1")
    admitted["status"]["containerStatuses"][0]["imageID"] = f"registry/engine@{digest}"
    candidates = [admitted, pod(2, "10.11.0.7", conditions=[{"type": "Ready", "status": "False"}])]
    real_collect = KubernetesTargetCollector.collect

    def collect(collector):
        collector.runner = lambda *args, **kwargs: subprocess.CompletedProcess(
            [], 0, json.dumps({"items": candidates}), ""
        )
        return real_collect(collector)

    auth_path = tmp_path / "auth.json"
    tokens = ["cache-test-token-principal-a", "cache-test-token-principal-b"]
    auth_path.write_text(json.dumps({
        "schema_version": "runtime-auth/1.0",
        "auth_ref": "cache-test",
        "route_roles": {"POST /v1/chat/completions": ["inference"]},
        "principals": [
            {"principal_id": f"principal-{i}", "roles": ["inference"], "token_sha256": token_digest(token)}
            for i, token in enumerate(tokens)
        ],
    }))
    policy_path = tmp_path / "policy.json"
    policy = json.loads(POLICY.read_text())
    policy.update(schema_version="runtime-mvp/1.2", cache_isolation="per_principal")
    policy_path.write_text(json.dumps(policy))
    config = MVPConfig(
        gateway_port=0,
        backend=kind,
        backend_config_path=str(backend_path),
        policy_path=str(policy_path),
        auth_config_path=str(auth_path),
        data_dir=str(tmp_path / "data"),
        target_path=str(target_path),
        target_pod_status=not split_full,
        target_pod_snapshot=str(snapshot_path) if snapshot_path else None,
        target_pod_route_port=direct.address[1],
        collector_interval_s=0.05,
        collector_stale_after_s=2,
    )
    # The Pod IP allowlist remains unchanged in production. Only this
    # loopback fixture can exercise the real TCP peer verification locally.
    with (
        patch("serving_runtime.target.pod_routes._pod_address", side_effect=lambda raw: raw),
        patch.object(KubernetesTargetCollector, "collect", collect),
        patch.dict(os.environ, {CACHE_SALT_KEY_ENV: "local-test-salt-key-material-over-32-bytes"}),
        GatewayApp(
            config, load_policy(policy_path), backend_config=load_backend_config(backend_path),
        ) as gateway,
    ):
        if snapshot_path:
            next_path = snapshot_path.with_suffix(".next")
            next_path.write_text(json.dumps({
                "schema": POD_SNAPSHOT_SCHEMA,
                "context": "unit-cluster",
                "namespace": NAMESPACE,
                "selector": SELECTOR,
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "state": "ok",
                "error": None,
                "items": [_reduce_pod(item, "engine") for item in candidates],
            }))
            next_path.chmod(0o640)
            next_path.replace(snapshot_path)
        wait_until(lambda: gateway.target_status()["gateway_hold"] is None, "direct Pod never became ready")
        store = JsonlStore(tmp_path / "data" / "gateway_records.jsonl")
        if not qualified:
            status, _, body = post(gateway, False, tokens[0])
            assert (status, json.loads(body)["error"]["code"]) == (503, "CACHE_ISOLATION_UNAVAILABLE")
            assert service.request_count == direct.request_count == 0
            return
        if withdraw_at is not None:
            original_connect = DeadlineWatchdog.connect
            original_count = EngineClient.count_input_tokens

            def withdraw():
                admitted["status"]["conditions"][0]["status"] = "False"
                wait_until(
                    lambda: gateway.target_status()["gateway_hold"] is not None,
                    "the collector did not withdraw the Pod before resuming the request",
                )

            def connect(watchdog):
                original_connect(watchdog)
                if watchdog.connection.port == direct.address[1] and withdraw_at == "tokenizer_connected":
                    withdraw()

            def count(client, *args, **kwargs):
                result = original_count(client, *args, **kwargs)
                if withdraw_at == "tokenizer_counted":
                    withdraw()
                return result

            with patch.object(DeadlineWatchdog, "connect", connect), patch.object(EngineClient, "count_input_tokens", count):
                status, request_id, body = post(gateway, False, tokens[0])
            record = final_record(store, request_id)
            expected = "CONTEXT_CHECK_UNAVAILABLE" if withdraw_at == "tokenizer_connected" else "TARGET_UNAVAILABLE"
            assert (status, json.loads(body)["error"]["code"]) == (503, expected)
            assert record["delivery"]["attempted"] is False
            assert record["delivery"].get("backend_pod") is None
            assert direct.tokenize_calls == int(withdraw_at == "tokenizer_counted")
            assert direct.request_count == service.request_count == service.tokenize_calls == 0
            assert gateway.status()["concurrency"]["in_flight"] == 0
            return
        for stream, token in ((False, tokens[0]), (True, tokens[0]), (False, tokens[1])):
            status, request_id, body = post(gateway, stream, token)
            assert status == 200, body
            record = final_record(store, request_id)
            assert record["delivery"]["backend_pod"] == {
                "namespace": NAMESPACE,
                "pod_name": "engine-1",
                "pod_uid": str(UUID(int=1)),
                "node": "node-1",
                "source": "direct_pod",
            }
            assert record["delivery"]["backend_generation_sha256"] == pod_generation_sha256(
                str(UUID(int=1)), f"containerd://{1:064x}", digest, 0,
            )
        assert service.request_count == service.tokenize_calls == 0
        assert direct.request_count == direct.tokenize_calls == 3
        salts = [item["extra_values"]["cache_salt"] for item in direct.requests]
        assert salts[0] == salts[1] != salts[2]
        assert all(salt not in json.dumps(store.read_all()[0]) for salt in salts)
        assert gateway.status()["cache_isolation"] == {
            "mode": "per_principal", "ready": True, "unavailable_reason_code": None,
        }

        relay_fault_streams = (False, True)
        for stream in relay_fault_streams:
            with patch.object(Relay, "_read_upstream_headers", side_effect=RemoteDisconnected):
                status, failed_id, result = post(gateway, stream, tokens[0])
            assert (status, json.loads(result)["error"]["code"]) == (502, "ENGINE_UNREACHABLE")
            failed = final_record(store, failed_id)
            assert failed["delivery"]["attempted"] is True
            assert failed["delivery"]["response"] == "failed"
            assert failed["delivery"]["backend_pod"]["pod_uid"] == str(UUID(int=1))
            assert failed["delivery"]["backend_generation_sha256"] == pod_generation_sha256(
                str(UUID(int=1)), f"containerd://{1:064x}", digest, 0,
            )

        for stream, failure, expected_error, endpoint, http_status in (
            (False, "tokenize_failure", "TokenizeHTTPError", "/tokenize", 503),
            (True, "tokenize_response_body", "ValueError", None, None),
        ):
            before = [event for event in direct.arrivals if event["method"] == "POST"]
            fault = True if failure == "tokenize_failure" else b'{"count": null}'
            with patch.object(direct, failure, fault), patch.object(direct, "tokenize_failure_status", 503):
                status, failed_id, result = post(gateway, stream, tokens[0])
            assert (status, json.loads(result)["error"]["code"]) == (503, "CONTEXT_CHECK_UNAVAILABLE")
            failed = final_record(store, failed_id)
            assert failed["decision"]["source"] == "gateway"
            assert failed["delivery"]["attempted"] is False and failed["delivery"].get("backend_pod") is None
            assert failed["request"]["context"] == {
                "limit": policy["max_context_tokens"], "input_tokens": None, "result": "unavailable",
                "error": expected_error, "endpoint": endpoint, "http_status": http_status,
            }
            assert [event for event in direct.arrivals if event["method"] == "POST"] == before + [
                {"method": "POST", "path": "/tokenize"},
            ]
            assert not [event for event in service.arrivals if event["method"] == "POST"]
            assert gateway.status()["concurrency"]["in_flight"] == 0
        status, recovery_id, _ = post(gateway, False, tokens[1])
        assert status == 200
        assert final_record(store, recovery_id)["delivery"]["backend_pod"]["pod_uid"] == str(UUID(int=1))

        if split_full:
            # The collector has a previously verified route, then its host
            # snapshot stops advancing. Exercise admission and actual dispatch.
            original_get = gateway._collectors.get
            original_status = gateway.collectors_status
            previous = deepcopy(original_get("target_pods"))
            confirmed_at = (datetime.now(timezone.utc) - timedelta(seconds=16)).isoformat()
            previous["last_value"]["collected_at"] = confirmed_at
            previous.update(state="error", last_error_kind="OSError")

            def scoped_status():
                document = original_status()
                return {**document, "collectors": [
                    previous if item["source"] == "target_pods" else item
                    for item in document["collectors"]
                ]}

            with (
                patch.object(
                    gateway._collectors, "get",
                    side_effect=lambda name: previous if name == "target_pods" else original_get(name),
                ),
                patch.object(gateway, "collectors_status", side_effect=scoped_status),
            ):
                before = direct.request_count
                status, stale_id, body = post(gateway, False, tokens[0])
                assert status == 200, body
                stale_record = final_record(store, stale_id)
                assert direct.request_count == before + 1
                assert stale_record["target_snapshot_stale"] is True
                assert stale_record["target_snapshot_last_confirmed_at"] == confirmed_at
                assert stale_record["delivery"]["backend_pod"]["source"] == "direct_pod"

                previous["last_value"]["collected_at"] = (datetime.now(timezone.utc) - timedelta(seconds=601)).isoformat()
                before = direct.request_count
                status, _, body = post(gateway, False, tokens[0])
                assert (status, json.loads(body)["error"]["code"]) == (503, "TARGET_UNAVAILABLE")
                assert direct.request_count == before

                previous["last_value"] = None
                status, _, body = post(gateway, False, tokens[0])
                assert (status, json.loads(body)["error"]["code"]) == (503, "TARGET_UNAVAILABLE")

                previous["last_value"] = {**deepcopy(original_get("target_pods")["last_value"]), "route_candidates": []}
                previous.update(state="ok", last_error_kind=None)
                status, _, body = post(gateway, False, tokens[0])
                assert (status, json.loads(body)["error"]["code"]) == (503, "TARGET_UNAVAILABLE")

        if split_full:
            for field, bad in (("version", "unapproved-version"), ("model_id", "unapproved-model")):
                original = getattr(direct, field)
                setattr(direct, field, bad)
                next_path = snapshot_path.with_suffix(".next")
                next_path.write_text(json.dumps({
                    "schema": POD_SNAPSHOT_SCHEMA, "context": "unit-cluster", "namespace": NAMESPACE,
                    "selector": SELECTOR, "collected_at": datetime.now(timezone.utc).isoformat(),
                    "state": "ok", "error": None,
                    "items": [_reduce_pod(item, "engine") for item in candidates],
                }))
                next_path.chmod(0o640)
                next_path.replace(snapshot_path)
                wait_until(
                    lambda: gateway._collectors.get("target_pods")["last_value"].get("route_candidates") == [],
                    f"{field} mismatch did not withdraw the verified route",
                )
                status, _, body = post(gateway, False, tokens[0])
                assert (status, json.loads(body)["error"]["code"]) == (503, "TARGET_UNAVAILABLE")
                setattr(direct, field, original)
                wait_until(
                    lambda: bool(gateway._collectors.get("target_pods")["last_value"].get("route_candidates")),
                    f"{field} recovery did not restore the route",
                )

        admitted["status"]["conditions"][0]["status"] = "False"
        if split_full:
            # A new confirmed snapshot withdraws the route immediately;
            # elapsed time on the old snapshot alone now uses the grace.
            next_path = snapshot_path.with_suffix(".next")
            next_path.write_text(json.dumps({
                "schema": POD_SNAPSHOT_SCHEMA, "context": "unit-cluster", "namespace": NAMESPACE,
                "selector": SELECTOR, "collected_at": datetime.now(timezone.utc).isoformat(),
                "state": "ok", "error": None,
                "items": [_reduce_pod(item, "engine") for item in candidates],
            }))
            next_path.chmod(0o640)
            next_path.replace(snapshot_path)
        wait_until(
            lambda: gateway.target_status()["gateway_hold"] is not None,
            "request routing did not react to withdrawal of Ready",
        )
        status, _, body = post(gateway, False, tokens[0])
        assert (status, json.loads(body)["error"]["code"]) == (503, "TARGET_UNAVAILABLE")
        assert service.request_count == 0
        assert direct.request_count == len(salts) + len(relay_fault_streams) + 1 + int(split_full)

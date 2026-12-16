"""S3A strict backend config, external relay, collection, and evidence tests."""

from __future__ import annotations

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.backend import (
    BackendConfig,
    is_valid_credential_value,
    load_backend_config,
    parse_prometheus_metrics,
)
from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.policy.policy import load_policy
from serving_runtime.gateway.relay import engine_rejection, retry_after_seconds
from serving_runtime.observation.store import JsonlStore
from serving_runtime.gateway.validator import Decision


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"
DOC = "https://docs.vllm.ai/en/latest/usage/metrics/"


def backend_document(base_url: str, **updates: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": "runtime-backend/1.0",
        "kind": "vllm",
        "base_url": base_url,
        "model_map": {"test-model": "backend-test-model"},
        "health_path": "/health",
        "models_path": "/v1/models",
        "version_path": "/version",
        "metrics_url": base_url.removesuffix("/prefix") + "/metrics",
        "timeouts": {
            "relay_timeout_s": 0.2,
            "stream_idle_timeout_s": 0.3,
            "request_deadline_s": 2,
        },
        "metrics_map": {
            "requests.running": {
                "metric": "vllm:num_requests_running",
                "type": "gauge",
                "unit": "requests",
                "source_doc": DOC,
                "verified": False,
            },
            "missing.metric": {
                "metric": "vllm:not_in_fake_response",
                "type": "gauge",
                "unit": "items",
                "source_doc": DOC,
                "verified": False,
            },
        },
    }
    document.update(updates)
    return document


def chat_body(**updates: object) -> bytes:
    document: dict[str, object] = {
        "model": "test-model",
        "messages": [{"role": "user", "content": "hello"}],
        "max_tokens": 64,
    }
    document.update(updates)
    return json.dumps(document).encode("utf-8")


class EngineRejectionDecisionTests(unittest.TestCase):
    def test_4xx_classification_status_origin_and_message_sanitizing(self) -> None:
        allowed = Decision(
            "ALLOWED",
            200,
            "REQUEST_ALLOWED",
            None,
            "request allowed",
            "test-model",
            8,
        )
        cases = {
            400: (400, "ENGINE_REJECTED", "ENGINE_REJECTED_REQUEST"),
            404: (404, "ENGINE_REJECTED", "ENGINE_REJECTED_REQUEST"),
            413: (413, "ENGINE_REJECTED", "ENGINE_REJECTED_REQUEST"),
            422: (422, "ENGINE_REJECTED", "ENGINE_REJECTED_REQUEST"),
            401: (502, "ERROR", "ENGINE_AUTHORIZATION_FAILED"),
            403: (502, "ERROR", "ENGINE_AUTHORIZATION_FAILED"),
            429: (429, "ENGINE_REJECTED", "ENGINE_CAPACITY_REJECTED"),
        }
        body = json.dumps({"error": {"message": "bad\u0000value " + "x" * 400}}).encode()
        for status, (client_status, result, code) in cases.items():
            with self.subTest(status=status):
                rejected = engine_rejection(status, body, allowed, truncated=False)
                self.assertEqual(rejected.http_status, client_status)
                self.assertEqual(rejected.reason_code, code)
                self.assertEqual(rejected.result, result)
                self.assertEqual(rejected.source, "engine")
                self.assertEqual(rejected.engine_http_status, status)
                self.assertNotIn("\x00", rejected.message)
                self.assertLessEqual(len(rejected.message), 320)
                if status in {401, 403}:
                    self.assertEqual(rejected.message, "engine authorization failed")
                    self.assertNotIn("bad value", rejected.message)

        truncated = engine_rejection(400, body, allowed, truncated=True)
        self.assertNotIn("bad value", truncated.message)
        self.assertEqual(retry_after_seconds(" 003 "), "3")
        for invalid in (None, "", "-1", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT", "1" * 11):
            with self.subTest(retry_after=invalid):
                self.assertIsNone(retry_after_seconds(invalid))


class BackendConfigTests(unittest.TestCase):
    def write(self, directory: Path, document: object, name: str = "backend.json") -> Path:
        path = directory / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_context_headroom_validation_and_capacity_states(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for value in (-1, True, 1.5, "64", None):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    load_backend_config(
                        self.write(directory, backend_document("http://example.invalid", context_headroom_tokens=value))
                    )
            backend = load_backend_config(
                self.write(directory, backend_document("http://example.invalid", context_headroom_tokens=64))
            )
            self.assertEqual(backend.context_headroom_tokens, 64)
            self.assertEqual(
                load_backend_config(
                    self.write(directory, backend_document("http://example.invalid"))
                ).context_headroom_tokens,
                0,
            )
            policy = SimpleNamespace(max_context_tokens=2048)
            for observed, expected in ((2112, "ok"), (2048, "insufficient"), ("unknown", "unknown")):
                with self.subTest(observed=observed):
                    collectors = {
                        "collectors": [
                            {"source": "engine_info", "state": "ok", "last_value": {"option.max_model_len": observed}}
                        ]
                    }
                    result = GatewayApp._engine_context_capacity(policy, backend, collectors)
                    self.assertEqual(result["state"], expected)
                    self.assertEqual(
                        result["reason_code"],
                        "ENGINE_CONTEXT_CAPACITY_INSUFFICIENT" if expected == "insufficient" else None,
                    )

    def test_strict_config_prefix_timeouts_and_metric_parser(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = self.write(
                directory,
                backend_document("https://example.invalid:8443/prefix"),
            )
            config = load_backend_config(path, environ={})
            self.assertEqual(config.kind, "vllm")
            self.assertEqual(config.target.path("/v1/chat/completions"), "/prefix/v1/chat/completions")
            self.assertEqual(config.timeouts["relay_timeout_s"], 0.2)
            self.assertEqual(config.credential_status, "configured")
            parsed = parse_prometheus_metrics(b"vllm:num_requests_running 2\nunrelated 9\n", config.metrics_map)
            self.assertEqual(parsed["requests.running"]["state"], "ok")
            self.assertEqual(parsed["requests.running"]["samples"][0]["value"], 2.0)
            self.assertEqual(parsed["missing.metric"]["state"], "unsupported_or_absent")

    def test_status_timeout_is_independent_of_relay_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            document = backend_document("http://example.invalid")
            document["timeouts"]["status_timeout_s"] = 5
            config = load_backend_config(self.write(Path(temporary), document), environ={})
            self.assertEqual(config.timeouts["status_timeout_s"], 5)
            self.assertEqual(config.timeouts["relay_timeout_s"], 0.2)
            document["timeouts"]["status_timeout_s"] = 0
            with self.assertRaises(ValueError):
                load_backend_config(self.write(Path(temporary), document), environ={})

    def test_unknown_duplicate_and_invalid_security_options_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            cases = [
                backend_document("ftp://example.invalid"),
                backend_document("http://user:pass@example.invalid"),
                backend_document("http://example.invalid", tls_verify=False),
                backend_document(
                    "http://example.invalid",
                    credential={"env": "TOKEN", "file": "token"},
                ),
                backend_document(
                    "http://example.invalid",
                    metrics_map={
                        "x": {
                            "metric": "valid_name",
                            "type": "gauge",
                            "unit": "x",
                            "source_doc": DOC,
                            "verified": True,
                        }
                    },
                ),
            ]
            for index, document in enumerate(cases):
                with self.subTest(index=index), self.assertRaises(ValueError):
                    load_backend_config(self.write(directory, document, f"bad-{index}.json"))
            duplicate = directory / "duplicate.json"
            duplicate.write_text(
                '{"schema_version":"runtime-backend/1.0","kind":"vllm",'
                '"base_url":"http://one","base_url":"http://two","model_map":{}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_backend_config(duplicate)

    def test_credentials_are_read_once_and_permission_state_is_safe(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            env_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"env": "BACKEND_TOKEN"}),
            )
            missing = load_backend_config(env_path, environ={})
            configured = load_backend_config(env_path, environ={"BACKEND_TOKEN": "secret"})
            self.assertEqual(missing.credential_status, "missing")
            self.assertEqual(configured.credential_status, "configured")
            self.assertNotIn("secret", repr(configured))
            self.assertNotIn("secret", json.dumps(configured.safe_status()))

            credential = directory / "credential"
            credential.write_text("file-secret", encoding="utf-8")
            credential.chmod(0o644)
            file_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"file": "credential"}),
                "file-config.json",
            )
            insecure = load_backend_config(file_path)
            self.assertEqual(insecure.credential_status, "insecure_file")
            credential.write_text("changed-secret", encoding="utf-8")
            self.assertIsNone(insecure.authorization)
            credential.chmod(0o600)
            self.assertEqual(load_backend_config(file_path).authorization, "Bearer changed-secret")

    def test_metrics_credential_is_separate_even_on_the_same_host(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            inference_only = load_backend_config(
                self.write(
                    directory,
                    backend_document(
                        "http://example.invalid",
                        credential={"env": "INFERENCE_TOKEN"},
                    ),
                ),
                environ={"INFERENCE_TOKEN": "inference-secret"},
            )
            self.assertEqual(
                inference_only.request_headers()["Authorization"],
                "Bearer inference-secret",
            )
            self.assertNotIn("Authorization", inference_only.request_headers(metrics=True))
            self.assertEqual(inference_only.metrics_credential_status, "not_configured")

            separate = load_backend_config(
                self.write(
                    directory,
                    backend_document(
                        "http://example.invalid",
                        credential={"env": "INFERENCE_TOKEN"},
                        metrics_credential={"env": "METRICS_TOKEN"},
                    ),
                    "separate.json",
                ),
                environ={
                    "INFERENCE_TOKEN": "inference-secret",
                    "METRICS_TOKEN": "metrics-secret",
                },
            )
            self.assertEqual(
                separate.request_headers(metrics=True)["Authorization"],
                "Bearer metrics-secret",
            )
            self.assertNotIn("inference-secret", repr(separate))
            self.assertNotIn("metrics-secret", repr(separate))

    def test_engine_client_metrics_request_never_uses_inference_authorization(self) -> None:
        class Response:
            status = 200

            def __init__(self) -> None:
                self._read = False

            @staticmethod
            def getheaders() -> list[tuple[str, str]]:
                return []

            def read1(self, _size: int) -> bytes:
                if self._read:
                    return b""
                self._read = True
                return b"metric 1\n"

        class Connection:
            def __init__(self) -> None:
                self.headers = None

            def request(self, _method, _path, *, body, headers) -> None:
                self.headers = headers

            @staticmethod
            def getresponse() -> Response:
                return Response()

            @staticmethod
            def close() -> None:
                pass

        class Target:
            display_url = "http://same-host.invalid"
            host = "same-host.invalid"
            port = 80

            def __init__(self, connection: Connection) -> None:
                self._connection = connection

            def connection(self, _timeout: float) -> Connection:
                return self._connection

            @staticmethod
            def path(route: str) -> str:
                return route

            def url(self, route: str) -> str:
                return self.display_url + route

        connection = Connection()
        target = Target(connection)
        config = BackendConfig(
            schema_version="runtime-backend/1.0",
            kind="vllm",
            target=target,
            model_map={},
            metrics_target=target,
            metrics_path="/metrics",
            _authorization="Bearer inference-secret",
        )
        EngineClient(config, 1).request("GET", "", metrics=True)
        self.assertNotIn("Authorization", connection.headers)

    def test_credentials_with_header_unsafe_characters_are_invalid_and_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            env_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"env": "BACKEND_TOKEN"}),
            )
            credential = directory / "credential"
            file_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"file": "credential"}),
                "file-invalid.json",
            )
            invalid_values = (
                " leading-space",
                "trailing-space ",
                "internal\nnewline",
                "internal\rreturn",
                "trailing-return\r",
                "two-newlines\n\n",
                "two-crlf\r\n\r\n",
                "has\x00null",
                "non-ascii-한",
            )
            for secret in invalid_values:
                with self.subTest(source="env", secret=repr(secret)):
                    config = load_backend_config(env_path, environ={"BACKEND_TOKEN": secret})
                    self.assertEqual(config.credential_status, "invalid")
                    self.assertIsNone(config.authorization)
                    self.assertNotIn(secret, repr(config))
                    self.assertNotIn(secret, json.dumps(config.safe_status()))
                with self.subTest(source="file", secret=repr(secret)):
                    credential.write_bytes(secret.encode("utf-8"))
                    credential.chmod(0o600)
                    config = load_backend_config(file_path)
                    self.assertEqual(config.credential_status, "invalid")
                    self.assertIsNone(config.authorization)

            self.assertTrue(is_valid_credential_value("visible-ASCII_123"))
            self.assertFalse(is_valid_credential_value("not valid"))

    def test_credentials_allow_one_terminal_lf_or_crlf_for_env_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            env_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"env": "BACKEND_TOKEN"}),
            )
            credential = directory / "credential"
            file_path = self.write(
                directory,
                backend_document("http://example.invalid", credential={"file": "credential"}),
                "file-newline.json",
            )
            for ending in ("\n", "\r\n"):
                with self.subTest(source="env", ending=repr(ending)):
                    config = load_backend_config(env_path, environ={"BACKEND_TOKEN": f"abc123{ending}"})
                    self.assertEqual(config.credential_status, "configured")
                    self.assertEqual(config.authorization, "Bearer abc123")
                with self.subTest(source="file", ending=repr(ending)):
                    credential.write_bytes(f"abc123{ending}".encode("ascii"))
                    credential.chmod(0o600)
                    config = load_backend_config(file_path)
                    self.assertEqual(config.credential_status, "configured")
                    self.assertEqual(config.authorization, "Bearer abc123")

    def test_mvp_config_requires_vllm_config_and_keeps_mock_default(self) -> None:
        self.assertEqual(MVPConfig().backend, "mock")
        with self.assertRaises(ValueError):
            MVPConfig(backend="vllm")
        with self.assertRaises(ValueError):
            MVPConfig(backend="mock", backend_config_path="unused.json")


class ExternalBackendHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        try:
            self.fake = FakeBackend(port=0).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(self.fake.stop)
        self.gateways: list[GatewayApp] = []

    def test_node_settings_report_effective_backend_overrides(self):
        limits = dict(request_deadline_s=21, relay_timeout_s=4, stream_idle_timeout_s=8)
        gateway = self.start_gateway(document=backend_document(self.fake.base_url, timeouts=limits))
        current = gateway.status()["node_settings"]
        self.assertEqual(current["request_deadline_s"], gateway.request_deadline_s)
        self.assertEqual(current["engine_port"], gateway.engine_address[1])
        self.assertEqual(set(current["backend_overrides"]), set(limits))
        for name, value in limits.items():
            self.assertEqual(current[name], value)

    def tearDown(self) -> None:
        for gateway in reversed(self.gateways):
            gateway.stop()

    def _evidence_auth_config(self):
        from serving_runtime.gateway.auth import token_digest
        tokens = {"inference": "backend-fixture-inference", "viewer": "backend-fixture-viewer",
                  "evidence_exporter": "backend-fixture-exporter"}
        path = self.directory / "local-auth.json"
        path.write_text(json.dumps({
            "schema_version": "runtime-auth/1.0", "auth_ref": "backend-fixture",
            "principals": [{"principal_id": role, "roles": [role], "token_sha256": token_digest(token)}
                           for role, token in tokens.items()],
            "route_roles": {"POST /v1/chat/completions": ["inference"], "GET /api/*": ["viewer"],
                            "GET /api/requests/*/evidence": ["evidence_exporter"]},
        }))
        return path

    def _api_request(self, gateway, path):
        headers = {}
        if gateway.config.auth_config_path:
            token = "backend-fixture-exporter" if path.endswith("/evidence") else "backend-fixture-viewer"
            headers["Authorization"] = "Bearer " + token
        return Request(self.url(gateway, path), headers=headers)

    def start_gateway(
        self,
        *,
        document: dict[str, object] | None = None,
        environ: dict[str, str] | None = None,
        data_dir: Path | None = None,
        collector_interval: float = 0.05,
        evidence_auth: bool = False,
    ) -> GatewayApp:
        backend_path = self.directory / f"backend-{len(self.gateways)}.json"
        backend_path.write_text(
            json.dumps(document or backend_document(self.fake.base_url)),
            encoding="utf-8",
        )
        config = MVPConfig(
            gateway_port=0,
            auth_config_path=str(self._evidence_auth_config()) if evidence_auth else None,
            backend="vllm",
            backend_config_path=str(backend_path),
            policy_path=str(POLICY),
            data_dir=str(data_dir or self.directory / "data"),
            collector_interval_s=collector_interval,
            collector_stale_after_s=1,
        )
        backend = load_backend_config(backend_path, environ=environ or {})
        try:
            gateway = GatewayApp(config, load_policy(POLICY), backend_config=backend).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.gateways.append(gateway)
        return gateway

    @staticmethod
    def url(gateway: GatewayApp, path: str) -> str:
        return f"http://{gateway.address[0]}:{gateway.address[1]}{path}"

    def request(
        self,
        gateway: GatewayApp,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        request_headers = {"Content-Type": "application/json"}
        if gateway.config.auth_config_path:
            request_headers["Authorization"] = "Bearer backend-fixture-inference"
        request_headers.update(headers or {})
        request = Request(
            self.url(gateway, "/v1/chat/completions"),
            data=body,
            headers=request_headers,
            method="POST",
        )
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as error:
            with closing(error):
                return error.code, dict(error.headers), error.read()

    def get_json(self, gateway: GatewayApp, path: str) -> dict[str, object]:
        with urlopen(self._api_request(gateway, path), timeout=3) as response:
            result = json.loads(response.read())
        self.assertIsInstance(result, dict)
        return result

    def records(self, data_dir: Path | None = None) -> list[dict[str, object]]:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            pending, invalid = JsonlStore((data_dir or self.directory / "data") / "gateway_records.jsonl").read_all()
            if invalid or (pending and pending[-1].get("phase") == "final"):
                break
            time.sleep(0.005)
        records, corrupt = JsonlStore((data_dir or self.directory / "data") / "gateway_records.jsonl").read_all()
        self.assertEqual(corrupt, [])
        return records

    def final_record(self, request_id: str) -> dict[str, object]:
        stop_at = time.monotonic() + 2
        while True:
            final = [r for r in self.records() if r.get("request_id") == request_id and r.get("phase") == "final"]
            if final:
                return final[-1]
            self.assertLess(time.monotonic(), stop_at, "요청의 final 기록이 저장되지 않았습니다.")
            time.sleep(0.01)

    def wait_collector(self, gateway: GatewayApp, source: str, state: str) -> dict[str, object]:
        stop_at = time.monotonic() + 2
        while time.monotonic() < stop_at:
            payload = self.get_json(gateway, "/api/collectors")
            item = next(
                (entry for entry in payload["collectors"] if entry["source"] == source and entry["state"] == state),
                None,
            )
            if item is not None:
                return item
            time.sleep(0.02)
        self.fail(f"collector {source} did not reach {state}")

    def test_general_relay_maps_model_and_uses_external_evidence_text(self) -> None:
        gateway = self.start_gateway()
        status, headers, body = self.request(gateway, chat_body())
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["model"], "backend-test-model")
        self.assertEqual(self.fake.requests[-1]["model"], "backend-test-model")
        request_id = headers["X-Request-ID"]
        final = self.final_record(request_id)
        self.assertEqual(final["backend_kind"], "vllm")
        # fake backend id "fake-<id>" is not an engine echo of X-Request-ID.
        self.assertEqual(final["delivery"]["backend_receipt"], "engine_response_id_mismatch")
        self.assertEqual(final["backend_cancel"], "not_observed")
        detail = self.get_json(gateway, f"/api/requests/{request_id}")
        self.assertEqual(detail["backend_kind"], "vllm")
        self.assertNotIn("engine_receipts", detail)
        self.assertEqual(
            detail["evidence_summary"],
            "Gateway 전달·응답 수신, backend 측 수신 기록 미연결",
        )

    def test_named_chat_request_reaches_backend_without_recording_message_names(self) -> None:
        gateway = self.start_gateway(evidence_auth=True)
        synthetic_name = "fixture-private-participant-42"
        message = {"role": "user", "content": "hello", "name": synthetic_name}
        # Field sets mirror actual named OpenAI SSE and LangChain nonstream SDK requests.
        cases = (
            {"model": "test-model", "messages": [message], "stream": True, "stream_options": {"include_usage": True}},
            {"model": "test-model", "messages": [message], "stream": False},
        )
        outbound = []
        original_request = http.client.HTTPConnection.request

        def observe(connection, method, path, body=None, headers=None, **options):
            if connection.port == self.fake.address[1] and method == "POST" and path == "/v1/chat/completions":
                outbound.append(json.loads(body))
            return original_request(connection, method, path, body=body, headers=headers or {}, **options)

        with patch.object(http.client.HTTPConnection, "request", observe):
            for request_document in cases:
                with self.subTest(stream=request_document["stream"]):
                    status, headers, body = self.request(gateway, json.dumps(request_document).encode())
                    self.assertEqual(status, 200)
                    if request_document["stream"]:
                        self.assertTrue(body.endswith(b"data: [DONE]\n\n"))
                    self.assertEqual(outbound[-1]["messages"], [message])
                    self.assertEqual(outbound[-1].get("stream_options"), request_document.get("stream_options"))
                    self.assertEqual(self.fake.requests[-1]["stream"], request_document["stream"])
                    request_id = headers["X-Request-ID"]
                    final = self.final_record(request_id)
                    self.assertTrue(final["delivery"]["attempted"])
                    evidence = self.get_json(gateway, f"/api/requests/{request_id}/evidence")
                    self.assertEqual(evidence["request_id"], request_id)
                    for record in (self.records(), evidence):
                        self.assertNotIn(synthetic_name, json.dumps(record))
            invalid_name = synthetic_name + " invalid"
            status, headers, body = self.request(gateway, chat_body(messages=[{**message, "name": invalid_name}]))
            self.assertEqual((status, json.loads(body)["error"]["code"]), (400, "INVALID_MESSAGES"))
            self.assertNotIn(invalid_name, body.decode())
            request_id = headers["X-Request-ID"]
            self.assertFalse(self.final_record(request_id)["delivery"]["attempted"])
            self.assertNotIn(invalid_name, json.dumps(self.get_json(gateway, f"/api/requests/{request_id}/evidence")))
            image = {"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "https://example.invalid/fixture.png"}},
            ]}
            status, headers, body = self.request(gateway, chat_body(messages=[image]))
            self.assertEqual((status, json.loads(body)["error"]["code"]), (400, "INVALID_MESSAGES"))
            self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(len(outbound), len(cases))

    def test_stream_is_incremental_and_reaches_done(self) -> None:
        gateway = self.start_gateway()
        connection = http.client.HTTPConnection(*gateway.address, timeout=3)
        self.addCleanup(connection.close)
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=chat_body(stream=True),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        first = response.read1(1)
        payload = first + response.read()
        self.assertEqual(response.status, 200)
        self.assertTrue(first)
        self.assertTrue(payload.endswith(b"data: [DONE]\n\n"))
        # Chat SSE must classify the first response ID just like non-streaming
        # responses. The fake backend deliberately uses an unrelated ID.
        deadline = time.monotonic() + 1
        while not self.records() or self.records()[-1].get("phase") != "final":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(self.records()[-1]["delivery"]["backend_receipt"], "engine_response_id_mismatch")

    def test_policy_denials_unmapped_model_and_invalid_credentials_never_call_chat(self) -> None:
        gateway = self.start_gateway()
        for body, expected, status in (
            (chat_body(model="other-model"), "MODEL_NOT_ALLOWED", 403),
            (chat_body(max_tokens=129), "MAX_TOKENS_EXCEEDED", 403),
        ):
            actual, headers, response = self.request(gateway, body)
            self.assertEqual(actual, status)
            self.assertEqual(json.loads(response)["error"]["code"], expected)
            detail = self.get_json(gateway, f"/api/requests/{headers['X-Request-ID']}")
            self.assertIn("backend 미수신은 미확인", detail["evidence_summary"])
        self.assertEqual(self.fake.request_count, 0)

        gateway.stop()
        unmapped = backend_document(self.fake.base_url, model_map={})
        gateway = self.start_gateway(document=unmapped)
        status, _, body = self.request(gateway, chat_body())
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["error"]["code"], "BACKEND_MODEL_UNMAPPED")
        self.assertEqual(self.fake.request_count, 0)

        gateway.stop()
        missing = backend_document(self.fake.base_url, credential={"env": "ABSENT_BACKEND_TOKEN"})
        gateway = self.start_gateway(document=missing, environ={})
        status, _, body = self.request(gateway, chat_body())
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["error"]["code"], "BACKEND_CREDENTIAL_MISSING")
        self.assertEqual(self.fake.request_count, 0)

        gateway.stop()
        secret = "MUST-NOT-LEAK\r\nInjected: value"
        invalid = backend_document(self.fake.base_url, credential={"env": "INVALID_BACKEND_TOKEN"})
        gateway = self.start_gateway(document=invalid, environ={"INVALID_BACKEND_TOKEN": secret})
        status, headers, body = self.request(gateway, chat_body())
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["error"]["code"], "BACKEND_CREDENTIAL_INVALID")
        self.assertNotIn(secret.encode(), body)
        detail = self.get_json(gateway, f"/api/requests/{headers['X-Request-ID']}")
        self.assertEqual(detail["final_state"]["delivery"]["attempted"], False)
        self.assertEqual(self.fake.request_count, 0)

    def test_backend_failures_are_distinct_and_redirect_is_not_followed(self) -> None:
        document = backend_document(
            self.fake.base_url,
            timeouts={
                "relay_timeout_s": 0.04,
                "stream_idle_timeout_s": 0.1,
                "request_deadline_s": 1,
            },
        )
        gateway = self.start_gateway(document=document)
        for mode, stream, expected_status, expected_code in (
            ("http_500", False, 502, "ENGINE_BAD_RESPONSE"),
            ("invalid_json", False, 502, "ENGINE_BAD_RESPONSE"),
            ("disconnect", False, 502, "ENGINE_UNREACHABLE"),
            ("redirect", False, 502, "ENGINE_BAD_RESPONSE"),
            ("header_timeout", False, 504, "ENGINE_TIMEOUT"),
        ):
            self.fake.set_mode(mode)
            with self.subTest(mode=mode):
                status, _, body = self.request(gateway, chat_body(stream=stream))
                self.assertEqual(status, expected_status)
                self.assertEqual(json.loads(body)["error"]["code"], expected_code)
        self.assertEqual(self.fake.redirect_follow_count, 0)

        self.fake.set_mode("sse_truncated")
        status, headers, body = self.request(gateway, chat_body(stream=True))
        self.assertEqual(status, 200)
        self.assertNotIn(b"[DONE]", body)
        final = next(
            record
            for record in reversed(self.records())
            if record["request_id"] == headers["X-Request-ID"] and record["phase"] == "final"
        )
        self.assertEqual(final["final_outcome"], "backend_truncated")
        self.assertEqual(final["decision"]["reason_code"], "STREAM_TRUNCATED")

    def test_engine_4xx_preserves_origin_status_and_is_not_a_gateway_denial(self) -> None:
        gateway = self.start_gateway()
        cases = (
            ("http_400", 400, "ENGINE_REJECTED", "ENGINE_REJECTED_REQUEST", 400),
            ("http_401", 502, "ERROR", "ENGINE_AUTHORIZATION_FAILED", 401),
            ("http_403", 502, "ERROR", "ENGINE_AUTHORIZATION_FAILED", 403),
            ("http_429", 429, "ENGINE_REJECTED", "ENGINE_CAPACITY_REJECTED", 429),
        )
        for mode, expected_status, expected_result, expected_code, engine_status in cases:
            self.fake.set_mode(mode)
            with self.subTest(mode=mode):
                status, headers, body = self.request(gateway, chat_body())
                error = json.loads(body)["error"]
                self.assertEqual(status, expected_status)
                self.assertEqual(error["code"], expected_code)
                self.assertEqual(error["result"], expected_result)
                self.assertEqual(error["source"], "engine")
                self.assertNotIn("\x00", error["message"])
                if mode in {"http_401", "http_403"}:
                    self.assertEqual(error["message"], "engine authorization failed")
                    self.assertNotIn("backend credential", error["message"])
                    self.assertNotIn("WWW-Authenticate", headers)
                if mode == "http_429":
                    self.assertEqual(headers.get("Retry-After"), "3")
                final = next(
                    record
                    for record in reversed(self.records())
                    if record["request_id"] == headers["X-Request-ID"] and record["phase"] == "final"
                )
                self.assertEqual(final["decision"]["result"], expected_result)
                self.assertEqual(final["decision"]["source"], "engine")
                self.assertEqual(final["decision"]["engine_http_status"], engine_status)
                self.assertNotIn("backend credential", final["decision"]["message"])

        summary = self.get_json(gateway, "/api/summary")
        self.assertEqual(summary["counts"]["ENGINE_REJECTED"], 2)
        self.assertEqual(summary["counts"]["ERROR"], 2)
        self.assertEqual(summary["counts"]["DENIED"], 0)

        self.fake.set_mode("http_400")
        status, _, body = self.request(gateway, chat_body(stream=True))
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "ENGINE_REJECTED_REQUEST")

        self.fake.set_mode("http_401")
        status, _, body = self.request(gateway, chat_body(stream=True))
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(body)["error"]["result"], "ERROR")

        self.fake.set_mode("http_429")
        status, headers, body = self.request(gateway, chat_body(stream=True))
        self.assertEqual(status, 429)
        self.assertEqual(headers.get("Retry-After"), "3")
        self.assertEqual(json.loads(body)["error"]["result"], "ENGINE_REJECTED")

    def test_credential_is_forwarded_but_never_exposed(self) -> None:
        secret = "S3A-SECRET-MUST-NOT-LEAK"
        self.fake.stop()
        self.fake = FakeBackend(port=0, required_authorization=f"Bearer {secret}").start()
        self.addCleanup(self.fake.stop)
        document = backend_document(self.fake.base_url, credential={"env": "BACKEND_TOKEN"})
        gateway = self.start_gateway(document=document, environ={"BACKEND_TOKEN": secret}, evidence_auth=True)
        status, headers, _ = self.request(gateway, chat_body())
        self.assertEqual(status, 200)
        self.assertTrue(self.fake.requests[-1]["authorization_present"])
        api_payloads = []
        for path in (
            "/api/status",
            "/api/policy",
            "/api/collectors",
            f"/api/requests/{headers['X-Request-ID']}",
            f"/api/requests/{headers['X-Request-ID']}/evidence",
        ):
            with urlopen(self._api_request(gateway, path), timeout=3) as response:
                api_payloads.append(response.read())
        for path in (self.directory / "data").glob("*"):
            if path.is_file():
                api_payloads.append(path.read_bytes())
        self.assertNotIn(secret.encode(), b"\n".join(api_payloads))
        self.assertEqual(self.get_json(gateway, "/api/status")["backend"]["credential"], "configured")

    def test_collectors_use_external_origin_and_metrics_failure_does_not_stop_inference(self) -> None:
        gateway = self.start_gateway()
        health = self.wait_collector(gateway, "engine_health", "ok")
        info = self.wait_collector(gateway, "engine_info", "ok")
        metrics = self.wait_collector(gateway, "metrics", "ok")
        self.assertEqual(health["data_origin"], "external_backend")
        self.assertEqual(info["last_value"]["engine.kind"], "vllm")
        self.assertEqual(info["last_value"]["model.id"], "backend-test-model")
        self.assertEqual(info["last_value"]["model.ids"], ["backend-test-model"])
        self.assertEqual(metrics["data_origin"], "external_backend")
        self.assertEqual(
            metrics["last_value"]["missing.metric"]["state"],
            "unsupported_or_absent",
        )
        self.fake.set_metrics_failure("http_500")
        failed = self.wait_collector(gateway, "metrics", "error")
        self.assertIsNotNone(failed["last_error"])
        status, _, _ = self.request(gateway, chat_body())
        self.assertEqual(status, 200)

    def test_client_cannot_change_destination_and_mixed_history_stays_separate(self) -> None:
        data_dir = self.directory / "mixed"
        gateway = self.start_gateway(data_dir=data_dir)
        status, headers, _ = self.request(
            gateway,
            chat_body(),
            headers={
                "Host": "127.0.0.1:1",
                "X-Forwarded-Host": "127.0.0.1:1",
                "X-Evil": "must-not-forward",
            },
        )
        self.assertEqual(status, 200)
        vllm_id = headers["X-Request-ID"]
        received = self.fake.requests[-1]
        self.assertNotEqual(received["host"], "127.0.0.1:1")
        self.assertIsNone(received["x_forwarded_host"])
        self.assertNotIn("x-evil", received["header_names"])
        status, _, body = self.request(gateway, chat_body(base_url="http://127.0.0.1:1"))
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "UNSUPPORTED_FIELD")
        gateway.stop()

        mock = MockEngine(port=0, receipts_path=data_dir / "engine_receipts.jsonl").start()
        self.addCleanup(mock.stop)
        mock_config = MVPConfig(
            gateway_port=0,
            engine_port=0,
            policy_path=str(POLICY),
            data_dir=str(data_dir),
        )
        mock_gateway = GatewayApp(mock_config, load_policy(POLICY), mock.address).start()
        self.gateways.append(mock_gateway)
        status, mock_headers, _ = self.request(mock_gateway, chat_body())
        self.assertEqual(status, 200)
        old_detail = self.get_json(mock_gateway, f"/api/requests/{vllm_id}")
        new_detail = self.get_json(mock_gateway, f"/api/requests/{mock_headers['X-Request-ID']}")
        self.assertEqual(old_detail["backend_kind"], "vllm")
        self.assertNotIn("engine_receipts", old_detail)
        self.assertEqual(new_detail["backend_kind"], "mock")
        self.assertEqual(new_detail["evidence_state"], "received")


if __name__ == "__main__":
    unittest.main()

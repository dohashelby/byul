"""Exercise the TLS-only inference listener and its operator boundary."""

from contextlib import closing
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import CHAT_ROUTE, READ_API_ROUTE
from serving_runtime.policy.policy import load_policy

from test_mvp_auth import DISABLED_TOKEN, INFERENCE_TOKEN, VIEWER_TOKEN, TempFiles, auth_document, chat, policy_document


class CustomerInferenceListenerTests(TempFiles, unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        folder = Path(self.temporary.name)
        self.cert = folder / "cert.pem"
        self.key = folder / "key.pem"
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("openssl is required to create the temporary TLS certificate")
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", str(self.key), "-out", str(self.cert)],
            check=True, capture_output=True,
        )
        self.context = ssl.create_default_context(cafile=str(self.cert))
        try:
            self.fake = FakeBackend(port=0).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(self.fake.stop)
        auth = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        auth["principals"][0]["rate_limit"] = {"requests_per_minute": 1, "burst": 3}
        self.policy = self.write_json("policy.json", policy_document())
        self.options = {
            "gateway_port": 0,
            "backend": "vllm",
            "backend_config_path": str(self.write_json("backend.json", {
                "schema_version": "runtime-backend/1.0",
                "kind": "vllm",
                "base_url": self.fake.base_url,
                "model_map": {"test-model": "backend-test-model"},
            })),
            "data_dir": str(folder / "data"),
            "auth_config_path": str(self.write_json("auth.json", auth)),
            "require_client_auth": True,
        }

    def app(self, *, enabled=True, **overrides):
        options = self.options.copy()
        if enabled:
            options.update(inference_port=0, inference_tls_cert=str(self.cert), inference_tls_key=str(self.key))
        options.update(overrides)
        return GatewayApp(MVPConfig(**options), load_policy(self.policy))

    def request(self, address, path, *, tls, method="GET", token=None, body=None):
        scheme = "https" if tls else "http"
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(f"{scheme}://localhost:{address[1]}{path}", data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=2, context=self.context if tls else None) as response:
                return response.status, response.read()
        except HTTPError as error:
            with closing(error):
                return error.code, error.read()

    def test_models_exposes_only_authenticated_policy_aliases(self):
        with self.app() as gateway:
            inference = gateway.inference_address
            for token, expected in ((None, 401), (DISABLED_TOKEN, 401), (VIEWER_TOKEN, 403)):
                with self.subTest(status=expected):
                    self.assertEqual(self.request(inference, "/v1/models", tls=True, token=token)[0], expected)
            for address, tls in ((inference, True), (gateway.address, False)):
                with self.subTest(tls=tls):
                    code, response = self.request(address, "/v1/models", tls=tls, token=INFERENCE_TOKEN)
                    self.assertEqual(code, 200)
                    self.assertEqual(json.loads(response), {
                        "object": "list",
                        "data": [{"id": "test-model", "object": "model", "created": 0, "owned_by": "byul"}],
                    })
            self.assertEqual(self.fake.request_count, 0)

    def test_https_accepts_only_authenticated_inference_and_shares_rate_limits(self):
        with self.app() as gateway:
            inference = gateway.inference_address
            self.assertEqual(gateway.address[0], "127.0.0.1")
            self.assertEqual(inference[0], "0.0.0.0")
            for path, method in (
                ("/api/status", "GET"), ("/api/requests", "POST"), ("/", "GET"),
                ("/v1/chat/completions", "GET"), ("//v1/chat/completions", "POST"),
                ("/v1/chat/completions?alt=1", "POST"),
            ):
                with self.subTest(path=path, method=method):
                    code, response = self.request(inference, path, tls=True, token=VIEWER_TOKEN, method=method)
                    self.assertEqual(code, 404)
                    self.assertEqual(json.loads(response)["error"]["code"], "INFERENCE_ROUTE_NOT_FOUND")
            with self.assertRaises(OSError):
                self.request(inference, "/api/status", tls=False, token=VIEWER_TOKEN)
            code, _ = self.request(gateway.address, "/api/status", tls=False, token=VIEWER_TOKEN)
            self.assertEqual(code, 200)
            path = "/v1/chat/completions"
            for token, expected in ((None, 401), (VIEWER_TOKEN, 403)):
                code, _ = self.request(inference, path, tls=True, method="POST", body=chat(), token=token)
                self.assertEqual(code, expected)
            def invoke(address, tls, body, path=path):
                return self.request(address, path, tls=tls, method="POST", body=body, token=INFERENCE_TOKEN)

            too_large = {**json.loads(chat()), "max_tokens": 1024}
            code, response = invoke(inference, True, json.dumps(too_large).encode())
            self.assertEqual(code, 403)
            self.assertEqual(json.loads(response)["error"]["code"], "MAX_TOKENS_EXCEEDED")
            self.assertEqual(self.fake.request_count, 0)
            self.assertEqual(invoke(inference, True, chat())[0], 200)
            stream = {**json.loads(chat()), "stream": True}
            code, response = invoke(inference, True, json.dumps(stream).encode())
            self.assertEqual(code, 200)
            self.assertIn(b"[DONE]", response)
            text = {"model": "test-model", "prompt": "hello", "max_tokens": 8}
            self.assertEqual(invoke(inference, True, json.dumps(text).encode(), "/v1/completions")[0], 200)
            code, response = invoke(gateway.address, False, chat())
            self.assertEqual(code, 429)
            self.assertEqual(json.loads(response)["error"]["code"], "RATE_LIMIT")
            self.assertFalse(any(item["authorization_present"] for item in self.fake.requests))

    def test_connection_cap_is_shared_during_tls_handshake_and_released(self):
        with self.app(max_connections=1, request_header_timeout_s=0.4) as gateway:
            with socket.create_connection(("127.0.0.1", gateway.inference_address[1]), timeout=2):
                end = time.monotonic() + 2
                while gateway._server.connection_status()["active"] != 1:
                    self.assertLess(time.monotonic(), end)
                    time.sleep(0.01)
                code, response = self.request(gateway.address, "/api/status", tls=False, token=VIEWER_TOKEN)
                self.assertEqual(code, 503)
                self.assertEqual(json.loads(response)["error"]["code"], "CONNECTION_LIMIT")
                while gateway._server.connection_status()["active"]:
                    self.assertLess(time.monotonic(), end)
                    time.sleep(0.01)
            self.assertEqual(self.request(gateway.address, "/api/status", tls=False, token=VIEWER_TOKEN)[0], 200)

    def test_slow_tls_handshake_does_not_block_accept_loop(self):
        with self.app(max_connections=2, request_header_timeout_s=5) as gateway:
            with socket.create_connection(("127.0.0.1", gateway.inference_address[1]), timeout=2):
                end = time.monotonic() + 2
                while gateway._server.connection_status()["active"] != 1:
                    self.assertLess(time.monotonic(), end)
                    time.sleep(0.01)
                code, _ = self.request(
                    gateway.inference_address, "/v1/chat/completions", tls=True,
                    method="POST", body=chat(), token=INFERENCE_TOKEN,
                )
                self.assertEqual(code, 200)

    def test_default_disabled_and_tls_start_errors_leave_no_listeners(self):
        with self.app(enabled=False) as gateway:
            self.assertIsNone(gateway.inference_address)
            self.assertEqual(gateway.address[0], "127.0.0.1")
        with self.assertRaisesRegex(ValueError, "requires client auth"):
            self.app(require_client_auth=False)
        with self.assertRaisesRegex(ValueError, "requires a TLS certificate and key"):
            self.app(inference_tls_cert=None)
        invalid = self.app(inference_tls_cert=str(self.cert) + ".missing")
        with self.assertRaises(OSError):
            invalid.start()
        self.assertIsNone(invalid.inference_address)
        self.assertIsNone(invalid._server)

"""Exercise the TLS-only inference listener and its operator boundary."""

from contextlib import closing
import http.client
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import CHAT_ROUTE, EVIDENCE_EXPORT_ROUTE, READ_API_ROUTE, token_digest
from serving_runtime.observation.store import JsonlStore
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

    def test_customer_https_roles_routes_and_grants_connect_to_exact_records(self):
        for kind in ("vllm", "sglang"):
            with self.subTest(engine=kind):
                self.check_customer_https_roles_routes_and_grants(kind)

    def check_customer_https_roles_routes_and_grants(self, kind):
        other_token = "lab-test-customer-second-model-token"
        exporter = "lab-test-customer-exporter-key"
        document = auth_document(route_roles={
            CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"], EVIDENCE_EXPORT_ROUTE: ["evidence_exporter"],
        })
        document["principals"].extend((
            {"principal_id": "client-b", "roles": ["inference"], "allowed_models": ["other-model"],
             "token_sha256": token_digest(other_token)},
            {"principal_id": "exporter", "roles": ["evidence_exporter"], "token_sha256": token_digest(exporter)},
        ))
        auth_path = self.write_json("role-boundary-auth.json", document)
        backend = json.loads(Path(self.options["backend_config_path"]).read_text())
        backend["kind"] = self.fake.flavor = kind
        backend["version_path"] = "/version" if kind == "vllm" else "/server_info"
        backend["model_map"]["other-model"] = backend["model_map"]["test-model"]
        backend_path = self.write_json("role-boundary-backend.json", backend)
        chat_path = "/v1/chat/completions"
        completion_path = "/v1/completions"
        initial_requests = self.fake.request_count
        journal = Path(self.temporary.name) / f"role-boundaries-{kind}"

        with self.app(
            backend=kind, auth_config_path=str(auth_path), backend_config_path=str(backend_path), data_dir=str(journal),
        ) as gateway:
            def send(path, token, *, tls=True, body=None, method="GET"):
                headers = {"Authorization": f"Bearer {token}"} if token else {}
                if body is not None:
                    headers.update({
                        "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10",
                        "X-Forwarded-Host": "example.invalid", "X-Forwarded-Proto": "https",
                    })
                if tls:
                    conn = http.client.HTTPSConnection("localhost", gateway.inference_address[1], context=self.context, timeout=3)
                else:
                    conn = http.client.HTTPConnection(*gateway.address, timeout=3)
                with closing(conn):
                    conn.request(method, path, body=body, headers=headers)
                    with conn.getresponse() as response:
                        return response.status, response.getheader("X-Request-ID"), json.load(response)

            wire_rejection_ids = set()
            for path, method in (("/v1/responses", "POST"), ("/tokenize", "POST"), ("/api/status", "GET")):
                code, request_id, reply = send(
                    path, INFERENCE_TOKEN, method=method, body=chat() if method == "POST" else None,
                )
                self.assertEqual((code, reply["error"]["code"]), (404, "INFERENCE_ROUTE_NOT_FOUND"))
                self.assertIsNotNone(request_id)
                wire_rejection_ids.add(request_id)
            code, _, audit = send("/api/route-rejections", VIEWER_TOKEN, tls=False)
            self.assertEqual(code, 200)
            audited = {row["request_id"] for row in audit["items"] if not row["forwarded_to_engine"]}
            self.assertEqual(len(wire_rejection_ids), 3)
            self.assertTrue(wire_rejection_ids <= audited)
            self.assertEqual(self.fake.request_count, initial_requests)

            for token, model in ((INFERENCE_TOKEN, "test-model"), (other_token, "other-model")):
                code, _, models = send("/v1/models", token)
                self.assertEqual(code, 200)
                self.assertEqual([row["id"] for row in models["data"]], [model])
            for token in (INFERENCE_TOKEN, exporter):
                self.assertEqual(send("/api/status", token, tls=False)[0], 403)
            self.assertEqual(send("/api/status", VIEWER_TOKEN, tls=False)[0], 200)

            joined = []
            for path, token, body, status, principal, reason in (
                (chat_path, INFERENCE_TOKEN, chat(), 200, "client-a", "REQUEST_ALLOWED"),
                (completion_path, other_token, json.dumps({"model": "other-model", "prompt": "hello"}).encode(),
                 200, "client-b", "REQUEST_ALLOWED"),
                (chat_path, VIEWER_TOKEN, chat(), 403, "viewer-a", "ROLE_NOT_ALLOWED"),
                (chat_path, DISABLED_TOKEN, chat(), 401, None, "AUTH_INVALID"),
                (chat_path, INFERENCE_TOKEN, chat("other-model"), 403, "client-a", "PRINCIPAL_MODEL_NOT_ALLOWED"),
            ):
                code, request_id, reply = send(path, token, body=body, method="POST")
                self.assertEqual(code, status)
                if code != 200:
                    self.assertEqual(reply["error"]["code"], reason)
                joined.append((request_id, status, principal, reason))

            document["principals"][0]["allowed_models"] = ["other-model"]
            self.write_json("role-boundary-auth-next.json", document).replace(auth_path)
            self.assertEqual([row["id"] for row in send("/v1/models", INFERENCE_TOKEN)[2]["data"]], ["other-model"])
            code, old, _ = send(chat_path, INFERENCE_TOKEN, method="POST", body=chat())
            self.assertEqual(code, 403)
            joined.append((old, 403, "client-a", "PRINCIPAL_MODEL_NOT_ALLOWED"))
            code, current, _ = send(chat_path, INFERENCE_TOKEN, method="POST", body=chat("other-model"))
            self.assertEqual(code, 200)
            joined.append((current, 200, "client-a", "REQUEST_ALLOWED"))

            actual = {entry["request_id"]: entry for entry in self.fake.requests[initial_requests:]}
            expected_ids = {rid: ("byul-cb-" + rid if kind == "vllm" else rid) for rid, _, _, _ in joined}
            self.assertEqual(set(actual), {expected_ids[rid] for rid, code, _, _ in joined if code == 200})
            self.assertTrue(all(not entry["authorization_present"] and entry["x_forwarded_host"] is None
                                for entry in actual.values()))
            for rid, status, principal, reason in joined:
                deadline = time.monotonic() + 2
                while True:
                    code, _, detail = send("/api/requests/" + rid, VIEWER_TOKEN, tls=False)
                    if code == 200 and (detail["final_state"] or {}).get("result") != "INCOMPLETE":
                        break
                    self.assertLess(time.monotonic(), deadline, "expected a final record for the exact customer request")
                    time.sleep(0.01)
                self.assertNotIn("gateway_records", detail)
                code, _, raw = send("/api/requests/" + rid + "/evidence", exporter, tls=False)
                self.assertEqual(code, 200)
                final, = (row for row in raw["gateway_records"] if row["phase"] == "final")
                self.assertEqual(
                    (final["request_id"], final["decision"]["reason_code"], final["auth"]["principal_id"],
                     final["delivery"]["attempted"]),
                    (rid, reason, principal, status == 200),
                )
                self.assertEqual(final["upstream_request_id"], expected_ids[rid])
            evidence = f"/api/requests/{current}/evidence"
            self.assertEqual(send(evidence, exporter)[0], 404)
            self.assertEqual(send(evidence, VIEWER_TOKEN, tls=False)[0], 403)
            self.assertEqual(send(evidence, exporter, tls=False)[0], 200)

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

    def test_e1_body_limit_accepts_exact_bytes_and_rejects_one_more_for_both_engines(self):
        path = "/v1/chat/completions"
        payload = chat()
        for engine in ("vllm", "sglang"):
            self.fake.flavor = engine
            backend = json.loads(Path(self.options["backend_config_path"]).read_text())
            config = self.write_json(f"{engine}-boundary-backend.json", {**backend, "kind": engine})
            for limit in (32768, 65536):
                with self.subTest(engine=engine, limit=limit):
                    self.policy = self.write_json(
                        f"{engine}-{limit}-policy.json",
                        {**policy_document(), "max_body_bytes": limit},
                    )
                    journal = Path(self.temporary.name) / f"boundary-{engine}-{limit}"
                    with self.app(backend=engine, backend_config_path=str(config), data_dir=str(journal)) as gateway:
                        body = payload + b" " * (limit - len(payload))
                        before = self.fake.request_count
                        for sent, expected in ((body, 200), (body + b" ", 413), (payload, 200)):
                            with closing(http.client.HTTPSConnection(
                                "localhost", gateway.inference_address[1], timeout=4, context=self.context,
                            )) as client:
                                client.request("POST", path, sent, {
                                    "Content-Type": "application/json", "Authorization": f"Bearer {INFERENCE_TOKEN}",
                                })
                                with client.getresponse() as reply:
                                    rid, response = reply.getheader("X-Request-ID"), reply.read()
                                    self.assertEqual(reply.status, expected)
                                self.assertIsNotNone(rid)
                                if expected == 413:
                                    self.assertEqual(json.loads(response)["error"]["code"], "BODY_TOO_LARGE")
                                    self.assertEqual(self.fake.request_count, before + 1)
                            detail_status, detail_body = self.request(
                                gateway.address, f"/api/requests/{rid}", tls=False, token=VIEWER_TOKEN,
                            )
                            self.assertEqual(detail_status, 200)
                            detail = json.loads(detail_body)["final_state"]
                            self.assertEqual(detail["request_id"], rid)
                            self.assertIs(detail["delivery"]["attempted"], expected == 200)
                        self.assertEqual(self.fake.request_count, before + 2)

    def test_customer_default_generation_contract_on_both_engine_routes(self):
        common = {"model": "test-model", "stream": True, "temperature": 0.7, "top_p": 0.9, "seed": 7}
        chat_path, completion_path = "/v1/chat/completions", "/v1/completions"
        message = {"role": "user", "name": "customer", "content": "Reply in one word."}
        named_chat = {**common, "messages": [message], "max_completion_tokens": 16, "stop": ["end"],
                      "stream_options": {"include_usage": True}}
        text = {**common, "prompt": "Reply in one word.", "max_completion_tokens": 32, "stop": "end"}
        self.policy = self.write_json("policy.json", {
            **policy_document(), "schema_version": "runtime-mvp/1.1",
        })

        def submit(port, path, document):
            with closing(http.client.HTTPSConnection("localhost", port, timeout=4, context=self.context)) as client:
                client.request("POST", path, json.dumps(document), {
                    "Content-Type": "application/json", "Authorization": f"Bearer {INFERENCE_TOKEN}",
                })
                with client.getresponse() as response:
                    request_id = response.getheader("X-Request-ID")
                    self.assertIsNotNone(request_id)
                    return response.status, request_id, response.read()

        for kind in ("vllm", "sglang"):
            with self.subTest(engine=kind):
                self.fake.flavor = kind
                original_backend = Path(self.options["backend_config_path"])
                backend_path = self.write_json(f"{kind}-normal-backend.json", {
                    **json.loads(original_backend.read_text()), "kind": kind,
                })
                journal = Path(self.temporary.name) / f"journal-{kind}"
                with self.app(backend=kind, backend_config_path=str(backend_path), data_dir=str(journal)) as gateway:
                    port = gateway.inference_address[1]
                    for path, payload, output_field in (
                        (chat_path, named_chat, "max_completion_tokens" if kind == "sglang" else "max_tokens"),
                        (completion_path, text, "max_tokens"),
                    ):
                        status, request_id, received = submit(port, path, payload)
                        self.assertEqual(status, 200)
                        self.assertIn(b"data: [DONE]", received)
                        relayed = self.fake.requests[-1]
                        self.assertEqual((relayed["route"], relayed[output_field]), (
                            "POST " + path, payload["max_completion_tokens"],
                        ))
                        other = "max_tokens" if output_field == "max_completion_tokens" else "max_completion_tokens"
                        self.assertIsNone(relayed[other])
                        for field in ("temperature", "top_p", "seed", "stop"):
                            self.assertEqual(relayed["extra_values"][field], payload[field])
                        if path == chat_path:
                            self.assertEqual(relayed["extra_values"]["stream_options"], {"include_usage": True})

                    prior_count = self.fake.request_count
                    rejected = {}
                    for path, payload, status, reason in (
                        (chat_path, {**named_chat, "max_tokens": 16}, 400, "CONFLICTING_OUTPUT_LIMIT"),
                        (completion_path, {**text, "max_completion_tokens": 33}, 403, "MAX_TOKENS_EXCEEDED"),
                        (chat_path, {**named_chat, "n": 2}, 400, "N_UNSUPPORTED"),
                        (completion_path, {**text, "top_p": 0}, 400, "INVALID_EXTRA_FIELD"),
                        (chat_path, {**named_chat, "response_format": {"type": "json_object"}}, 400, "UNSUPPORTED_FIELD"),
                        (chat_path, {**named_chat, "tools": []}, 400, "UNSUPPORTED_FIELD"),
                    ):
                        actual, request_id, received = submit(port, path, payload)
                        self.assertEqual((actual, json.loads(received)["error"]["code"]), (status, reason))
                        rejected[request_id] = reason
                    self.assertEqual(self.fake.request_count, prior_count)
                rows, corrupt = JsonlStore(journal / "gateway_records.jsonl").read_all()
                self.assertFalse(corrupt)
                finals = {row["request_id"]: row for row in rows if row["phase"] == "final"}
                for request_id, reason in rejected.items():
                    self.assertEqual(finals[request_id]["decision"]["reason_code"], reason)
                    self.assertFalse(finals[request_id]["delivery"]["attempted"])

    def test_sglang_tls_reset_before_headers_records_only_the_gateway_disconnect(self):
        self.fake.flavor = "sglang"
        self.fake.set_mode("header_timeout")
        self.fake.header_delay_s = 2.5
        backend_path = self.write_json("sglang-backend.json", {
            "schema_version": "runtime-backend/1.0", "kind": "sglang", "base_url": self.fake.base_url,
            "model_map": {"test-model": "backend-test-model"}, "health_path": "/health",
        })
        with self.app(backend="sglang", backend_config_path=str(backend_path),
                      stream_liveness_interval_s=1, relay_timeout_s=3, request_deadline_s=5) as gateway:
            with closing(http.client.HTTPSConnection(
                "localhost", gateway.inference_address[1], timeout=3, context=self.context,
            )) as client:
                payload = json.dumps({**json.loads(chat()), "stream": True}).encode()
                client.request("POST", "/v1/chat/completions", body=payload, headers={
                    "Content-Type": "application/json", "Authorization": "Bearer " + INFERENCE_TOKEN,
                })
                deadline = time.monotonic() + 1
                while not any(row["path"] == "/v1/chat/completions" for row in self.fake.arrivals):
                    self.assertLess(time.monotonic(), deadline, "adapter did not receive the relayed request")
                    time.sleep(0.01)
                client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                closed_at = time.monotonic()
                client.close()

            deadline = closed_at + 1.5
            journal = JsonlStore(Path(self.options["data_dir"]) / "gateway_records.jsonl")
            finals = []
            while not finals:
                rows, _ = journal.read_all()
                finals = [row for row in rows if row["phase"] == "final"]
                self.assertLess(time.monotonic(), deadline, "reset was held until the upstream header delay")
                if not finals:
                    time.sleep(0.01)
            final, = finals
            self.assertEqual([row["phase"] for row in rows if row["request_id"] == final["request_id"]],
                             ["started", "final"])
            self.assertEqual(final["upstream_request_id"], final["request_id"])
            self.assertEqual(final["backend_kind"], "sglang")
            self.assertEqual(final["final_outcome"], "client_disconnected")
            self.assertFalse(final["response_started"])
            self.assertIsNone(final["http_start_status"])
            self.assertEqual(final["backend_cancel"], "not_observed")
            self.assertNotIn("sglang_response_rid", final["delivery"])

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

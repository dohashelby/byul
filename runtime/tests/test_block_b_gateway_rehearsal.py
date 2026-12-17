"""Loopback HTTP probes for the Block B runbook."""

from contextlib import closing
import json
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import test_agent_profile as agent_profile
from test_multimodal_block_b_inputs import DEPLOY
from test_multimodal_fields import PNG, complete_images, data_uri, messages
from test_mvp_auth import AuthHttpBase, CHAT_ROUTE, INFERENCE_TOKEN, READ_API_ROUTE, VIEWER_TOKEN
from test_mvp_auth import auth_document, chat, policy_document, token_digest


class BlockBHttpTests(AuthHttpBase):
    def test_01_unknown_and_reviewed_fields_and_route(self):
        self.start(None)
        for flag, value in (
            ("unreviewed_fixture_field", True),
            ("prompt_embeds", []),
            ("mm_processor_kwargs", {"code_revision": "fixture"}),
            ("unreviewed_wrapper", {"nested": [{"code_revision": "fixture"}]}),
            ("mm_processor_kwargs", {"max_pixels": 1024}),
            ("kv_transfer_params", {}),
            ("cache_salt", "fixture"),
        ):
            with self.subTest(flag=flag, value=value):
                status, headers, _ = self.post(json.dumps(json.loads(chat()) | {flag: value}).encode())
                self.assertEqual(status, 400)
                self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(self.post(chat(), path="/v1/responses")[0], 404)
        self.assertEqual(self.receipts(), 0)
        self.assertEqual(self.post(chat())[0], 200)

    def test_03_current_request_id_boundary(self):
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        second = "block-b-other-inference-fixture"
        document["principals"].append(
            {"principal_id": "other-inference", "roles": ["inference"], "token_sha256": token_digest(second)}
        )
        self.start(self.write_json("auth.json", document), require_client_auth=True)
        for caller in (INFERENCE_TOKEN, second):
            code, response_headers, _ = self.post(chat(), caller)
            self.assertEqual(code, 200)
            request_id = response_headers["X-Request-ID"]
            self.final_record(request_id)
            other = second if caller == INFERENCE_TOKEN else INFERENCE_TOKEN
            for reader in (other, VIEWER_TOKEN):
                request = Request(self.url("/api/requests/" + request_id), headers={"Authorization": "Bearer " + reader})
                try:
                    with urlopen(request, timeout=3) as response:
                        self.assertEqual((reader, response.status), (VIEWER_TOKEN, 200))
                except HTTPError as error:
                    with closing(error):
                        self.assertNotEqual(reader, VIEWER_TOKEN)
                        self.assertEqual(error.code, 403)
                self.assertEqual(self.post(b"{}", reader, path=f"/api/requests/{request_id}/cancel")[0], 405)

    def test_04_request_bounds(self):
        self.policy_path = self.write_json(
            "limits.json", policy_document() | {
                "schema_version": "runtime-mvp/1.3", "cache_isolation": "off", "max_body_bytes": 1024, "max_context_tokens": 128,
            }
        )
        self.start(None)
        normal = json.loads(chat())
        for label, payload in (
            ("context", normal | {"messages": [{"role": "user", "content": "a " * 150}]}),
            ("n", normal | {"n": 2}),
            ("output", normal | {"max_tokens": 33}),
            ("body", normal | {"messages": [{"role": "user", "content": "a" * 1024}]}),
        ):
            with self.subTest(label=label):
                status, headers, _ = self.post(json.dumps(payload).encode())
                self.assertIn(status, (400, 403, 413))
                self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 0)
        self.assertEqual(self.post(chat())[0], 200)

    def test_11_12_13_images(self):
        self.policy_path = self.write_json(
            "image.json", policy_document() | {
                "schema_version": "runtime-mvp/1.3",
                "cache_isolation": "off",
                "profile": "multimodal",
                "field_opening": {"multimodal": {
                    "enabled": True, "max_images": 2, "max_image_bytes": 256, "max_total_bytes": 300,
                }},
            }
        )
        self.start(None)
        def image(*urls):
            return {"messages": messages(*urls)}

        sized_bytes = PNG + b"\0" * (160 - len(PNG))
        dimensions = PNG[:16] + (8193).to_bytes(4, "big") + PNG[20:]
        area = PNG[:16] + (4097).to_bytes(4, "big") + (4096).to_bytes(4, "big") + PNG[24:]
        jpeg = b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xd9"
        webp = b"RIFF\x16\0\0\0WEBPVP8X\x0a\0\0\0" + bytes(10)
        cases = (
            ("01 M code revision", {"mm_processor_kwargs": {"code_revision": "fixture"}}, "CODE_SELECTION_FIELD", 400),
            ("11 http", image("http://example.invalid/test.png"), "IMAGE_HTTP_URL_DENIED", 400),
            ("11 file", image("file:///nonexistent/fixture.png"), "IMAGE_FILE_URL_DENIED", 400),
            ("11 literal", image("http://169.254.169.254"), "IMAGE_HTTP_URL_DENIED", 400),
            ("11 case", image("HtTp://example.invalid/test.png"), "IMAGE_HTTP_URL_DENIED", 400),
            ("11 whitespace", image(" https://example.invalid/test.png "), "IMAGE_URL_SCHEME_DENIED", 400),
            ("11 media field", {"audio_url": "https://example.invalid/test"}, "UNSUPPORTED_FIELD", 400),
            ("12 bytes", image(data_uri(b"x" * 257)), "IMAGE_TOO_LARGE", 413),
            ("12 count", image(*([data_uri()] * 3)), "IMAGE_COUNT_EXCEEDED", 413),
            ("12 total", image(*([data_uri(sized_bytes)] * 2)), "IMAGE_TOTAL_TOO_LARGE", 413),
            ("12 PNG side", image(data_uri(dimensions)), "IMAGE_DIMENSIONS_EXCEEDED", 413),
            ("12 PNG area", image(data_uri(area)), "IMAGE_DIMENSIONS_EXCEEDED", 413),
            ("12 JPEG side", image(data_uri(jpeg[:9] + b"\x20\x01" + jpeg[11:], "jpeg")), "IMAGE_DIMENSIONS_EXCEEDED", 413),
            ("12 WebP side", image(data_uri(webp[:24] + b"\x00\x20\x00" + webp[27:], "webp")), "IMAGE_DIMENSIONS_EXCEEDED", 413),
            ("13 JPEG as PNG", image(data_uri(jpeg, "png")), "IMAGE_FORMAT_MISMATCH", 400),
            ("13 PNG as JPEG", image(data_uri(PNG, "jpeg")), "IMAGE_FORMAT_MISMATCH", 400),
            ("13 PNG as WebP", image(data_uri(PNG, "webp")), "IMAGE_FORMAT_MISMATCH", 400),
        )
        for label, fields, reason, expected in cases:
            with self.subTest(label=label):
                status, headers, body = self.post(json.dumps(json.loads(chat()) | fields).encode())
                self.assertEqual((status, json.loads(body).get("error", {}).get("code")), (expected, reason))
                self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 0)
        for mime, fixture in (("jpeg", jpeg), ("webp", webp)):
            status, _, body = self.post(json.dumps(json.loads(chat()) | image(data_uri(fixture, mime))).encode())
            self.assertEqual((status, json.loads(body)["error"]["code"]), (400, "IMAGE_CONTAINER_INVALID"))
        self.assertEqual(self.receipts(), 0)
        for mime, fixture in complete_images():
            with self.subTest(mime=mime):
                self.assertEqual(self.post(json.dumps(json.loads(chat()) | image(data_uri(fixture, mime))).encode())[0], 200)
        self.assertEqual(self.receipts(), 3)

    def test_11_12_13_published_inputs(self):
        self.policy_path = self.write_json(
            "image.json", policy_document() | {"schema_version": "runtime-mvp/1.3", "profile": "multimodal", "cache_isolation": "off"}
        )
        self.start(None)
        cases = json.loads((DEPLOY / "block-b-requests.json").read_text())["cases"]
        for case in cases:
            with self.subTest(case=case["id"]):
                document = case["body"] | {"model": "test-model"}
                status, headers, body = self.post(json.dumps(document).encode(), path=case["route"])
                record = self.final_record(headers["X-Request-ID"])
                reason = case["expected"]["reason_code"]
                if reason == "REQUEST_ALLOWED":
                    self.assertEqual(status, 200)
                    self.assertTrue(record["delivery"]["attempted"])
                else:
                    self.assertEqual(status, 413 if reason == "IMAGE_COUNT_EXCEEDED" else 400)
                    self.assertEqual(json.loads(body)["error"]["code"], reason)
                    self.assertFalse(record["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 1)

    def test_18_revoked_key_denies_new_request(self):
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        path = self.write_json("auth.json", document)
        self.start(path, require_client_auth=True)
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)
        document["principals"][0]["disabled"] = True
        self.write_json("auth-next.json", document).replace(path)
        acknowledged_at = time.monotonic()
        status, headers, body = self.post(chat(), INFERENCE_TOKEN)
        elapsed = time.monotonic() - acknowledged_at
        print(f"18 revocation ACK to 401: {elapsed:.6f} s")
        self.assertEqual((status, json.loads(body)["error"]["code"]), (401, "AUTH_INVALID"))
        request_id = headers["X-Request-ID"]
        self.assertFalse(self.final_record(request_id)["delivery"]["attempted"])
        self.assertNotIn(request_id, {receipt["request_id"] for receipt in self.engine.receipts})
        self.assertEqual(self.receipts(), 1)

    def test_19_error_record_and_evidence_mask_inert_values(self):
        exporter = "block-b-evidence-export-fixture"
        document = auth_document(route_roles={
            CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"], "GET /api/requests/*/evidence": ["exporter"],
        })
        document["principals"].append(
            {"principal_id": "report-exporter", "roles": ["exporter"], "token_sha256": token_digest(exporter)}
        )
        self.start(self.write_json("auth.json", document), require_client_auth=True)
        marker = "block-b-sensitive-placeholder"
        payload = json.dumps(json.loads(chat()) | {"unreviewed_fixture_field": marker}).encode()
        status, headers, error_body = self.post(payload, INFERENCE_TOKEN)
        self.assertEqual(status, 400)
        request_id = headers["X-Request-ID"]
        record = self.final_record(request_id)
        self.assertFalse(record["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 0)
        url = self.url(f"/api/requests/{request_id}/evidence")
        for token, expected in ((INFERENCE_TOKEN, 403), (VIEWER_TOKEN, 403), (exporter, 200)):
            request = Request(url, headers={"Authorization": "Bearer " + token})
            try:
                with urlopen(request, timeout=3) as response:
                    self.assertEqual(response.status, expected)
                    evidence = response.read()
                    self.assertEqual(json.loads(evidence)["request_id"], request_id)
            except HTTPError as error:
                with closing(error):
                    self.assertEqual(error.code, expected)
        from serving_runtime.observation.store import JsonlStore

        event_key = "e" * 64
        JsonlStore(self.data_dir / "observations.jsonl").append({
            "event_key": event_key, "source": "tetragon", "kind": "process_exec",
            "observed_at": "2026-12-06T00:00:00+00:00",
            "process": {"pid": 42}, "pod": {"name": "fixture"},
        })

        def observation(path, token):
            try:
                request = Request(self.url(path), headers={"Authorization": "Bearer " + token})
                with urlopen(request, timeout=3) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                with closing(error):
                    return error.code, json.load(error)

        route = "/api/observations"
        status, summary = observation(route, VIEWER_TOKEN)
        self.assertEqual(status, 200)
        explained, = [row for row in summary["observations"] if row.get("event_key") == event_key]
        self.assertEqual(explained["event_key"], event_key)
        self.assertFalse({"process", "identity", "pod", "binary", "request_attribution"} & explained.keys())
        for token in (INFERENCE_TOKEN, VIEWER_TOKEN):
            self.assertEqual(observation(route + "/evidence", token)[0], 403)
        status, complete = observation(route + "/evidence", exporter)
        self.assertEqual(status, 200)
        raw, = [row for row in complete["observations"] if row.get("event_key") == event_key]
        self.assertEqual((raw["event_key"], raw["process"]["pid"]), (event_key, 42))

        journal = (self.data_dir / "gateway_records.jsonl").read_bytes()
        self.assertEqual(record["request_id"], request_id)
        self.assertIn(request_id.encode(), journal)
        for artifact in (error_body, journal, evidence):
            self.assertNotIn(marker.encode(), artifact)
            self.assertNotIn(INFERENCE_TOKEN.encode(), artifact)


def test_08_09_schema_and_tool_guards():
    fixture = agent_profile.AgentGatewayEndToEndTests()
    names = [f"tool_{index}" for index in range(4)]
    app, engine, received, temporary, _, agent, _ = fixture._run_gateway_scenario(
        enable_auto_tool_choice=False, allowed_tool_names=["get_weather", *names],
    )
    try:
        normal = json.loads(chat())
        def post(fields):
            return fixture._post_chat(app.address[1], agent, normal | fields)

        def format_for(schema):
            return {"response_format": {"type": "json_schema", "json_schema": {"name": "fixture", "schema": schema}}}

        valid_schema = format_for({"type": "object"})
        valid_tools = {"tools": [agent_profile._sample_tool()], "tool_choice": "none"}
        nested = {"type": "string"}
        for _ in range(8):
            nested = {"type": "object", "properties": {"item": nested}}
        status, body = post(valid_schema)
        assert status == 200, body
        assert post(valid_tools)[0] == 200
        for fields, expected in (
            (format_for({"type": 1}), (400, "SCHEMA_INVALID")),
            (format_for(nested), (403, "SCHEMA_TOO_DEEP")),
            ({"structured_outputs": {"json": {"type": 1}}}, (400, "UNSUPPORTED_FIELD")),
            ({"guided_json": {"type": 1}}, (400, "UNSUPPORTED_FIELD")),
            ({"guided_regex": "^[a-z]+$"}, (400, "UNSUPPORTED_FIELD")),
            (format_for({"type": "string", "pattern": "^[a-z]+$"}), (403, "SCHEMA_KEYWORD_NOT_ALLOWED")),
            ({"tools": [agent_profile._sample_tool()] * 5}, (403, "TOOL_COUNT_EXCEEDED")),
            ({"tools": [agent_profile._sample_tool(extra_pad="x" * 4096)]}, (403, "TOOL_DEFINITION_TOO_LARGE")),
            ({"tools": [agent_profile._sample_tool(name, extra_pad="x" * 2250) for name in names]},
             (403, "TOOL_DEFINITION_TOO_LARGE")),
        ):
            before = len(received)
            status, body = post(fields)
            assert (status, body.get("error", {}).get("code")) == expected
            assert len(received) == before
        status, body = post(valid_schema)
        assert status == 200, body
        assert post(valid_tools)[0] == 200
        assert len(received) == 4
    finally:
        app.stop()
        engine.shutdown()
        engine.server_close()
        temporary.cleanup()

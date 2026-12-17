"""M-a Gateway acceptance, pre-decode budgets, and audit boundaries."""

import base64
import json
from dataclasses import replace
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from serving_runtime.gateway.agent_audit import AuditDigestKey
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.request_flow import RequestFlow
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.relay import engine_error, relay_payload
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.enforcement.cilium import engine_egress
from serving_runtime.enforcement.intent import load_intent
from serving_runtime.target.launch_settings import REVIEWED_IMAGES, comparison_rows, observe, validate_settings
from test_field_switches import load, validate


RUNTIME = Path(__file__).resolve().parents[1]
MA_DEPLOY = RUNTIME / "deploy" / "multimodal"


PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jR2sAAAAASUVORK5CYII="
)


def complete_images():
    import json
    fixtures = json.loads((Path(__file__).parent / "fixtures/valid-images.json").read_text())
    return [(mime, base64.b64decode(value)) for mime, value in fixtures.items()]


def data_uri(image=PNG, mime="png"):
    return "data:image/" + mime + ";base64," + base64.b64encode(image).decode("ascii")


def messages(*urls):
    return [{"role": "user", "content": [
        {"type": "text", "text": "Describe the image."},
        *({"type": "image_url", "image_url": {"url": url}} for url in urls),
    ]}]


class MultimodalFieldsTests(unittest.TestCase):
    def test_profile_off_keeps_existing_image_rejection(self):
        result = validate(load(), messages=messages(data_uri()))
        self.assertEqual(result.reason_code, "INVALID_MESSAGES")

    def test_image_alias_and_explicit_switch_accept_the_same_png(self):
        explicit = load(field_opening={"multimodal": {"enabled": True}})
        result = validate(load(profile="multimodal"), messages=messages(data_uri()))
        self.assertEqual(result, validate(explicit, messages=messages(data_uri())))
        self.assertEqual(result.result, "ALLOWED")

    def test_allowlisted_mimes_and_magic_mismatch(self):
        cases = [
            ("png", PNG), ("jpeg", bytes.fromhex("ffd8 ffc0 0008 08 0001 0001 00")),
            ("webp", bytes.fromhex("52494646 16000000 57454250 56503858 0a000000 00000000000000000000")),
        ]
        policy = load(profile="multimodal")
        for mime, image in cases[1:]:
            result = validate(policy, messages=messages(data_uri(image, mime)))
            self.assertEqual(result.reason_code, "IMAGE_CONTAINER_INVALID")
        for mime, image in complete_images():
            self.assertEqual(validate(policy, messages=messages(data_uri(image, mime))).result, "ALLOWED")
        for url, reason in (
            (data_uri(b"inert text"), "IMAGE_FORMAT_MISMATCH"),
            (data_uri(PNG, "gif"), "IMAGE_MIME_UNSUPPORTED"),
            ("data:image/png;base64,@@@@", "IMAGE_BASE64_INVALID"),
            ("data:image/png,not-base64", "IMAGE_DATA_URI_INVALID"),
        ):
            self.assertEqual(validate(policy, messages=messages(url)).reason_code, reason)

    def test_all_budgets_gate_decoding(self):
        # Both images would individually fit the aggregate budget. Check the
        # second before decoding the first.
        for options, urls, reason in (
            ({"max_image_bytes": len(PNG) - 1}, [data_uri()], "IMAGE_TOO_LARGE"),
            ({"max_images": 1}, [data_uri()] * 2, "IMAGE_COUNT_EXCEEDED"),
            ({"max_total_bytes": 2 * len(PNG) - 1}, [data_uri()] * 2, "IMAGE_TOTAL_TOO_LARGE"),
        ):
            policy = load(field_opening={"multimodal": {"enabled": True, **options}})
            self.assertTrue(policy.ok, policy.error_message)
            with patch("base64.b64decode", side_effect=AssertionError("decoded before checking limits")):
                self.assertEqual(validate(policy, messages=messages(*urls)).reason_code, reason)

    def test_gateway_early_rejection_on_both_backend_routes(self):
        for kind in ("vllm", "sglang"):
            flow = object.__new__(RequestFlow)
            backend = replace(
                BackendConfig.mock(("127.0.0.1", 8000)), kind=kind, model_map={"test-model": "vision-model"}
            )
            flow._backend = backend
            flow._relay = SimpleNamespace(audit_digest_key=AuditDigestKey("configured", b"x" * 32))
            flow.finish_without_relay = Mock()
            policy = load(profile="multimodal")
            for url, expected in (
                ("http://example.invalid/image.png", "IMAGE_HTTP_URL_DENIED"),
                ("https://example.invalid/image.png", "IMAGE_HTTP_URL_DENIED"),
                ("file:///nonexistent/byul-fixture.png", "IMAGE_FILE_URL_DENIED"),
                ("ftp://example.invalid/image.png", "IMAGE_URL_SCHEME_DENIED"),
                (data_uri(b"inert text"), "IMAGE_FORMAT_MISMATCH"),
                (data_uri(b"x" * 2048), "IMAGE_TOO_LARGE"),
                ([data_uri()] * 5, "IMAGE_COUNT_EXCEEDED"),
                (data_uri(), "REQUEST_ALLOWED"),
            ):
                parts = messages(*(url if isinstance(url, list) else [url]))
                if expected == "IMAGE_TOO_LARGE":
                    policy = load(field_opening={"multimodal": {"enabled": True, "max_image_bytes": 1024}})
                else:
                    policy = load(profile="multimodal")
                request = {"model": "test-model", "messages": parts}
                body = json.dumps(request).encode()
                response = Mock()
                response.read_request_body.return_value = body
                response.request_header.return_value = "application/json"
                flow.finish_without_relay.reset_mock()
                validated = flow._read_validated_request(response, "r", len(body), policy, "chat")
                if expected != "REQUEST_ALLOWED":
                    self.assertIsNone(validated)
                    decision = flow.finish_without_relay.call_args.args[2]
                    self.assertEqual(decision.reason_code, expected)
                    self.assertNotIn(str(url), decision.message)
                else:
                    flow.finish_without_relay.assert_not_called()
                    decision, forwarded, _stream = validated
                    self.assertEqual(forwarded, request)
                    self.assertEqual(json.loads(relay_payload(backend, forwarded, decision, stream=False))["messages"], parts)
                    tokenizer = EngineClient(backend, 1)
                    with patch.object(tokenizer, "request", return_value=(200, {}, b'{"count":4}')) as upstream:
                        self.assertEqual(tokenizer.count_input_tokens("r", parts, "vision-model"), 4)
                    self.assertEqual(json.loads(upstream.call_args.kwargs["body"])["messages"], parts)
                    meta = decision.image_meta
                    self.assertEqual(set(meta), {"count", "total_bytes", "images"})
                    self.assertEqual(meta["total_bytes"], len(PNG))
                    self.assertEqual(set(meta["images"][0]), {"bytes", "hmac_sha256"})
                    self.assertEqual(len(meta["images"][0]["hmac_sha256"]), 64)
                    self.assertNotIn(data_uri(), json.dumps(meta))
                    failed = engine_error(503, "ENGINE", "failed", decision)
                    self.assertEqual(failed.image_meta, meta)
                    with tempfile.TemporaryDirectory() as tmp:
                        records = RequestRecords(tmp, "session", lambda: policy, kind)
                        record = records.build(
                            "final", "r", failed, attempted=True, backend_receipt="unknown",
                            response="failed", error_code="ENGINE",
                        )
                    self.assertEqual(record["request"]["images"], meta)
                    self.assertNotIn(data_uri(), json.dumps(record))

    def test_context_denial_persists_validated_image_summary(self):
        policy = load(profile="multimodal", max_context_tokens=128)
        document = {"model": "test-model", "messages": messages(data_uri())}
        body = json.dumps(document).encode()
        response = Mock()
        response.read_request_body.return_value = body
        response.request_header.return_value = "application/json"
        flow = object.__new__(RequestFlow)
        flow._backend = BackendConfig.mock(("127.0.0.1", 1))
        flow._relay = Mock(request_deadline_s=5, audit_digest_key=AuditDigestKey("configured", b"x" * 32))
        flow._engine_client = Mock()
        flow._engine_client.count_input_tokens.return_value = 128
        flow._engine_client.receipt_not_queried.return_value = "not_queried"
        with tempfile.TemporaryDirectory() as tmp:
            flow._records = RequestRecords(tmp, "session", lambda: policy, "mock")
            decision, parsed, stream = flow._read_validated_request(response, "r", len(body), policy, "chat")
            prepared = SimpleNamespace(
                policy_snapshot=policy, decision=decision, document=parsed, stream=stream,
                cache_salt=None, pod_dispatch=None,
            )
            call = SimpleNamespace(response=response, request_id="r", request_kind="chat")
            flow._start_request(call, prepared, time.monotonic())
            record = json.loads((Path(tmp) / "gateway_records.jsonl").read_text())
        flow._engine_client.count_input_tokens.assert_called_once()
        self.assertEqual(record["phase"], "final")
        self.assertEqual(record["decision"]["reason_code"], "CONTEXT_LIMIT_EXCEEDED")
        self.assertEqual(record["decision"]["http_status"], 403)
        self.assertFalse(record["delivery"]["attempted"])
        self.assertEqual(record["request"]["images"], decision.image_meta)
        self.assertEqual(record["request"]["images"]["total_bytes"], len(PNG))
        self.assertEqual(len(record["request"]["images"]["images"][0]["hmac_sha256"]), 64)
        self.assertNotIn(data_uri(), json.dumps(record))

    def test_vllm_observed_media_controls_report_drift(self):
        expected = validate_settings(json.loads((MA_DEPLOY / "launch-settings.json").read_text())["vllm"])
        options = ["--allowed-local-media-path=", '--limit-mm-per-prompt={"image":4,"video":0,"audio":0}']
        for extra, state in (([], "match"), (["--allowed-media-domains", "example.invalid"], "drift")):
            obs = observe({"command": ["vllm", "serve"], "args": options + extra}, "vllm", image_digest=REVIEWED_IMAGES["vllm"])
            rows = comparison_rows(expected, {"state": "ok", "last_value": {"launch_settings": obs}}, "vllm")
            states = {row["field"]: row["state"] for row in rows}
            self.assertEqual(states["launch_settings.allowed_media_domains_configured"], state)
            self.assertEqual(states["launch_settings.limit_mm_per_prompt"], "match")

    def test_sglang_pinned_option_spelling_and_drift(self):
        expected = validate_settings(json.loads((MA_DEPLOY / "launch-settings.json").read_text())["sglang"])
        command = ["python3", "-m", "sglang.launch_server", "--enable-multimodal"]
        for options, state in (
            (['--limit-mm-data-per-request={"image":4,"video":0,"audio":0}'], "match"),
            (['--limit-mm-data-per-request={"image":5,"video":0,"audio":0}'], "drift"),
        ):
            obs = observe({"command": command, "args": options}, "sglang", image_digest=REVIEWED_IMAGES["sglang"])
            rows = comparison_rows(expected, {"state": "ok", "last_value": {"launch_settings": obs}}, "sglang")
            states = {row["field"]: row["state"] for row in rows}
            self.assertEqual(states["launch_settings.allowed_local_media_path_configured"], "not_applicable")
            self.assertEqual(states["launch_settings.allowed_media_domains_configured"], "match")
            self.assertEqual(states["launch_settings.limit_mm_per_prompt"], state)

    def test_multimodal_egress_is_explicitly_denied_for_engine_pods(self):
        base = engine_egress(load_intent(RUNTIME / "lab" / "gpu-lab" / "intent.aws-lab.json"))
        self.assertEqual(base["spec"]["egress"], [{}])
        policy = json.loads((MA_DEPLOY / "engine-egress.json").read_text())
        self.assertEqual(policy["kind"], "CiliumNetworkPolicy")
        self.assertEqual(policy["metadata"]["namespace"], "serving-lab")
        self.assertEqual(policy["spec"], {
            "endpointSelector": {"matchLabels": {"app": "serving-engine", "byul.io/multimodal": "true"}},
            "egressDeny": [{"toEntities": ["all"]}],
        })


def test_image_without_dimensions_is_rejected():
    result = validate(load(profile="multimodal"), messages=messages(data_uri(b"\x89PNG\r\n\x1a\n")))
    assert result.reason_code == "IMAGE_DIMENSIONS_INVALID"

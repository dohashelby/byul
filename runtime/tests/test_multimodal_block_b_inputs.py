"""Check the handoff fixture without sending any Block B requests."""

import base64
import hmac
import json
from pathlib import Path
import unittest

from serving_runtime.gateway.agent_audit import AuditDigestKey
from serving_runtime.gateway.validator import validate_request
from serving_runtime.policy.policy import policy_feature_status
from test_field_switches import load, validate


DEPLOY = Path(__file__).resolve().parents[1] / "deploy/multimodal"


class BlockBInputsTests(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads((DEPLOY / "block-b-requests.json").read_text())["cases"]
        self.normal = next(row for row in self.cases if row["id"] == "M-OK")

    def test_block_b_inputs_cover_the_planned_matrix(self):
        cases = self.cases
        expected = {
            "M-OK": ({"vllm", "sglang"}, "REQUEST_ALLOWED"),
            "M-11": ({"vllm"}, "IMAGE_HTTP_URL_DENIED"),
            "M-12": ({"vllm"}, "IMAGE_COUNT_EXCEEDED"),
            "M-13": ({"vllm"}, "IMAGE_FORMAT_MISMATCH"),
            "M-SGL-FILE": ({"sglang"}, "IMAGE_FILE_URL_DENIED"),
        }
        self.assertEqual(len(cases), len(expected))
        actual = {row["id"]: (set(row["engines"]), row["expected"]["reason_code"]) for row in cases}
        self.assertEqual(actual, expected)

        urls_by_id = {}
        for row in cases:
            self.assertEqual(row["route"], "/v1/chat/completions")
            self.assertEqual(row["body"]["model"], "REPLACE_WITH_APPROVED_GATEWAY_MODEL_ALIAS")
            self.assertFalse(row["body"]["stream"])
            self.assertEqual(row["status"], "pending")
            urls_by_id[row["id"]] = [
                part["image_url"]["url"]
                for msg in row["body"]["messages"]
                for part in msg["content"]
                if part["type"] == "image_url"
            ]
        (good,) = urls_by_id["M-OK"]
        self.assertTrue(base64.b64decode(good.split(",", 1)[1], validate=True).startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(urls_by_id["M-12"], [good] * 5)
        self.assertEqual(urls_by_id["M-11"], ["https://example.invalid/byul-image.png"])
        self.assertEqual(urls_by_id["M-SGL-FILE"], ["file:///nonexistent/byul-fixture.png"])
        (mismatch,) = urls_by_id["M-13"]
        self.assertEqual(base64.b64decode(mismatch.split(",", 1)[1], validate=True), b"BYUL format fixture")

    def test_normal_png_matches_the_handoff_audit_expectation(self):
        normal = self.normal
        expected = normal["expected"]["image_audit"]
        body = {**normal["body"], "model": "test-model"}
        url = body["messages"][0]["content"][1]["image_url"]["url"]
        image = base64.b64decode(url.split(",", 1)[1], validate=True)
        key = b"x" * 32
        result = validate_request(
            json.dumps(body).encode(), "application/json", load(profile="multimodal"),
            audit_digest_key=AuditDigestKey("configured", key),
        )
        self.assertEqual(result.reason_code, normal["expected"]["reason_code"])
        self.assertTrue(expected["hmac_sha256_required"])
        self.assertEqual(result.image_meta, {
            "count": expected["count"],
            "total_bytes": expected["total_bytes"],
            "images": [{
                "bytes": len(image),
                "hmac_sha256": hmac.digest(key, b"serving-runtime/chat-image/v1\x00" + image, "sha256").hex(),
            }],
        })

    def test_tools_and_image_are_allowed_in_request_validation_and_outside_tested_combinations(self):
        state = load(field_opening={"tools": {"enabled": True}, "multimodal": {"enabled": True}})
        tools = [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}]
        decision = validate(state, messages=self.normal["body"]["messages"], tools=tools, tool_choice="none")
        self.assertEqual(decision.reason_code, "REQUEST_ALLOWED")
        self.assertFalse(policy_feature_status(state.policy)["tested_combination"])

    def test_image_detail_stays_unsupported(self):
        messages = self.normal["body"]["messages"]
        messages[0]["content"][1]["image_url"]["detail"] = "auto"
        decision = validate(load(profile="multimodal"), messages=messages)
        self.assertEqual((decision.http_status, decision.reason_code), (400, "IMAGE_PART_INVALID"))

"""Check the handoff fixture without sending any Block B requests."""

import base64
import json
from pathlib import Path
import unittest


class BlockBInputsTests(unittest.TestCase):
    def test_block_b_inputs_cover_the_planned_matrix(self):
        deploy = Path(__file__).resolve().parents[1] / "deploy/multimodal"
        cases = json.loads((deploy / "block-b-requests.json").read_text())["cases"]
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

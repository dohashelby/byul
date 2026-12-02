from argparse import Namespace
from collections import Counter
from copy import deepcopy
import unittest

from labtools import env_s_benchmark as bench
from labtools.env_s_gpu_metrics import gauges


class EnvironmentSMeasurements(unittest.TestCase):
    def test_prompt_mix_has_history_and_fixed_caps(self):
        batch = [bench.workload(i, "test-model", True, "stream") for i in range(10)]
        self.assertEqual(Counter(row["max_tokens"] for row in batch), {128: 5, 160: 3, 256: 2})
        for row in batch:
            if row["max_tokens"] == 160:
                self.assertEqual([m["role"] for m in row["messages"]], ["user", "assistant", "user"])
        self.assertNotEqual(batch[0], bench.workload(0, "test-model", True, "warmup"))

    def test_comparison_preserves_pairs_and_errors(self):
        def request(url, payload, *, stream, timeout_s, bearer_token):
            self.assertIsNone(bearer_token)
            return {"success": True, "http_status": 200, "request_id": "example", "error_code": None,
                    "error_source": None, "output_tokens": 2, "e2e_ms": 2, "ttft_ms": 1 if stream else None}

        args = Namespace(route="direct", placement="same-node", plugin="off", campaign="smoke", block=1,
                         count=10, token_env_file=None, url="http://localhost", model="test-model",
                         gateway_digest="gw", engine_digest="engine", model_revision="rev", context_length=2048, concurrency=2)
        direct = bench.measure(args, request)
        self.assertEqual(len(direct["requests"]), 30)
        second = deepcopy(direct)
        second["route"] = "byul"
        result = bench.compare([direct, second])
        self.assertEqual(len(result["missing"]), 34)
        self.assertFalse(result["complete_matrix"])
        self.assertEqual(result["pairs"][0]["ttft_p95_increase_pct"], 0)
        self.assertIn("수집 2/36", bench.markdown([direct, second], result))
        full = [dict(direct, block=b, placement=p, plugin=a, route=r)
                for b in (1, 2, 3) for p in bench.PLACEMENTS for a in bench.PLUGINS for r in bench.ROUTES]
        matrix = bench.compare(full)
        self.assertTrue(matrix["complete_matrix"])
        self.assertEqual(Counter(row["axis"] for row in matrix["pairs"]), {"route": 24, "placement": 18, "plugin": 18})
        second["phases"]["warmup"]["errors"] = 1
        self.assertEqual(bench.compare([direct, second])["pairs"][0]["status"], "request_errors")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            bench.compare([direct, direct])
        second["context_length"] = 2112
        with self.assertRaisesRegex(ValueError, "controlled"):
            bench.compare([direct, second])
        args.route, args.token_env_file = "tetragon", "a-token-file"
        with self.assertRaisesRegex(ValueError, "token"):
            bench.measure(args, request)

    def test_scrape_requires_one_numeric_typed_gauge(self):
        raw = b'# TYPE running gauge\nrunning{engine="0"} 0\n# TYPE used gauge\nused 0.15\n'
        self.assertEqual(gauges(raw, "running", "used"), {"running": 0, "kv_fraction": .15})
        for invalid in (raw.replace(b"0.15", b"NaN"), raw.replace(b"0.15", b"3.1"),
                        raw.replace(b"used gauge", b"used counter"), raw + b'used{engine="1"} 0\n'):
            self.assertIsNone(gauges(invalid, "running", "used")["kv_fraction"])
        self.assertEqual(gauges(b"", "running", "used"), {"running": None, "kv_fraction": None})


if __name__ == "__main__":
    unittest.main()

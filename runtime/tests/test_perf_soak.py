import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from labtools.perf_compare import Mode, PerfPlan
from labtools.perf_soak import SOAK_SECONDS, record_soak


class SoakTests(TestCase):
    def test_rotates_workload_and_marks_full_monotonic_duration(self):
        plan = PerfPlan(
            "plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
            ("first", "second", "third"), "input", "file", 8, None, 1, 1, 1,
        )
        checkpoints = iter([0, 0, 0, 1, 1, 1, SOAK_SECONDS, SOAK_SECONDS, SOAK_SECONDS])
        requests = []

        def measure(url, payload, *, stream, timeout_s):
            requests.append((payload["messages"][0]["content"], stream))
            return {
                "http_status": 200, "success": True, "error_code": None,
                "output_tokens": 1, "e2e_ms": 1.0, "ttft_ms": None,
            }

        with TemporaryDirectory() as directory:
            out = Path(directory) / "soak.jsonl"
            record_soak(
                plan, mode="B2", batch_size=2, release_sha256="release", output_path=out,
                monotonic=lambda: next(checkpoints), request_function=measure,
            )
            entries = [json.loads(row) for row in out.read_text().splitlines()]
            with self.assertRaises(FileExistsError):
                record_soak(plan, mode="B2", batch_size=2, release_sha256="release", output_path=out)

        self.assertEqual(
            requests,
            [("first", False), ("second", False), ("third", True), ("first", True)],
        )
        self.assertEqual([entry["type"] for entry in entries], ["start", "batch", "batch", "end"])
        self.assertEqual(entries[-1]["elapsed_s"], 259200)
        self.assertEqual(entries[1]["successful"], 2)
        self.assertNotIn("first", json.dumps(entries))

    def test_interruption_keeps_partial_evidence_without_completion(self):
        plan = PerfPlan(
            "plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
            ("sample",), "input", "file", 8, None, 1, 1, 1,
        )
        calls = 0

        def measure(url, payload, *, stream, timeout_s):
            nonlocal calls
            calls += 1
            if calls > 1:
                raise RuntimeError("interrupted test")
            return {
                "http_status": 200, "success": True, "error_code": None,
                "output_tokens": 1, "e2e_ms": 1.0, "ttft_ms": None,
            }

        with TemporaryDirectory() as directory:
            out = Path(directory) / "partial.jsonl"
            with self.assertRaisesRegex(RuntimeError, "interrupted test"):
                record_soak(
                    plan, mode="B2", batch_size=1, release_sha256="release", output_path=out,
                    request_function=measure,
                )
            entries = [json.loads(row) for row in out.read_text().splitlines()]

        self.assertEqual([entry["type"] for entry in entries], ["start", "batch"])

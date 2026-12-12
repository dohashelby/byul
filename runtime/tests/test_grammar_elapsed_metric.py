"""Grammar compilation can spend CPU in native worker threads outside the hook thread."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest

from serving_runtime.audit_plugin.context import request_context
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks
from serving_runtime.observation.plugin_attribution import query_stage_latency_window


def _iso(base: datetime, seconds: float) -> str:
    return (base + timedelta(seconds=seconds)).isoformat()


class GrammarElapsedMetricTests(unittest.TestCase):
    def test_xgrammar_shape_worker_threads_raise_request_elapsed_metric_not_calling_thread_cpu(self) -> None:
        def _worker_cpu(ms: int) -> None:
            end = time.thread_time_ns() + ms * 1_000_000
            while time.thread_time_ns() < end:
                pass

        class StubManager:
            def _create_grammar(self, request):
                schema = request.structured_output_request.structured_output_key
                # The candidate's bounded string forces native worker work; this
                # pool models xgrammar's threads, not its grammar implementation.
                work_ms = 140 if schema["properties"]["value"].get("minLength") == 100 else 1
                with ThreadPoolExecutor(max_workers=2) as pool:
                    pool.submit(_worker_cpu, work_ms).result()
                return schema

        class Request:
            def __init__(self, rid: str, length: int):
                self.request_id = rid
                self.structured_output_request = type("Structured", (), {
                    "structured_output_key": {"type": "object", "properties": {
                        "value": {"type": "string", "minLength": length, "maxLength": length}
                    }, "required": ["value"], "additionalProperties": False}
                })()

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "engine_audit.api.pid1.jsonl"
            writer = AuditSpanWriter(path, options=WriterOptions(async_write=False))
            try:
                install_audit_hooks([HookSpec(target=StubManager, attr_name="_create_grammar",
                                              stage="grammar_compile")], writer)
                manager = StubManager()
                for rid, length in (("chatcmpl-normal", 1), ("chatcmpl-candidate", 100)):
                    with request_context(rid):
                        manager._create_grammar(Request(rid, length))
            finally:
                writer.close()
            rows = {r["request_id"]: r for r in map(json.loads, path.read_text().splitlines())}
            normal, candidate = rows["chatcmpl-normal"], rows["chatcmpl-candidate"]
            self.assertLess(normal["elapsed_ns"], 100_000_000)
            self.assertGreaterEqual(candidate["elapsed_ns"], 100_000_000)
            self.assertGreater(candidate["elapsed_ns"], normal["elapsed_ns"] * 5)
            self.assertLess(candidate["cpu_ns"], 100_000_000)

    def test_17_1_uses_grammar_elapsed_as_candidate_evidence_without_cpu_sole_claim(self) -> None:
        base = datetime(2026, 12, 3, 4, 0, tzinfo=timezone.utc)
        normal, candidate = "1" * 32, "2" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "engine_audit.api.pid1.jsonl"
            rows = []
            for rid, elapsed_ns in ((normal, 300_000), (candidate, 200_000_000)):
                rows.append({"stage": "grammar_compile", "request_id": f"chatcmpl-{rid}",
                             "gateway_request_id": rid, "pid": 1, "tid": 2,
                             "start_wall": _iso(base, 2), "end_wall": _iso(base, 2 + elapsed_ns / 1e9),
                             "start_mono_ns": 1_000_000_000, "end_mono_ns": 1_000_000_000 + elapsed_ns,
                             "cpu_ns": 800_000, "elapsed_ns": elapsed_ns})
            path.write_text("\n".join(map(json.dumps, rows)) + "\n")
            gw = []
            for rid in (normal, candidate):
                gw.extend(({"request_id": rid, "phase": "started", "recorded_at": _iso(base, 0)},
                           {"request_id": rid, "phase": "final", "recorded_at": _iso(base, 10),
                            "upstream_request_id": f"chatcmpl-{rid}"}))
            clock = {"schema_version": "runtime-node-clock-sample/1.0", "node": "gpu-1",
                     "gateway_observation_session_id": "3" * 32, "evidence_sha256": "a" * 64,
                     "valid_from": _iso(base, 0), "sampled_at": _iso(base, 3),
                     "valid_until": _iso(base, 10), "offset_lower_ms": -50, "offset_upper_ms": 50}
            result = query_stage_latency_window(gw, Path(tmpdir), start_at=_iso(base, 2),
                                                end_at=_iso(base, 3), min_stage_duration_ms=100,
                                                clock_sample=clock)
            self.assertEqual(result["verdict"], "candidate_set")
            self.assertEqual(result["reason"], "elapsed_only_cpu_unconfirmed")
            self.assertIsNone(result["sole_request"])
            self.assertEqual([c["request_id"] for c in result["candidates"]], [candidate])
            self.assertEqual(result["matched_stages"][0]["metric"], "grammar_elapsed")
            self.assertEqual(result["matched_stages"][0]["elapsed_ms"], 200.0)


if __name__ == "__main__":
    unittest.main()

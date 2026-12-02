"""Tests for Phase 2 Item 2: per-request resource usage on vLLM v1 finish path + process memory sampling."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions


class _FakeTensor:
    def __init__(self, nbytes: int) -> None:
        self.nbytes = nbytes


class ResourceUsageTests(unittest.TestCase):
    def test_scheduler_free_request_records_tokens_peak_kv_blocks_media_and_ids(self) -> None:
        from serving_runtime.audit_plugin.resource_usage import install_resource_usage_hooks

        class StubBlocks:
            def __init__(self, ids: list[list[int]]) -> None:
                self._ids = ids

            def get_block_ids(self) -> list[list[int]]:
                return self._ids

        class StubKVCacheManager:
            def __init__(self) -> None:
                self._blocks: dict[str, list[list[int]]] = {}

            def allocate_slots(self, request, num_new_tokens, *args, **kwargs):
                count = max(1, num_new_tokens // 16)
                self._blocks[request.request_id] = [list(range(count))]
                return StubBlocks(self._blocks[request.request_id])

            def get_blocks(self, request_id: str):
                return StubBlocks(self._blocks.get(request_id, [[]]))

            def free(self, request) -> None:
                self._blocks.pop(request.request_id, None)

        class StubScheduler:
            def __init__(self) -> None:
                self.kv_cache_manager = StubKVCacheManager()

            def _free_request(self, request, *args, **kwargs):
                self.kv_cache_manager.free(request)
                return None

        fake_modules = {
            "vllm": types.ModuleType("vllm"),
            "vllm.v1": types.ModuleType("vllm.v1"),
            "vllm.v1.core": types.ModuleType("vllm.v1.core"),
            "vllm.v1.core.sched": types.ModuleType("vllm.v1.core.sched"),
            "vllm.v1.core.sched.scheduler": types.ModuleType("vllm.v1.core.sched.scheduler"),
            "vllm.v1.core.kv_cache_manager": types.ModuleType("vllm.v1.core.kv_cache_manager"),
        }
        fake_modules["vllm.v1.core.sched.scheduler"].Scheduler = StubScheduler
        fake_modules["vllm.v1.core.kv_cache_manager"].KVCacheManager = StubKVCacheManager

        saved = {k: sys.modules.get(k) for k in fake_modules}
        sys.modules.update(fake_modules)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "engine_audit.core.pid1.jsonl"
                writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=False))
                try:
                    installed = install_resource_usage_hooks(writer)
                    self.assertIn("Scheduler._free_request", installed)
                    self.assertIn("KVCacheManager.allocate_slots", installed)

                    sched = StubScheduler()
                    req1 = types.SimpleNamespace(
                        request_id="chatcmpl-gw-res-001-a1b2c3d4",
                        external_req_id="chatcmpl-gw-res-001",
                        num_prompt_tokens=320,
                        num_output_tokens=96,
                        mm_features=[
                            types.SimpleNamespace(data={"pixel_values": _FakeTensor(4096)}),
                            types.SimpleNamespace(data=b"x" * 8192),
                        ],
                        status="FINISHED_STOPPED",
                    )
                    # Peak allocation = 18 blocks (18 * 16 = 288), then later shrunk to 10 blocks
                    sched.kv_cache_manager.allocate_slots(req1, 288)
                    sched.kv_cache_manager._blocks[req1.request_id] = [list(range(10))]
                    sched._free_request(req1)

                    # Second request: no allocate_slots call, fallback to get_blocks & suffix-stripped external ID
                    req2 = types.SimpleNamespace(
                        request_id="chatcmpl-gw-res-002-deadbeef",
                        prompt_token_ids=[1] * 64,
                        output_token_ids=[2] * 16,
                        mm_features=[],
                        status="FINISHED_LENGTH_CAPPED",
                    )
                    sched.kv_cache_manager._blocks[req2.request_id] = [list(range(5))]
                    sched._free_request(req2)
                finally:
                    writer.close()

                rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
                res_rows = [r for r in rows if r.get("record_kind") == "request_resource"]
                self.assertEqual(len(res_rows), 2)

                r1 = res_rows[0]
                self.assertEqual(r1["request_id"], "chatcmpl-gw-res-001-a1b2c3d4")
                self.assertEqual(r1["external_request_id"], "chatcmpl-gw-res-001")
                self.assertEqual(r1["gateway_request_id"], "gw-res-001")
                self.assertEqual(r1["input_tokens"], 320)
                self.assertEqual(r1["output_tokens"], 96)
                self.assertEqual(r1["max_kv_blocks"], 18)
                self.assertEqual(r1["media_count"], 2)
                self.assertEqual(r1["media_bytes"], 12288)

                r2 = res_rows[1]
                self.assertEqual(r2["request_id"], "chatcmpl-gw-res-002-deadbeef")
                self.assertEqual(r2["external_request_id"], "chatcmpl-gw-res-002")
                self.assertEqual(r2["gateway_request_id"], "gw-res-002")
                self.assertEqual(r2["input_tokens"], 64)
                self.assertEqual(r2["output_tokens"], 16)
                self.assertEqual(r2["max_kv_blocks"], 5)
                self.assertEqual(r2["media_count"], 0)
                self.assertEqual(r2["media_bytes"], 0)
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_process_memory_sampler_writes_periodic_rss_samples(self) -> None:
        from serving_runtime.audit_plugin.resource_usage import ProcessMemorySampler

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "engine_audit.core.pid2.jsonl"
            writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=False))
            sampler = ProcessMemorySampler(writer, interval_s=0.05)
            try:
                sampler.start()
                time.sleep(0.18)
            finally:
                sampler.stop()
                writer.close()

            rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            mem_rows = [r for r in rows if r.get("record_kind") == "process_memory"]
            self.assertGreaterEqual(len(mem_rows), 1)
            self.assertGreater(mem_rows[0]["rss_bytes"], 0)
            self.assertIsInstance(mem_rows[0]["pid"], int)
            self.assertTrue(mem_rows[0]["wall"])


if __name__ == "__main__":
    unittest.main()

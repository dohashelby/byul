"""Tests for async stage worker-thread CPU isolation, cpu_ns=null handling, and relay-gaps corrupt lines."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest

from serving_runtime.audit_plugin.context import request_context
from serving_runtime.audit_plugin.plugin import (
    AuditSpanWriter,
    HookSpec,
    WriterOptions,
    install_audit_hooks,
)
from serving_runtime.audit_plugin.vllm_hooks import install_make_async_context_propagation
from serving_runtime.observation.plugin_attribution import query_stage_latency_window
from serving_runtime.observation.window_reader import read_engine_audit_window


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


def _burn_thread_cpu(target_ms: float) -> int:
    end_ns = time.thread_time_ns() + int(target_ms * 1_000_000)
    acc = 0
    while time.thread_time_ns() < end_ns:
        acc += 1
    return acc


class AsyncCpuIsolationTests(unittest.TestCase):
    def test_async_stage_cpu_ns_isolates_concurrent_requests_and_captures_make_async_worker_cpu(self) -> None:
        # Build a realistic fake vllm.utils.async_utils.make_async backed by asyncio.to_thread
        async_utils_mod = types.ModuleType("vllm.utils.async_utils")

        def _base_make_async(func):
            async def _wrapped(*args, **kwargs):
                return await asyncio.to_thread(func, *args, **kwargs)

            return _wrapped

        async_utils_mod.make_async = _base_make_async

        fake_mods = {
            "vllm": types.ModuleType("vllm"),
            "vllm.utils": types.ModuleType("vllm.utils"),
            "vllm.utils.async_utils": async_utils_mod,
        }
        saved = {k: sys.modules.get(k) for k in fake_mods}
        sys.modules.update(fake_mods)
        try:
            wrapped_mods = install_make_async_context_propagation()
            self.assertIn("vllm.utils.async_utils", wrapped_mods)
            make_async = async_utils_mod.make_async

            def _light_template(text: str) -> str:
                return f"rendered:{text}"

            def _heavy_template(text: str) -> str:
                _burn_thread_cpu(40.0)
                return f"heavy:{text}"

            light_async = make_async(_light_template)
            heavy_async = make_async(_heavy_template)

            class StubRenderer:
                async def render_chat_request(self, mode: str) -> str:
                    if mode == "A":
                        # Request A does tiny worker work, then awaits while B burns event-loop CPU!
                        res = await light_async("hello")
                        await asyncio.sleep(0.06)
                        return res
                    # Request B burns 35ms on the event loop thread AND 40ms in make_async worker thread!
                    _burn_thread_cpu(35.0)
                    return await heavy_async("evil")

            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "engine_audit.api.pid1.jsonl"
                writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=False))
                try:
                    install_audit_hooks(
                        [HookSpec(target=StubRenderer, attr_name="render_chat_request", stage="chat_template_render")],
                        writer,
                    )
                    renderer = StubRenderer()

                    async def _run_both() -> None:
                        async def _req_a() -> str:
                            with request_context("chatcmpl-req-a"):
                                return await renderer.render_chat_request("A")

                        async def _req_b() -> str:
                            with request_context("chatcmpl-req-b"):
                                await asyncio.sleep(0.005)
                                return await renderer.render_chat_request("B")

                        await asyncio.gather(_req_a(), _req_b())

                    asyncio.run(_run_both())
                finally:
                    writer.close()

                rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
                by_req = {r["request_id"]: r for r in rows}
                self.assertIn("chatcmpl-req-a", by_req)
                self.assertIn("chatcmpl-req-b", by_req)

                cpu_a = by_req["chatcmpl-req-a"]["cpu_ns"]
                cpu_b = by_req["chatcmpl-req-b"]["cpu_ns"]
                # Request A must NOT include Request B's 35ms event-loop CPU!
                self.assertIsNotNone(cpu_a)
                self.assertLess(cpu_a, 15_000_000, f"Request A cpu_ns polluted by B's event-loop CPU: {cpu_a}")
                # Request B must capture its 40ms worker-thread template compute!
                self.assertIsNotNone(cpu_b)
                self.assertGreaterEqual(cpu_b, 30_000_000, f"Request B missed worker-thread CPU: {cpu_b}")
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_cpu_ns_null_never_produces_sole_verdict_in_17_1(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "chat_template_render",
                        "request_id": f"chatcmpl-{req_a}",
                        "gateway_request_id": req_a,
                        "pid": 10,
                        "tid": 11,
                        "start_wall": _iso(base, 2.0),
                        "end_wall": _iso(base, 4.0),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 3_000_000_000,
                        "cpu_ns": None,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            gw_rows = [
                {"request_id": req_a, "phase": "started", "recorded_at": _iso(base, 0.0)},
                {"request_id": req_a, "phase": "final", "recorded_at": _iso(base, 10.0), "upstream_request_id": f"chatcmpl-{req_a}"},
            ]
            valid_clock = {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": "1" * 32,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, 0.0),
                "sampled_at": _iso(base, 3.0),
                "valid_until": _iso(base, 10.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            }
            res = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 2.0),
                end_at=_iso(base, 4.0),
                min_stage_duration_ms=100.0,
                clock_sample=valid_clock,
            )
            self.assertNotEqual(res["verdict"], "sole")
            self.assertIsNone(res["sole_request"])
            self.assertEqual(len(res["candidates"]), 1)

    def test_relay_gaps_corrupt_lines_skipped_and_counted_in_coverage(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            (audit_dir / "relay-gaps.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "schema": "node-observation-relay-gap/1.0",
                                "gap_id": "g-ok",
                                "stream": "engine_audit/engine_audit.api.pid10.jsonl",
                                "cause": "ok",
                                "opened_at": _iso(base, 0.0),
                                "closed_at": _iso(base, 1.0),
                            }
                        ),
                        '{"schema":"node-observation-relay-gap/1.0","gap_id":"truncated',
                        "not-json-at-all",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                json.dumps({"stage": "tokenize", "request_id": "r1", "start_wall": _iso(base, 10.0), "end_wall": _iso(base, 10.1)}) + "\n",
                encoding="utf-8",
            )
            _, cov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=9.0),
                end_dt=base + timedelta(seconds=11.0),
                margin_s=0.0,
            )
            self.assertEqual(cov["relay_gap_corrupt_lines"], 2)
            self.assertTrue(cov["relay_gap_overlap"])


if __name__ == "__main__":
    unittest.main()

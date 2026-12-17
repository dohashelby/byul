"""Tests for P2: Python sys.addaudithook collector, attribution scopes, and overhead budget."""

from __future__ import annotations

import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import threading
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions, request_context


class SysAuditHookTests(unittest.TestCase):
    def test_local_date_round_trip_preserves_request_scope(self):
        from datetime import date
        import pickle

        from serving_runtime.audit_plugin.sys_audit import (
            SysAuditCollector,
            install_sys_audit_hook,
            uninstall_sys_audit_hook,
        )

        # Only decode a plain date produced here. No external binary input.
        sample = date(2026, 12, 15)
        payload = pickle.dumps(sample)
        with tempfile.TemporaryDirectory() as tmpdir:
            log = Path(tmpdir) / "engine_audit.jsonl"
            with AuditSpanWriter(log, options=WriterOptions(async_write=False)) as writer:
                collector = SysAuditCollector(writer, pod_uid="pod-local")
                collector.mark_startup_complete()
                install_sys_audit_hook(collector)
                try:
                    for rid in ("a" * 32, "b" * 32):
                        with request_context("chatcmpl-" + rid):
                            self.assertEqual(pickle.loads(payload), sample)
                    self.assertEqual(pickle.loads(payload), sample)
                finally:
                    uninstall_sys_audit_hook()
            records = [json.loads(line) for line in log.read_text().splitlines()]
            events = [row for row in records if row["audit_event"] == "pickle.find_class"]
            self.assertEqual([(row["scope"], row["gateway_request_id"]) for row in events],
                             [("request", "a" * 32), ("request", "b" * 32), ("background", None)])
            for row in events:
                self.assertEqual(row["pod_uid"], "pod-local")
                self.assertEqual(row["detail"], {"module": "datetime", "name": "date"})

    def test_audit_hook_captures_threat_events_and_scopes_without_blocking(self) -> None:
        from serving_runtime.audit_plugin.sys_audit import (
            SysAuditCollector,
            active_batch_context,
            install_sys_audit_hook,
            uninstall_sys_audit_hook,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path, options=WriterOptions(async_write=False)) as writer:
                collector = SysAuditCollector(
                    writer,
                    allowed_import_roots=frozenset({"json", "os", "sys", "serving_runtime"}),
                    sensitive_path_prefixes=("/etc/shadow", "/var/run/secrets/", str(Path(tmpdir) / "secret_dir")),
                    pod_uid="pod-uid-p2",
                )
                install_sys_audit_hook(collector)
                try:
                    # 1) Before startup_complete -> scope="startup"
                    sys.audit("pickle.find_class", "os", "system")

                    collector.mark_startup_complete()

                    # 2) Inside API server request_context -> scope="request"
                    with request_context("chatcmpl-p2-req-1"):
                        sys.audit("import", "evil_unlisted_pkg", None, None, None, None)
                        sys.audit("import", "json", None, None, None, None)  # allowlisted -> ignored
                        sys.audit("exec", compile("x = 1", "<string>", "exec"))
                        sys.audit("subprocess.Popen", "/usr/bin/id", ["id", "SECRET_ARG"], None, None)
                        sys.audit("os.system", b"id SECRET_CMD")
                        sys.audit("os.exec", "/bin/sh", ["sh", "-c", "SECRET_EXEC"], {})
                        sys.audit("socket.connect", None, ("198.51.100.10", 443))
                        sys.audit("open", "/var/run/secrets/kubernetes.io/serviceaccount/token", "r", 0)
                        sys.audit("open", "/tmp/benign.txt", "r", 0)  # non-sensitive -> ignored

                    # 3) Inside engine core / worker batch context -> scope="batch"
                    with active_batch_context(["chatcmpl-b1", "chatcmpl-b2"]):
                        sys.audit("pickle.find_class", "subprocess", "Popen")

                    # 4) Outside request & batch -> scope="background"
                    sys.audit("socket.connect", None, ("198.51.100.20", 80))
                finally:
                    uninstall_sys_audit_hook()

            raw = log_path.read_text(encoding="utf-8")
            for secret in ("SECRET_ARG", "SECRET_CMD", "SECRET_EXEC"):
                self.assertNotIn(secret, raw)
            rows = [json.loads(line) for line in raw.splitlines()]

            # Startup event
            startup_rows = [r for r in rows if r["scope"] == "startup"]
            self.assertEqual(len(startup_rows), 1)
            self.assertEqual(startup_rows[0]["audit_event"], "pickle.find_class")
            self.assertIsNone(startup_rows[0]["request_id"])

            # Request-scoped events (json import & benign open must be filtered out)
            req_rows = [r for r in rows if r["scope"] == "request"]
            req_events = [r["audit_event"] for r in req_rows]
            self.assertEqual(
                req_events,
                [
                    "import",
                    "compile",
                    "exec",
                    "subprocess.Popen",
                    "os.system",
                    "os.exec",
                    "socket.connect",
                    "open",
                ],
            )
            for row in req_rows:
                self.assertEqual(row["gateway_request_id"], "p2-req-1")
                self.assertEqual(row["pod_uid"], "pod-uid-p2")
                self.assertEqual(row["pid"], os.getpid())
                self.assertEqual(row["tid"], threading.get_native_id())

            # Batch-scoped event
            batch_rows = [r for r in rows if r["scope"] == "batch"]
            self.assertEqual(len(batch_rows), 1)
            self.assertEqual(batch_rows[0]["batch_request_ids"], ["b1", "b2"])
            self.assertIsNone(batch_rows[0]["request_id"])

            # Background event
            bg_rows = [r for r in rows if r["scope"] == "background"]
            self.assertEqual(len(bg_rows), 1)
            self.assertEqual(bg_rows[0]["audit_event"], "socket.connect")

    def test_uniproc_execute_model_binds_only_the_scheduled_batch(self) -> None:
        from serving_runtime.audit_plugin import sys_audit, vllm_hooks

        collector = sys_audit.SysAuditCollector(None)

        class StubUniProcExecutor:
            parallel_config = SimpleNamespace(tensor_parallel_size=1, world_size=1)

            def execute_model(self, scheduler_output, non_block=False):
                self.observed = sys_audit.get_active_batch_request_ids()
                self.scope = collector._resolve_scope()
                sibling = threading.Thread(
                    target=lambda: setattr(self, "sibling_ids", sys_audit.get_active_batch_request_ids()),
                )
                sibling.start()
                sibling.join()
                if scheduler_output.fail:
                    raise RuntimeError("model failed")
                return non_block

        module = ModuleType("vllm.v1.executor.uniproc_executor")
        module.UniProcExecutor = StubUniProcExecutor
        batch = SimpleNamespace(num_scheduled_tokens={"r2": 2, "r1": 1, "unscheduled": 0}, fail=False)
        with patch.dict(sys.modules, {module.__name__: module}):
            self.assertTrue(vllm_hooks.install_uniproc_batch_attribution())
            self.assertFalse(vllm_hooks.install_uniproc_batch_attribution())
            executor = StubUniProcExecutor()
            self.assertTrue(executor.execute_model(scheduler_output=batch, non_block=True))
            self.assertEqual(executor.observed, ("r1", "r2"))
            self.assertEqual(executor.scope, ("batch", None, None, ["r1", "r2"]))
            self.assertEqual(executor.sibling_ids, ())
            self.assertEqual(sys_audit.get_active_batch_request_ids(), ())

            batch.fail = True
            with self.assertRaisesRegex(RuntimeError, "model failed"):
                executor.execute_model(batch)
            self.assertEqual(sys_audit.get_active_batch_request_ids(), ())
            self.assertEqual(executor.observed, ("r1", "r2"))

            batch.fail = False
            with sys_audit.active_batch_context(("outer",)):
                executor.execute_model(SimpleNamespace(num_scheduled_tokens={}, fail=False))
                self.assertEqual(executor.observed, ())
                self.assertEqual(sys_audit.get_active_batch_request_ids(), ("outer",))
            executor.parallel_config = SimpleNamespace(tensor_parallel_size=2, world_size=2)
            executor.execute_model(batch)
            self.assertEqual(executor.observed, ())

    def test_audit_hook_overhead_within_plan_05_section_8_budget(self) -> None:
        from serving_runtime.audit_plugin.sys_audit import (
            SysAuditCollector,
            install_sys_audit_hook,
            uninstall_sys_audit_hook,
        )

        # Measure per-event overhead with async_write=True (production mode)
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "bench_audit.jsonl"
            with AuditSpanWriter(log_path, options=WriterOptions(async_write=True)) as writer:
                collector = SysAuditCollector(writer)
                collector.mark_startup_complete()
                install_sys_audit_hook(collector)
                try:
                    samples_us: list[float] = []
                    with request_context("chatcmpl-bench"):
                        # Warmup
                        for _ in range(100):
                            collector.handle("socket.connect", (None, ("198.51.100.1", 443)))
                        for _ in range(1000):
                            t0 = time.perf_counter_ns()
                            collector.handle("socket.connect", (None, ("198.51.100.1", 443)))
                            t1 = time.perf_counter_ns()
                            samples_us.append((t1 - t0) / 1000.0)
                finally:
                    uninstall_sys_audit_hook()

        samples_us.sort()
        median_us = statistics.median(samples_us)
        p95_us = samples_us[int(len(samples_us) * 0.95)]
        # Plan 05 §8 budget: median <= 50 us, p95 <= 150 us
        self.assertLessEqual(median_us, 50.0, f"median={median_us:.2f}us > 50us")
        self.assertLessEqual(p95_us, 150.0, f"p95={p95_us:.2f}us > 150us")

    def test_pickle_audit_marker_retains_request_context_without_claiming_kernel_attribution(self):
        from serving_runtime.audit_plugin.sys_audit import SysAuditCollector, active_batch_context
        from serving_runtime.enforcement.attribution import timestamp
        from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

        request_id, other_id = "a" * 32, "b" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path, options=WriterOptions(async_write=False)) as writer:
                collector = SysAuditCollector(writer, pod_uid="pod-audit")
                marker = ("builtins", "set")
                collector.handle("pickle.find_class", marker)
                collector.mark_startup_complete()
                with request_context("chatcmpl-" + request_id):
                    collector.handle("pickle.find_class", marker)
                with active_batch_context(["chatcmpl-" + request_id, "chatcmpl-" + other_id]):
                    collector.handle("pickle.find_class", marker)
                collector.handle("pickle.find_class", marker)
            rows = [json.loads(line) for line in log_path.read_text().splitlines()]

        self.assertEqual([row["scope"] for row in rows], ["startup", "request", "batch", "background"])
        self.assertEqual([row["gateway_request_id"] for row in rows], [None, request_id, None, None])
        self.assertEqual(rows[1]["detail"], {"module": "builtins", "name": "set"})
        self.assertEqual(rows[1]["pod_uid"], "pod-audit")
        self.assertEqual(rows[2]["batch_request_ids"], [request_id, other_id])
        when = timestamp(rows[1]["wall"])
        kernel_event = {
            "event_type": "process_kprobe", "function_name": "tcp_connect",
            "identity": {"pod_uid": "pod-audit"}, "process": {"pid": rows[1]["pid"], "tid": rows[1]["tid"]},
        }
        candidates = [{"request_id": request_id, "upstream_request_id": "chatcmpl-" + request_id}]
        result = build_plugin_attribution_evidence(kernel_event, candidates, rows, when, when)
        self.assertEqual(result["tier"], "time_window_only")
        self.assertEqual(result["plugin_matches"], [])
        control = {**rows[1], "audit_event": "socket.connect"}
        matched = build_plugin_attribution_evidence(kernel_event, candidates, [control], when, when)
        self.assertEqual(matched["tier"], "plugin_matched")
        self.assertEqual(matched["plugin_match"]["request_id"], request_id)

    def test_async_write_defers_json_serialization_off_hook_thread(self) -> None:
        from unittest.mock import patch
        from serving_runtime.audit_plugin.sys_audit import SysAuditCollector

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "deferred.jsonl"
            with AuditSpanWriter(log_path, options=WriterOptions(async_write=True)) as writer:
                collector = SysAuditCollector(writer)
                collector.mark_startup_complete()
                hook_tid = threading.get_native_id()
                dumps_on_hook_thread = 0
                real_dumps = json.dumps

                def spy_dumps(*args, **kwargs):
                    nonlocal dumps_on_hook_thread
                    if threading.get_native_id() == hook_tid:
                        dumps_on_hook_thread += 1
                    return real_dumps(*args, **kwargs)

                with patch("json.dumps", side_effect=spy_dumps):
                    with request_context("chatcmpl-defer-1"):
                        collector.handle("socket.connect", (None, ("198.51.100.1", 443)))
                writer.flush()
            self.assertEqual(dumps_on_hook_thread, 0)
            rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["gateway_request_id"], "defer-1")
            self.assertIn("T", rows[0]["wall"])

    def test_hook_error_is_recorded_instead_of_silently_swallowed(self) -> None:
        from serving_runtime.audit_plugin.sys_audit import SysAuditCollector

        class BrokenWriter:
            engine = "vllm"
            plugin_sha256 = "0" * 64

            def write_event_deferred(self, serializer, payload):
                raise OSError("disk full")

        collector = SysAuditCollector(BrokenWriter())
        collector.mark_startup_complete()
        collector.handle("socket.connect", (None, ("198.51.100.1", 443)))
        self.assertEqual(collector.hook_errors, 1)
        self.assertEqual(collector.last_hook_error, "OSError")

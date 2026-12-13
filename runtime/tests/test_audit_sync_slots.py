"""Tests for Phase 2 Item 1: synchronous mmap stage entry slot table (survives hard exit)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import node_agent_reader as reader


class SyncStageSlotTests(unittest.TestCase):
    def test_reopening_same_pid_preserves_entered_slot_before_initialization(self) -> None:
        from serving_runtime.audit_plugin.sync_slots import (
            TOTAL_SLOT_BYTES,
            SyncStageSlotTable,
            read_sync_slots,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            slot_path = audit_dir / "engine_audit.api.pid200.slots"
            crashed = SyncStageSlotTable(slot_path)
            crashed.enter("chat_template_render", "chatcmpl-crashed-request")
            crashed.close()

            restarted = SyncStageSlotTable(slot_path)
            try:
                previous = list(audit_dir.glob("engine_audit.api.pid200.prev-*.slots"))
                self.assertEqual(len(previous), 1)
                self.assertEqual(previous[0].stat().st_size, TOTAL_SLOT_BYTES)
                self.assertTrue(reader._allowed(reader.GROUPS["engine_audit"], previous[0].name))
                self.assertEqual(
                    [(row["request_id"], row["state"]) for row in read_sync_slots(previous[0])],
                    [("chatcmpl-crashed-request", "entered")],
                )
                self.assertEqual(read_sync_slots(slot_path), [])
                self.assertEqual(
                    [(row["request_id"], row["state"]) for row in read_sync_slots(audit_dir)],
                    [("chatcmpl-crashed-request", "entered")],
                )
            finally:
                restarted.close()

            # A later restart with an empty current table leaves the archive intact.
            reopened = SyncStageSlotTable(slot_path)
            reopened.close()
            self.assertEqual(len(list(audit_dir.glob("*.prev-*.slots"))), 1)
            self.assertEqual(read_sync_slots(previous[0])[0]["state"], "entered")

    def test_preserved_long_slot_name_stays_readable_by_node_agent(self) -> None:
        from serving_runtime.audit_plugin.sync_slots import (
            SyncStageSlotTable,
            read_sync_slots,
            resolve_process_slot_path,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            slot_path = resolve_process_slot_path(
                audit_dir / ("a" * 64 + ".jsonl"), role="r" * 24, pid=1234567
            )
            crashed = SyncStageSlotTable(slot_path)
            crashed.enter("chat_template_render", "chatcmpl-long-name")
            crashed.close()
            restarted = SyncStageSlotTable(slot_path)
            restarted.close()
            previous = [path for path in audit_dir.glob("*.prev-*.slots")]
            self.assertEqual(len(previous), 1)
            self.assertTrue(reader._allowed(reader.GROUPS["engine_audit"], previous[0].name))
            self.assertEqual(read_sync_slots(previous[0])[0]["request_id"], "chatcmpl-long-name")

    def test_sync_slot_survives_sigkill_while_async_span_queue_is_lost(self) -> None:
        from serving_runtime.audit_plugin.sync_slots import read_sync_slots

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            log_base = audit_dir / "engine_audit.jsonl"
            child_code = (
                "import os, pathlib, time\n"
                "from serving_runtime.audit_plugin.plugin import (\n"
                "    AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks, resolve_process_log_path\n"
                ")\n"
                "from serving_runtime.audit_plugin.context import request_context\n"
                "from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable, resolve_process_slot_path\n"
                f"log_path = resolve_process_log_path({str(log_base)!r}, role='api')\n"
                f"slot_path = resolve_process_slot_path({str(log_base)!r}, role='api')\n"
                "writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=True))\n"
                "slots = SyncStageSlotTable(slot_path, plugin_sha256=writer.plugin_sha256)\n"
                "class Target:\n"
                "    def run_stage(self, req):\n"
                "        os._exit(137)\n"
                "install_audit_hooks([\n"
                "    HookSpec(\n"
                "        target=Target,\n"
                "        attr_name='run_stage',\n"
                "        stage='grammar_compile',\n"
                "        request_id_extractor=lambda self, req: (req['id'], req['ext']),\n"
                "    )\n"
                "], writer, slot_table=slots)\n"
                "Target().run_stage({'id': 'chatcmpl-req-crash-17-2-a1b2c3d4', 'ext': 'chatcmpl-req-crash-17-2'})\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            proc = subprocess.run([sys.executable, "-c", child_code], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 137, proc.stderr)

            # Verify slot filename matches G6 node_agent_reader allowlist
            slot_files = sorted(audit_dir.glob("*.slots"))
            self.assertEqual(len(slot_files), 1)
            self.assertTrue(reader._allowed(reader.GROUPS["engine_audit"], slot_files[0].name))

            # Async JSONL lost the span because process died before stage exit / queue flush
            jsonl_files = sorted(audit_dir.glob("*.jsonl"))
            span_rows = []
            for jf in jsonl_files:
                for line in jf.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        span_rows.append(json.loads(line))
            self.assertEqual(span_rows, [])

            # Synchronous mmap slot preserved the exact last-entered request
            slot_rows = read_sync_slots(audit_dir)
            entered = [r for r in slot_rows if r.get("state") == "entered"]
            self.assertEqual(len(entered), 1)
            row = entered[0]
            self.assertEqual(row["record_kind"], "sync_stage_slot")
            self.assertEqual(row["stage"], "grammar_compile")
            self.assertEqual(row["request_id"], "chatcmpl-req-crash-17-2-a1b2c3d4")
            self.assertEqual(row["external_request_id"], "chatcmpl-req-crash-17-2")
            self.assertEqual(row["gateway_request_id"], "req-crash-17-2")
            self.assertIsInstance(row["pid"], int)
            self.assertIsInstance(row["tid"], int)
            self.assertTrue(row["wall"])

    def test_concurrent_requests_do_not_mix_sync_slots(self) -> None:
        from serving_runtime.audit_plugin.context import request_context
        from serving_runtime.audit_plugin.plugin import (
            AuditSpanWriter,
            HookSpec,
            WriterOptions,
            install_audit_hooks,
        )
        from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable, read_sync_slots

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            writer = AuditSpanWriter(root / "engine_audit.api.pid1.jsonl", options=WriterOptions(async_write=False))
            slots = SyncStageSlotTable(root / "engine_audit.api.pid1.slots", plugin_sha256=writer.plugin_sha256)
            try:
                both_entered = asyncio.Event()
                release = asyncio.Event()
                in_flight: list[str] = []
                snapshot_mid_flight: list[dict] = []

                class AsyncTarget:
                    async def render(self, label: str) -> str:
                        in_flight.append(label)
                        if len(in_flight) == 2:
                            snapshot_mid_flight.extend(read_sync_slots(root))
                            both_entered.set()
                        await both_entered.wait()
                        await release.wait()
                        return label

                install_audit_hooks(
                    [HookSpec(target=AsyncTarget, attr_name="render", stage="chat_template_render")],
                    writer,
                    slot_table=slots,
                )
                target = AsyncTarget()

                async def run_two() -> None:
                    async def req(rid: str, label: str) -> None:
                        with request_context(rid):
                            await target.render(label)

                    t1 = asyncio.create_task(req("chatcmpl-concurrent-alpha", "alpha"))
                    t2 = asyncio.create_task(req("chatcmpl-concurrent-beta", "beta"))
                    await both_entered.wait()
                    release.set()
                    await asyncio.gather(t1, t2)

                asyncio.run(run_two())

                # Mid-flight: both concurrent requests were simultaneously recorded as entered in distinct slots
                entered_mid = [r for r in snapshot_mid_flight if r.get("state") == "entered"]
                self.assertEqual(
                    {r["gateway_request_id"] for r in entered_mid},
                    {"concurrent-alpha", "concurrent-beta"},
                )

                # After completion: both transitioned to exited without mixing IDs
                final_rows = read_sync_slots(root)
                self.assertEqual([r for r in final_rows if r.get("state") == "entered"], [])
                self.assertEqual(
                    {r["gateway_request_id"] for r in final_rows if r.get("state") == "exited"},
                    {"concurrent-alpha", "concurrent-beta"},
                )
            finally:
                slots.close()
                writer.close()


if __name__ == "__main__":
    unittest.main()

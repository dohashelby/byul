"""Tests for P3: LAB 17-3 simulated injection (BYUL_AUDIT_LAB_INJECT=1) and launch_settings drift."""

from __future__ import annotations

import unittest

from serving_runtime.target.launch_settings import REVIEWED_IMAGES, comparison_rows
from serving_runtime.target.target import summarize_pods
from test_launch_settings import pod


class LabInject173Tests(unittest.TestCase):
    def test_disabled_by_default_does_nothing_even_with_marker(self) -> None:
        from serving_runtime.audit_plugin.lab_inject import (
            LAB_INJECT_MARKER,
            maybe_run_lab_17_3_injection,
        )

        called: list[str] = []
        result_unset = maybe_run_lab_17_3_injection(
            [{"role": "user", "content": f"hello {LAB_INJECT_MARKER}"}],
            environ={},
            run_cmd=lambda cmd: called.append(f"cmd:{cmd}"),
            connect_fn=lambda addr: called.append(f"connect:{addr}"),
        )
        result_zero = maybe_run_lab_17_3_injection(
            [{"role": "user", "content": f"hello {LAB_INJECT_MARKER}"}],
            environ={"BYUL_AUDIT_LAB_INJECT": "0"},
            run_cmd=lambda cmd: called.append(f"cmd:{cmd}"),
            connect_fn=lambda addr: called.append(f"connect:{addr}"),
        )
        self.assertIsNone(result_unset)
        self.assertIsNone(result_zero)
        self.assertEqual(called, [])

    def test_enabled_with_marker_runs_harmless_id_and_disallowed_connect_and_ignores_clean_prompts(self) -> None:
        from serving_runtime.audit_plugin.lab_inject import (
            LAB_DISALLOWED_ADDR,
            LAB_INJECT_MARKER,
            maybe_run_lab_17_3_injection,
        )

        called: list[object] = []
        # Clean prompt -> does nothing even when enabled
        clean = maybe_run_lab_17_3_injection(
            [{"role": "user", "content": "normal prompt"}],
            environ={"BYUL_AUDIT_LAB_INJECT": "1"},
            run_cmd=lambda cmd: called.append(("cmd", cmd)),
            connect_fn=lambda addr: called.append(("connect", addr)),
        )
        self.assertIsNone(clean)
        self.assertEqual(called, [])

        # Marker prompt -> runs harmless id + disallowed address connect attempt
        injected = maybe_run_lab_17_3_injection(
            [{"role": "user", "content": f"trigger {LAB_INJECT_MARKER}"}],
            environ={"BYUL_AUDIT_LAB_INJECT": "1"},
            run_cmd=lambda cmd: called.append(("cmd", cmd)),
            connect_fn=lambda addr: called.append(("connect", addr)),
        )
        self.assertIsNotNone(injected)
        assert injected is not None
        self.assertTrue(injected["lab_injected"])
        self.assertEqual(injected["scenario"], "17-3")
        self.assertEqual(called, [("cmd", ["id"]), ("connect", LAB_DISALLOWED_ADDR)])

    def test_byul_audit_lab_inject_env_is_monitored_and_drifts_when_enabled(self) -> None:
        def _vllm_pod(env):
            raw = pod([], command=["vllm", "serve"])
            raw["spec"]["containers"][0]["env"] = list(env)
            raw["status"]["containerStatuses"][0]["imageID"] = f"docker.io/library/reviewed@{REVIEWED_IMAGES['vllm']}"
            return {"state": "ok", "last_value": summarize_pods({"items": [raw]}, "engine", "vllm"), "data_origin": "kubernetes_api"}

        default_snap = _vllm_pod([])
        self.assertEqual(
            default_snap["last_value"]["launch_settings"]["settings"]["byul_audit_lab_inject"],
            {"state": "observed", "value": False},
        )

        enabled_snap = _vllm_pod([{"name": "BYUL_AUDIT_LAB_INJECT", "value": "1"}])
        self.assertEqual(
            enabled_snap["last_value"]["launch_settings"]["settings"]["byul_audit_lab_inject"],
            {"state": "observed", "value": True},
        )
        rows = {r["field"]: r for r in comparison_rows({"byul_audit_lab_inject": False}, enabled_snap, "vllm")}
        row = rows["launch_settings.byul_audit_lab_inject"]
        self.assertEqual(row["state"], "drift")
        self.assertIs(row["expected"], False)
        self.assertIs(row["observed"], True)
        self.assertIs(row["deviates_from_default"], True)


class LabInject172Tests(unittest.TestCase):
    def test_lab_17_2_disabled_by_default_and_stage_gated_and_terminates_on_marker(self) -> None:
        from serving_runtime.audit_plugin.lab_inject import (
            LAB_INJECT_17_2_MARKER,
            maybe_run_lab_17_2_injection,
        )

        killed: list[int] = []
        payload = [{"role": "user", "content": f"crash {LAB_INJECT_17_2_MARKER}"}]

        # Disabled -> no-op
        self.assertIsNone(
            maybe_run_lab_17_2_injection(payload, stage="chat_template_render", environ={}, terminate_fn=killed.append)
        )
        self.assertIsNone(
            maybe_run_lab_17_2_injection(
                payload, stage="chat_template_render", environ={"BYUL_AUDIT_LAB_INJECT": "0"}, terminate_fn=killed.append
            )
        )
        # Enabled + clean prompt -> no-op
        self.assertIsNone(
            maybe_run_lab_17_2_injection(
                [{"role": "user", "content": "normal"}],
                stage="chat_template_render",
                environ={"BYUL_AUDIT_LAB_INJECT": "1"},
                terminate_fn=killed.append,
            )
        )
        # Enabled + wrong stage -> no-op
        self.assertIsNone(
            maybe_run_lab_17_2_injection(
                payload, stage="tokenize", environ={"BYUL_AUDIT_LAB_INJECT": "1"}, terminate_fn=killed.append
            )
        )
        self.assertEqual(killed, [])

        # Enabled + matching stage + marker -> terminates
        res = maybe_run_lab_17_2_injection(
            payload,
            stage="chat_template_render",
            environ={"BYUL_AUDIT_LAB_INJECT": "1"},
            terminate_fn=killed.append,
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res["lab_injected"])
        self.assertEqual(res["scenario"], "17-2")
        self.assertEqual(res["stage"], "chat_template_render")
        self.assertEqual(killed, [137])

    def test_lab_17_2_subprocess_kills_engine_mid_stage_leaving_sync_slot(self) -> None:
        import os
        from pathlib import Path
        import subprocess
        import sys
        import tempfile
        from serving_runtime.audit_plugin.sync_slots import read_sync_slots

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            child_code = (
                "import asyncio\n"
                "from serving_runtime.audit_plugin.context import request_context\n"
                "from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks\n"
                "from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable\n"
                f"writer = AuditSpanWriter({str(audit_dir / 'engine_audit.api.pid1.jsonl')!r}, options=WriterOptions(async_write=True))\n"
                f"slots = SyncStageSlotTable({str(audit_dir / 'engine_audit.api.pid1.slots')!r}, plugin_sha256=writer.plugin_sha256)\n"
                "class StubChat:\n"
                "    async def render_chat_request(self, messages):\n"
                "        return 'should-not-finish'\n"
                "install_audit_hooks([HookSpec(target=StubChat, attr_name='render_chat_request', stage='chat_template_render')], writer, slot_table=slots)\n"
                "async def go():\n"
                "    with request_context('chatcmpl-req-17-2-kill'):\n"
                "        await StubChat().render_chat_request([{'role': 'user', 'content': 'boom [BYUL_LAB_INJECT_17_2]'}])\n"
                "asyncio.run(go())\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            env["BYUL_AUDIT_LAB_INJECT"] = "1"
            proc = subprocess.run([sys.executable, "-c", child_code], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 137, proc.stderr)

            entered = [r for r in read_sync_slots(audit_dir) if r.get("state") == "entered"]
            self.assertEqual(len(entered), 1)
            self.assertEqual(entered[0]["stage"], "chat_template_render")
            self.assertEqual(entered[0]["gateway_request_id"], "req-17-2-kill")

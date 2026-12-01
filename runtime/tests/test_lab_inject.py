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

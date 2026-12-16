"""Freeze the existing CLI surface and its fresh-process help behavior."""

import argparse
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests/fixtures/cli-surface-before-refactor.json"
spec = importlib.util.spec_from_file_location("_byul_cli_surface_contract", ROOT / "scripts/cli_surface.py")
surface = importlib.util.module_from_spec(spec)
spec.loader.exec_module(surface)


class CliSurfaceContractTests(unittest.TestCase):
    def test_legacy_surface_and_approved_runtime_additions(self):
        before = json.loads(BASELINE.read_text(encoding="utf-8"))
        original_path = sys.path[:]
        try:
            with patch.dict(os.environ, {"COLUMNS": "100"}), patch("importlib.metadata.version") as version:
                version.return_value = "0+contract"
                actual = surface.dump(ROOT / "src")
                dump_parser = surface._dump_parser

                additions = {
                    "": {"incident", "install-preflight", "serve"},
                    "bundle": {"deploy", "prepare-targets"},
                    "assets": {"verify"},
                }

                def dump_without_additions(parser, path, out):
                    if path in additions:
                        subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
                        for name in additions[path]:
                            subparsers.choices.pop(name)
                        subparsers._choices_actions = [
                            a for a in subparsers._choices_actions if a.dest not in additions[path]
                        ]
                    dump_parser(parser, path, out)

                with patch.object(surface, "_dump_parser", side_effect=dump_without_additions):
                    legacy = surface.dump(ROOT / "src")
        finally:
            sys.path[:] = original_path
        self.assertEqual(
            set(actual["parsers"]) - set(legacy["parsers"]),
            {
                "incident",
                "incident attribute",
                "incident stage-latency",
                "install-preflight",
                "serve",
                "bundle deploy",
                "bundle prepare-targets",
                "assets verify",
            },
        )
        asset_flags = {
            flag: row for row in actual["parsers"]["assets verify"]["actions"] for flag in row["options"]
        }
        for flag in ("--manifest", "--manifest-sha256", "--root"):
            self.assertTrue(asset_flags[flag]["required"])
        prepare_flags = {
            flag: row for row in actual["parsers"]["bundle prepare-targets"]["actions"] for flag in row["options"]
        }
        self.assertTrue(prepare_flags["--selection"]["required"])
        self.assertTrue(prepare_flags["--output"]["required"])
        deploy_flags = {flag: row for row in actual["parsers"]["bundle deploy"]["actions"] for flag in row["options"]}
        for name in ("bundle apply", "bundle deploy"):
            target, = [action for action in actual["parsers"][name]["actions"]
                       if action["options"] == ["--gateway-deployment"]]
            self.assertEqual((target["required"], target["default"], target["dest"]),
                             (False, None, "gateway_deployment"))
        self.assertTrue(deploy_flags["--deployment-guard"]["required"])
        self.assertTrue(deploy_flags["--token-env-file"]["required"])
        self.assertFalse(next(row for row in actual["parsers"]["bundle apply"]["actions"]
                              if "--deployment-guard" in row["options"])["required"])
        options = actual["parsers"]["install-preflight"]["actions"]
        self.assertEqual(
            {tuple(action["options"]): (action["required"], action["default"], action["choices"]) for action in options},
            {
                ("-h", "--help"): (False, "==SUPPRESS==", None),
                ("--context",): (True, None, None),
                ("--kubeconfig",): (True, None, None),
                ("--profile",): (True, None, ["E0", "E1", "E2"]),
                ("--node-selector",): (False, None, None),
                ("--cilium-namespace",): (False, "kube-system", None),
                ("--tetragon-namespace",): (False, "kube-system", None),
                ("--show-node-names",): (False, False, None),
                ("--json",): (False, False, None),
            },
        )
        route_port = next(
            action for action in actual["parsers"]["mvp"]["actions"]
            if action["options"] == ["--target-pod-route-port"]
        )
        self.assertEqual(
            (route_port["required"], route_port["default"], route_port["type"], route_port["metavar"]),
            (False, None, "int", "PORT"),
        )
        require_auth = next(
            action for action in actual["parsers"]["mvp"]["actions"]
            if action["options"] == ["--require-client-auth"]
        )
        self.assertEqual(
            (require_auth["required"], require_auth["default"], require_auth["type"], require_auth["metavar"]),
            (False, False, None, None),
        )
        counts = surface.summary(actual)["arguments_by_command"]
        self.assertEqual(counts["serve"], counts["mvp"] + 3)
        serve_options = {
            option for action in actual["parsers"]["serve"]["actions"] for option in action["options"]
        }
        mvp_options = {
            option for action in actual["parsers"]["mvp"]["actions"] for option in action["options"]
        }
        self.assertEqual(serve_options - mvp_options,
                         {"--inference-port", "--inference-tls-cert", "--inference-tls-key"})
        self.assertEqual(counts["bundle deploy"], counts["bundle apply"] + 1)
        self.assertFalse(deploy_flags["--expected-current"]["required"])
        self.assertEqual(counts["install-preflight"], 8)
        liveness = next(
            action for action in actual["parsers"]["mvp"]["actions"]
            if action["options"] == ["--stream-liveness-interval"]
        )
        self.assertEqual(
            (liveness["required"], liveness["default"], liveness["type"], liveness["metavar"]),
            (False, None, "float", "SECONDS"),
        )
        for command in ("mvp", "serve"):
            interval, = [action for action in actual["parsers"][command]["actions"]
                         if action["options"] == ["--target-snapshot-interval-s"]]
            self.assertEqual(
                (interval["required"], interval["default"], interval["type"], interval["metavar"]),
                (False, None, "float", "SECONDS"),
            )
        snapshot_age = next(
            action for action in actual["parsers"]["mvp"]["actions"]
            if action["options"] == ["--target-stale-grace-s"]
        )
        self.assertEqual(
            (snapshot_age["required"], snapshot_age["default"], snapshot_age["type"], snapshot_age["metavar"]),
            (False, 600.0, "float", "SECONDS"),
        )
        for command in ("agent", "enforce sync"):
            sensor, = [action for action in actual["parsers"][command]["actions"]
                       if action["options"] == ["--sensor-namespace"]]
            self.assertEqual((sensor["required"], sensor["default"], sensor["dest"]),
                             (False, "kube-system", "sensor_namespace"))
        self.assertEqual(surface.summary(legacy)["arguments_total"], 169)
        # Approved environment-dependent default: preserve the checkout/tools rule.
        tools = next(a for a in before["parsers"]["agent"]["actions"] if a.get("dest") == "tools_dir")
        self.assertEqual(Path(tools["default"]).name, "tools")
        tools["default"] = str(ROOT / "tools")
        problems, allowed = surface.compare(
            before,
            legacy,
            {"mvp --retention-enforce"},
            {
                "mvp --retention-enforce,--no-retention-enforce",
                "mvp --config", "mvp --target-pod-route-port", "mvp --target-stale-grace-s", "mvp --require-client-auth", "mvp --stream-liveness-interval",
                "mvp --fair-queue-wait", "mvp --fair-queue-max-waiting", "mvp --asset-report",
                "mvp --engine-audit-dir", "mvp --target-snapshot-interval-s",
                "bundle apply --gateway-deployment",
                "agent --deployment-guard", "agent --deployment-token-env-file",
                "agent --sensor-namespace", "enforce sync --sensor-namespace",
            },
            {"mvp --kube-context"},
        )
        self.assertEqual(problems, [])
        self.assertEqual(len(allowed), 18)

    def test_unapproved_argument_and_help_changes_are_rejected(self):
        before = json.loads(BASELINE.read_text(encoding="utf-8"))
        for kind in ("default", "help"):
            with self.subTest(kind=kind):
                after = copy.deepcopy(before)
                if kind == "default":
                    option = next(a for a in after["parsers"]["mvp"]["actions"] if a.get("dest") == "gateway_port")
                    option["default"] += 1
                else:
                    after["parsers"][""]["help_text"] += " "
                problems, allowed = surface.compare(before, after, set(), set())
                self.assertTrue(problems)
                self.assertEqual(allowed, [])

    def test_help_and_empty_command_keep_existing_import_boundary(self):
        script = """import contextlib, io, json, sys
from unittest.mock import patch
with patch("importlib.metadata.version", return_value="0+contract"):
 from serving_runtime.cli import main
 out, err = io.StringIO(), io.StringIO()
 with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
  try:
   code = main(ARGS)
  except SystemExit as error:
   code = error.code
 print(json.dumps({"code":code,"out":out.getvalue(),"err":err.getvalue(),
  "gateway_app":"serving_runtime.gateway.app" in sys.modules,
  "devtools":"serving_runtime.devtools" in sys.modules,
  "enforcement":"serving_runtime.enforcement" in sys.modules}))
"""
        outputs = []
        for arguments in (["--help"], []):
            with self.subTest(arguments=arguments):
                env = os.environ.copy()
                env["PYTHONPATH"] = str(ROOT / "src")
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script.replace("ARGS", repr(arguments))],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=True,
                )
                report = json.loads(result.stdout)
                self.assertEqual(report["code"], 0)
                self.assertEqual(report["err"], "")
                self.assertIn("usage: serving-runtime", report["out"])
                self.assertFalse(report["gateway_app"])
                self.assertFalse(report["devtools"])
                # Existing agent parser registration already imports enforcement.
                self.assertTrue(report["enforcement"])
                outputs.append(report["out"])
        self.assertEqual(outputs[0], outputs[1])

"""Control-node prerequisites for the Gateway/engine split; temporary files only, no AWS or Kubernetes."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

from labtools import gpu_lab_gateway_preflight as preflight

ROOT = Path(__file__).resolve().parents[1]
EMPTY = {"schema_version": "runtime-mvp-revocations/1.0", "revoked": []}
CONTROL = {"byul.io/role": "control"}
TAINT = {"key": "byul.io/role", "value": "control", "effect": "NoSchedule"}


def node(name, labels=None, taints=None, gpus=0):
    return {
        "metadata": {"name": name, "labels": dict(labels or {})},
        "spec": {"taints": list(taints or [])},
        "status": {"allocatable": {"cpu": "4", **({"nvidia.com/gpu": str(gpus)} if gpus else {})}},
    }


class SplitPreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.approved = self.root / "approved"
        self.approved.mkdir()
        (self.approved / "revocations.json").write_text(json.dumps(EMPTY))
        self.host_paths = tuple((name, str(self.root / name)) for name, _ in preflight.SPLIT_HOST_PATHS)
        for _name, path in self.host_paths:
            Path(path).mkdir()
        self.nodes = self.root / "nodes.json"
        self.write_nodes([node("cpu-1", CONTROL, [TAINT]), node("gpu-1", gpus=1)])

    def write_nodes(self, items):
        self.nodes.write_text(json.dumps({"kind": "List", "items": items}))

    def checks(self, **kwargs):
        kwargs.setdefault("nodes_json", self.nodes)
        return {c.name: c for c in preflight.collect_split(self.approved, self.host_paths, **kwargs)}

    def test_prepared_control_node_passes(self):
        checks = self.checks()
        self.assertTrue(all(c.ok for c in checks.values()), {n: c.reason_code for n, c in checks.items()})
        self.assertIn("control_node", checks)

    def test_every_host_path_the_gateway_mounts_is_checked_and_never_created(self):
        for name, path in self.host_paths:
            with self.subTest(name=name):
                Path(path).rmdir()
                check = self.checks()["host_path_" + name]
                self.assertFalse(check.ok)
                self.assertEqual(check.reason_code, f"HOST_PATH_{name.upper()}_NOT_FOUND")
                self.assertFalse(Path(path).exists())
                Path(path).mkdir()

    def test_no_engine_node_path_is_expected_on_the_control_node(self):
        joined = " ".join(path for _name, path in preflight.SPLIT_HOST_PATHS)
        self.assertNotIn("/models", joined)
        self.assertNotIn("management-access", joined)
        self.assertEqual(
            sorted(path for _name, path in preflight.SPLIT_HOST_PATHS),
            [
                "/srv/serving/bundles",
                "/srv/serving/observation",
                "/srv/serving/runtime/data",
                "/srv/serving/verification/approved",
            ],
        )

    def test_revocations_are_still_required_and_not_created(self):
        (self.approved / "revocations.json").unlink()
        checks = self.checks()
        self.assertEqual(checks["revocations"].reason_code, "REVOCATIONS_NOT_FOUND")
        self.assertEqual(list(self.approved.iterdir()), [])

    def test_node_labels_must_be_given_and_readable(self):
        self.assertEqual(self.checks(nodes_json=None)["control_node"].reason_code, "NODE_LABELS_NOT_PROVIDED")
        self.nodes.write_text("{")
        self.assertEqual(self.checks()["control_node"].reason_code, "NODES_JSON_INVALID")
        self.nodes.write_text(json.dumps({"items": "no"}))
        self.assertEqual(self.checks()["control_node"].reason_code, "NODES_JSON_INVALID")
        self.nodes.unlink()
        self.assertEqual(self.checks()["control_node"].reason_code, "NODES_JSON_NOT_FOUND")

    def test_control_node_label_taint_and_no_gpu(self):
        cases = {
            "CONTROL_NODE_MISSING": [node("cpu-1", None, [TAINT]), node("gpu-1", gpus=1)],
            "CONTROL_NODE_MULTIPLE": [node("a", CONTROL, [TAINT]), node("b", CONTROL, [TAINT])],
            "CONTROL_NODE_NOT_TAINTED": [node("cpu-1", CONTROL, []), node("gpu-1", gpus=1)],
            "CONTROL_NODE_HAS_GPU": [node("gpu-1", CONTROL, [TAINT], gpus=1)],
        }
        for code, items in cases.items():
            with self.subTest(code=code):
                self.write_nodes(items)
                check = self.checks()["control_node"]
                self.assertFalse(check.ok)
                self.assertEqual(check.reason_code, code)
        self.write_nodes([node("cpu-1", CONTROL, [{**TAINT, "effect": "PreferNoSchedule"}])])
        self.assertEqual(self.checks()["control_node"].reason_code, "CONTROL_NODE_NOT_TAINTED")

    def test_cli_split_mode(self):
        argv = ["--split", "--approved-dir", str(self.approved), "--nodes-json", str(self.nodes)]
        # The fixture directories are temporary; the real defaults are not used here.
        original = preflight.SPLIT_HOST_PATHS
        preflight.SPLIT_HOST_PATHS = self.host_paths
        self.addCleanup(setattr, preflight, "SPLIT_HOST_PATHS", original)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(preflight.main(argv), 0)
        self.assertIn("GATEWAY_SPLIT_PREFLIGHT_PASSED", output.getvalue())
        self.assertNotIn(str(self.root), output.getvalue())
        self.nodes.unlink()
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(preflight.main(argv), 1)
        self.assertIn("NODES_JSON_NOT_FOUND", output.getvalue())
        self.assertIn("GATEWAY_PREFLIGHT_FAILED", output.getvalue())

    def test_split_mode_takes_no_model_path_and_plain_mode_still_requires_one(self):
        parser = preflight.build_parser()
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            parser.parse_args(["--split", "--model-root", "/srv/serving/models/x"])
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            parser.parse_args(["--nodes-json", str(self.nodes), "--model-root", "/m"])
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            parser.parse_args([])

    def test_expected_paths_equal_what_the_rendered_overlay_mounts(self):
        command = ["kubectl", "kustomize"] if shutil.which("kubectl") else ["kustomize", "build"]
        if shutil.which(command[0]) is None:
            self.skipTest("kubectl kustomize / kustomize unavailable")
        done = subprocess.run([*command, str(ROOT / "deploy/gpu-lab-split")], capture_output=True, text=True, check=True)
        documents = [d for d in yaml.safe_load_all(done.stdout) if d]
        gateway = next(d for d in documents if d["kind"] == "Deployment" and d["metadata"]["name"] == "serving-gateway")
        volumes = gateway["spec"]["template"]["spec"]["volumes"]
        mounted = {v["hostPath"]["path"] for v in volumes if "hostPath" in v}
        journal = next(d for d in documents if d["kind"] == "PersistentVolume")["spec"]["local"]["path"]
        self.assertEqual(mounted | {journal}, {path for _name, path in preflight.SPLIT_HOST_PATHS})


if __name__ == "__main__":
    unittest.main()

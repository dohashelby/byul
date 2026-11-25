from contextlib import redirect_stdout
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serving_runtime.cli import main


def node(gpus, *, ready=True, cordoned=False):
    return {
        "metadata": {"name": "private-node"},
        "spec": {"unschedulable": cordoned},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "allocatable": {"nvidia.com/gpu": gpus},
        },
    }


CRD = {"status": {"conditions": [{"type": "Established", "status": "True"}]}}
DAEMONSET = {
    "metadata": {"generation": 2},
    "status": {
        "observedGeneration": 2,
        "desiredNumberScheduled": 2,
        "numberAvailable": 2,
        "updatedNumberScheduled": 2,
    },
}


class InstallPreflightCliTests(unittest.TestCase):
    def invoke(self, nodes, *, profile="E2", overrides=None, node_selector=None):
        results = [nodes, CRD, DAEMONSET, CRD, DAEMONSET]
        for index, response in (overrides or {}).items():
            results[index] = response
        responses = [
            result
            if isinstance(result, (Exception, subprocess.CompletedProcess))
            else subprocess.CompletedProcess([], 0, json.dumps(result), "private-reply")
            for result in results
        ]
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("serving_runtime.cli.install_preflight.os.geteuid", return_value=1000),
            patch("serving_runtime.cli.install_preflight.subprocess.run", side_effect=responses) as run,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            config = Path(tmp, "private-kubeconfig")
            config.touch()
            args = [
                "install-preflight", "--context", "private-context", "--kubeconfig", str(config),
                "--profile", profile, "--cilium-namespace", "network", "--json",
            ]
            if node_selector is not None:
                args += ["--node-selector", node_selector]
            code = main(args)
        for marker in ("private-node", "private-reply", "private-kubeconfig", "private-context"):
            self.assertNotIn(marker, stdout.getvalue())
        for call in run.call_args_list:
            self.assertEqual(call.args[0][:5], [
                "kubectl", f"--kubeconfig={config.resolve()}", "--context=private-context", "--request-timeout=8s", "get",
            ])
        self.assertIn("--namespace=network", run.call_args_list[2].args[0])
        for index, call in enumerate(run.call_args_list):
            selectors = [arg for arg in call.args[0] if arg.startswith("--selector=")]
            self.assertEqual(selectors, [f"--selector={node_selector}"] if index == 0 and node_selector else [])
        if node_selector:
            self.assertNotIn(node_selector, stdout.getvalue())
        return code, json.loads(stdout.getvalue())

    def test_e2_requires_two_gpus_on_the_same_ready_schedulable_node(self):
        for nodes in ((node("1"), node("1")), (node("2", cordoned=True),), (node("2", ready=False),)):
            with self.subTest(nodes=nodes):
                code, result = self.invoke({"items": nodes})
                self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))
        code, result = self.invoke({"items": [node("2")]})
        self.assertEqual((code, result["status"]), (0, "ok"))

    def test_e1_needs_a_second_node_but_one_gpu_node_suffices(self):
        code, result = self.invoke({"items": [node("1"), node("0")]}, profile="E1")
        self.assertEqual((code, result["status"]), (0, "ok"))
        code, result = self.invoke({"items": [node("1"), node("0", cordoned=True)]}, profile="E1")
        self.assertEqual((code, result["status"]), (1, "fail"))

    def test_missing_policy_and_incomplete_rollout_show_the_affected_features(self):
        old_rollout = {**DAEMONSET, "metadata": {"generation": 3}}
        code, result = self.invoke({"items": [node("1")]}, profile="E0", overrides={
            1: subprocess.CompletedProcess([], 0, b"", b"private-reply"),
            4: old_rollout,
        })
        self.assertEqual(code, 1)
        self.assertEqual(
            [(check["name"], check["feature"]) for check in result["checks"] if check["status"] == "fail"],
            [("cilium_policy_api", "Cilium 통신 차단"), ("tetragon_daemonset", "Tetragon 엔진 행위 관측")],
        )

    def test_malformed_capacity_and_failed_query_stay_unknown(self):
        code, result = self.invoke({"items": [node("not-a-count")]}, overrides={
            1: subprocess.CompletedProcess([], 1, b"", b"private-reply"),
            2: subprocess.TimeoutExpired("kubectl", 10),
        })
        self.assertEqual((code, result["status"]), (2, "unknown"))
        self.assertEqual([c["status"] for c in result["checks"]], ["unknown", "unknown", "unknown", "ok", "ok"])

    def test_selector_limits_node_capacity_to_the_candidate_eks_pools(self):
        selector = "eks.amazonaws.com/nodegroup in (private-workers,private-gpu)"
        code, result = self.invoke({"items": [node("1"), node("0")]}, profile="E1", node_selector=selector)
        self.assertEqual((code, result["status"]), (0, "ok"))
        code, result = self.invoke({"items": []}, profile="E1", node_selector=selector)
        self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))

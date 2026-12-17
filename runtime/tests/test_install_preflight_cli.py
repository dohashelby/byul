from contextlib import redirect_stdout
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serving_runtime.cli import main


def node(gpus, *, name="private-node-a", ready=True, cordoned=False):
    return {
        "metadata": {"name": name},
        "spec": {"unschedulable": cordoned},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "allocatable": {"nvidia.com/gpu": gpus},
        },
    }


CRD = {"status": {"conditions": [{"type": "Established", "status": "True"}]}}
DAEMONSET = {
    "metadata": {"generation": 2, "uid": "daemon-uid"},
    "status": {
        "observedGeneration": 2,
        "desiredNumberScheduled": 2,
        "numberAvailable": 2,
        "updatedNumberScheduled": 2,
    },
}


def daemon_pod(node_name, *, ready=True, uid="daemon-uid", terminating=False):
    return {
        "metadata": {
            "ownerReferences": [{"kind": "DaemonSet", "controller": True, "uid": uid}],
            "deletionTimestamp": "2026-11-25T01:00:00Z" if terminating else None,
        },
        "spec": {"nodeName": node_name},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
        },
    }


class InstallPreflightCliTests(unittest.TestCase):
    @patch.dict("os.environ", {"BYUL_CILIUM_DAEMONSET": "network-agent"})
    def test_cilium_daemonset_override(self):
        code, _ = self.invoke({"items": [node("2")]}, overrides={
            "daemonset/cilium": {}, "daemonset/network-agent": DAEMONSET,
        })
        self.assertEqual(code, 0)

    @patch.dict("os.environ", {"BYUL_CILIUM_DAEMONSET": "../other"})
    def test_invalid_cilium_daemonset_does_not_run_kubectl(self):
        with patch("serving_runtime.cli.install_preflight.subprocess.run") as run:
            with self.assertRaises(SystemExit):
                main(["install-preflight", "--context", "test", "--kubeconfig", __file__, "--profile", "E0"])
            run.assert_not_called()

    @patch.dict("os.environ", {"BYUL_TETRAGON_DAEMONSET": "tenant-sensor", "BYUL_SENSOR_NAMESPACE": "sensors"})
    def test_sensor_preflight_uses_approved_daemon_and_namespace(self):
        code, _ = self.invoke({"items": [node("2")]}, overrides={
            "daemonset/tetragon": {}, "daemonset/tenant-sensor": DAEMONSET,
            "pods:--namespace=sensors": {"items": [daemon_pod("private-node-a")]},
            "pods:--namespace=kube-system": {"items": []},
        })
        self.assertEqual(code, 0)

    def invoke(self, nodes, *, profile="E2", overrides=None, node_selector=None, show_names=False):
        pods = {"items": [daemon_pod(item["metadata"]["name"]) for item in nodes["items"]]}
        results = {
            "nodes": nodes,
            "crd:ciliumnetworkpolicies.cilium.io": CRD,
            "crd:tracingpoliciesnamespaced.cilium.io": CRD,
            "daemonset/cilium": DAEMONSET,
            "daemonset/tetragon": DAEMONSET,
            "pods:--namespace=network": pods,
            "pods:--namespace=kube-system": pods,
        }
        results.update(overrides or {})

        def respond(argv, **kwargs):
            resource = argv[5]
            key = f"{resource}:{argv[6]}" if resource in ("crd", "pods") else resource
            result = results[key]
            if isinstance(result, Exception):
                raise result
            if isinstance(result, subprocess.CompletedProcess):
                return result
            return subprocess.CompletedProcess([], 0, json.dumps(result), "private-reply")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("serving_runtime.cli.install_preflight.os.geteuid", return_value=1000),
            patch("serving_runtime.cli.install_preflight.subprocess.run", side_effect=respond) as run,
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
            if show_names:
                args.append("--show-node-names")
            code = main(args)
        markers = ["private-reply", "private-kubeconfig", "private-context"]
        if not show_names:
            markers.append("private-node")
        for marker in markers:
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
        for nodes in ((node("1"), node("1", name="private-node-b")), (node("2", cordoned=True),), (node("2", ready=False),)):
            with self.subTest(nodes=nodes):
                code, result = self.invoke({"items": nodes})
                self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))
        code, result = self.invoke({"items": [node("2")]})
        self.assertEqual((code, result["status"]), (0, "ok"))

    def test_e1_needs_a_second_node_but_one_gpu_node_suffices(self):
        code, result = self.invoke({"items": [node("1"), node("0", name="private-node-b")]}, profile="E1")
        self.assertEqual((code, result["status"]), (0, "ok"))
        code, result = self.invoke({"items": [node("1"), node("0", name="private-node-b", cordoned=True)]}, profile="E1")
        self.assertEqual((code, result["status"]), (1, "fail"))

    def test_missing_policy_and_incomplete_rollout_show_the_affected_features(self):
        old_rollout = {**DAEMONSET, "metadata": {**DAEMONSET["metadata"], "generation": 3}}
        code, result = self.invoke({"items": [node("1")]}, profile="E0", overrides={
            "crd:ciliumnetworkpolicies.cilium.io": subprocess.CompletedProcess([], 0, b"", b"private-reply"),
            "daemonset/tetragon": old_rollout,
        })
        self.assertEqual(code, 1)
        self.assertEqual(
            [(check["name"], check["feature"]) for check in result["checks"] if check["status"] == "fail"],
            [("cilium_policy_api", "Cilium 통신 차단"), ("tetragon_daemonset", "Tetragon 엔진 행위 관측")],
        )

    def test_malformed_capacity_and_failed_query_stay_unknown(self):
        code, result = self.invoke({"items": [node("not-a-count")]}, overrides={
            "crd:ciliumnetworkpolicies.cilium.io": subprocess.CompletedProcess([], 1, b"", b"private-reply"),
            "daemonset/cilium": subprocess.TimeoutExpired("kubectl", 10),
        })
        self.assertEqual((code, result["status"]), (2, "unknown"))
        self.assertEqual([c["status"] for c in result["checks"]], ["unknown", "unknown", "unknown", "unknown", "ok", "ok", "ok"])

    def test_selector_limits_node_capacity_to_the_candidate_eks_pools(self):
        selector = "eks.amazonaws.com/nodegroup in (private-workers,private-gpu)"
        code, result = self.invoke({"items": [node("1"), node("0", name="private-node-b")]}, profile="E1", node_selector=selector)
        self.assertEqual((code, result["status"]), (0, "ok"))
        code, result = self.invoke({"items": []}, profile="E1", node_selector=selector)
        self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))

    def test_ready_daemonset_rollout_does_not_cover_missing_or_unready_selected_workers(self):
        workers = {"items": [node("1", name="private-node-b"), node("1")]}
        code, result = self.invoke(workers, profile="E1", show_names=True, overrides={
            "pods:--namespace=network": {"items": [
                daemon_pod("private-node-a"),
                daemon_pod("private-node-b", uid="other-daemonset"),
                daemon_pod("outside-selection"),
            ]},
            "pods:--namespace=kube-system": {"items": [
                daemon_pod("private-node-a", ready=False),
                daemon_pod("private-node-b", terminating=True),
                daemon_pod("private-node-b"),
            ]},
        })
        self.assertEqual(code, 1)
        self.assertEqual(result["worker_coverage"], {
            "cilium": {"private-node-a": "ready", "private-node-b": "absent"},
            "tetragon": {"private-node-a": "unready", "private-node-b": "ready"},
        })
        self.assertEqual([check["status"] for check in result["checks"] if check["name"].endswith("_daemonset")],
                         ["ok", "ok"])

    def test_coverage_list_denial_is_unknown_not_absent_and_default_redacts_names(self):
        code, result = self.invoke({"items": [node("1")]}, profile="E0", overrides={
            "pods:--namespace=network": subprocess.CompletedProcess([], 1, b"", b"private-reply"),
        })
        self.assertEqual(code, 2)
        self.assertEqual(result["worker_coverage"], {
            "cilium": {"worker-1": "unknown"},
            "tetragon": {"worker-1": "ready"},
        })

    def test_missing_daemonset_is_absent_without_a_pod_list(self):
        code, result = self.invoke({"items": [node("1")]}, profile="E0", overrides={
            "daemonset/cilium": subprocess.CompletedProcess([], 0, b"", b"private-reply"),
            "pods:--namespace=network": AssertionError("unexpected Pod query without a DaemonSet"),
        })
        self.assertEqual(code, 1)
        self.assertEqual(result["worker_coverage"]["cilium"], {"worker-1": "absent"})

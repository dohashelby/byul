"""The field credential cannot grow into a general Kubernetes operator."""

import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "deploy/gpu-lab-split-full/host/collector_install.py"
spec = importlib.util.spec_from_file_location("collector_install", SCRIPT)
assert spec and spec.loader
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CollectorBootstrapTests(unittest.TestCase):
    def test_rbac_is_scoped_to_exact_read_and_sensor_subresources(self):
        items = collector.rbac(["tetra-a", "tetra-b"], ["relay-a"])["items"]
        self.assertEqual([item["kind"] for item in items], [
            "ServiceAccount", "Role", "RoleBinding", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"
        ])
        all_rules = [rule for item in items if item["kind"] in {"Role", "ClusterRole"} for rule in item["rules"]]
        self.assertFalse(any("*" in rule["resources"] or "*" in rule["verbs"] for rule in all_rules))
        cluster = next(item for item in items if item["kind"] == "ClusterRole")
        self.assertEqual(cluster["rules"], [{
            "apiGroups": ["cilium.io"], "resources": ["tracingpoliciesnamespaced"], "verbs": ["list"]
        }])
        system = next(item for item in items if item["kind"] == "Role" and item["metadata"]["namespace"] == "kube-system")
        by_resource = {tuple(rule["resources"]): rule for rule in system["rules"]}
        self.assertEqual(by_resource[("pods/exec",)]["resourceNames"], ["tetra-a", "tetra-b"])
        self.assertEqual(by_resource[("pods/portforward",)]["resourceNames"], ["relay-a"])
        self.assertNotIn(("pods/log",), by_resource)
        self.assertNotIn(("daemonsets",), by_resource)
        self.assertFalse(any("gateway" in str(rule) for rule in all_rules))

    def test_units_keep_one_tetragon_writer_and_current_session_binding(self):
        session = "a" * 32
        feed = collector.render_unit("byul-observation-feed.service", "gateway-a", session)
        identity = collector.render_unit("byul-tetragon-identities.service", "gateway-a", session)
        stream = collector.render_unit("byul-tetragon-stream.service", "gateway-a", session)
        for unit in (feed, identity, stream):
            self.assertIn("KUBECONFIG=/etc/byul/observation.kubeconfig", unit)
        self.assertIn("--kube-context byul-runtime-e1", feed)
        self.assertIn("--context byul-runtime-e1", identity)
        self.assertIn("--context byul-runtime-e1", stream)
        self.assertIn("--hubble-only", feed)
        self.assertIn("--include-forwarded", feed)
        self.assertIn(f"--clock-gateway-pod gateway-a --clock-gateway-session-id {session}", identity)
        self.assertNotIn("--hubble-only", stream)


if __name__ == "__main__":
    unittest.main()

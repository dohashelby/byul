"""A stopped non-engine node must not poison the engine observation gate."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

from tools.tetragon_identities import IdentityCollector
from tools.tetragon_status import StatusCollector
from tools.tetragon_stream import AgentEpochGuard


def response(value, code=0):
    return SimpleNamespace(returncode=code, stdout=json.dumps(value) if isinstance(value, dict) else value)


class Cluster:
    def __init__(self, *, engine_unavailable=False, second_ready=False, first_agent_ready=True,
                 proof_on_w2=False):
        self.engine_unavailable = engine_unavailable
        self.second_ready = second_ready
        self.first_agent_ready = first_agent_ready
        self.proof_on_w2 = proof_on_w2
        self.second_restart = 0
        self.calls = []

    def __call__(self, command):
        self.calls.append(command)
        if "nodes" in command:
            return response({"items": [
                {"metadata": {"name": "w1"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                {"metadata": {"name": "w2"}, "status": {"conditions": [{"type": "Ready", "status": "True" if self.second_ready else "Unknown"}]}},
            ]})
        if "tracingpoliciesnamespaced" in command:
            return response({"items": []})
        if "pods" in command and "app.kubernetes.io/name=tetragon" in command:
            return response({"items": [
                {"metadata": {"name": "tetra-w1", "uid": "agent-w1"}, "spec": {"nodeName": "w1"},
                 "status": {"containerStatuses": [{"name": "tetragon", "ready": self.first_agent_ready, "restartCount": 0}]}},
                {"metadata": {"name": "tetra-w2", "uid": "agent-w2"}, "spec": {"nodeName": "w2"},
                 "status": {"containerStatuses": [{"name": "tetragon", "ready": self.second_ready,
                                                   "restartCount": self.second_restart}]}},
            ]})
        if "pods" in command:
            pods = [
                {"metadata": {"name": "engine", "uid": "engine-uid", "labels": {"app": "serving-engine"}},
                 "spec": {"nodeName": "w1"}, "status": {"phase": "Running", "containerStatuses": []}},
            ]
            if self.proof_on_w2:
                pods.append({"metadata": {"name": "proof", "uid": "proof-uid", "labels": {"app": "byul-tetragon-proof"}},
                             "spec": {"nodeName": "w2"}, "status": {"phase": "Running", "containerStatuses": []}})
            return response({"items": pods})
        if "exec" in command:
            if "tetra-w2" in command or self.engine_unavailable:
                return response("", 1)
            if "tp" in command:
                return response({"policies": []})
            return response("")
        return response("")


class NodeGateTests(unittest.TestCase):
    def test_custom_selector_requires_an_agent_even_before_container_start(self):
        for missing in (False, True):
            cluster = Cluster(first_agent_ready=False)

            def runner(command):
                result = cluster(command)
                if "role=serving-engine-preview" in command:
                    data = json.loads(result.stdout)
                    data["items"][0]["metadata"]["labels"] = {"role": "serving-engine-preview"}
                    return response(data)
                if missing and "app.kubernetes.io/name=tetragon" in command:
                    return response({"items": []})
                return result

            with TemporaryDirectory() as directory:
                result = IdentityCollector("test", "tenant", "role=serving-engine-preview",
                                           Path(directory) / "ids.json", runner=runner).collect()
                self.assertEqual(result["state"], "error")

    @patch.dict("os.environ", {"BYUL_TETRAGON_CONTAINER": "sensor-agent"})
    def test_nondefault_sensor_must_be_ready_and_used_for_exec(self):
        cluster = Cluster()

        def runner(command):
            result = cluster(command)
            if "app.kubernetes.io/name=tetragon" not in command:
                return result
            data = json.loads(result.stdout)
            for pod in data["items"]:
                pod["status"]["containerStatuses"][0]["name"] = "sensor-agent"
            return response(data)

        self.assertEqual(set(AgentEpochGuard("ctx", namespace="tenant", runner=runner).agents()), {"w1"})
        self.assertRaises(ValueError, AgentEpochGuard("ctx", namespace="tenant", runner=cluster).agents)
        with TemporaryDirectory() as directory:
            result = IdentityCollector("ctx", "tenant", "app=serving-engine",
                                       Path(directory) / "ids.json", runner=runner).collect()
            self.assertEqual(result["state"], "ok", result["error"])
            status = StatusCollector("ctx", Path(directory) / "state.json", directory, runner=runner,
                                     engine_namespace="tenant")
            status.collect()
            status.spec_changed_at = time.monotonic() - 4
            self.assertEqual(status.collect()["state"], "ok")
            commands = [cmd for cmd in cluster.calls if "exec" in cmd]
            self.assertTrue(commands)
            self.assertTrue(all(cmd[cmd.index("-c") + 1] == "sensor-agent" for cmd in commands))

    def test_custom_selector_does_not_add_unrelated_default_workload_in_same_namespace(self):
        cluster = Cluster()

        def runner(command):
            if "app=serving-engine" in command:
                return response({"items": [{"metadata": {}, "spec": {"nodeName": "w2"}}]})
            return cluster(command)

        guard = AgentEpochGuard("test", namespace="serving-lab", runner=runner,
                                engine_scope=("serving-lab", "role=custom"))
        self.assertEqual(set(guard.agents()), {"w1"})
        self.assertTrue(any("role=custom" in command for command in cluster.calls))
        # An independent process namespace still needs the policy workload.
        guard = AgentEpochGuard("test", namespace="serving-lab", runner=runner,
                                engine_scope=("other", "role=custom"))
        self.assertEqual(guard.check()[0]["error"], "AgentUnavailable")


    def test_status_marks_stopped_worker_only_and_keeps_engine_failure_fatal(self):
        with TemporaryDirectory() as directory:
            cluster = Cluster()
            collector = StatusCollector("test", Path(directory) / "state.json", directory, runner=cluster,
                                        engine_namespace="serving-lab")
            collector.collect()
            collector.spec_changed_at = time.monotonic() - 4
            result = collector.collect()
            self.assertEqual(result["state"], "ok", result["error"])
            self.assertEqual(next(a for a in result["agents"] if a["node"] == "w2")["query_state"], "unavailable")
            self.assertFalse(any("tetra-w2" in c and "exec" in c for c in cluster.calls))
            cluster.second_restart += 1
            self.assertEqual(collector.collect()["state"], "ok")
            failed_other = Cluster(second_ready=True)
            collector = StatusCollector("test", Path(directory) / "other.json", directory, runner=failed_other,
                                        engine_namespace="serving-lab")
            collector.collect()
            collector.spec_changed_at = time.monotonic() - 4
            other_result = collector.collect()
            self.assertEqual(other_result["state"], "ok", other_result["error"])
            self.assertEqual(next(a for a in other_result["agents"] if a["node"] == "w2")["query_reason"],
                             "policy_query_failed")
            failed = Cluster(engine_unavailable=True)
            collector = StatusCollector("test", Path(directory) / "failed.json", directory, runner=failed,
                                        engine_namespace="serving-lab")
            collector.collect()
            collector.spec_changed_at = time.monotonic() - 4
            self.assertEqual(collector.collect()["state"], "error")

    def test_identity_ignores_stopped_worker_agent(self):
        with TemporaryDirectory() as directory:
            result = IdentityCollector("test", "serving-lab", "app=serving-engine", Path(directory) / "identity.json",
                                       runner=Cluster()).collect()
            self.assertEqual(result["state"], "ok", result["error"])
            self.assertEqual(result["unavailable_nodes"], [{"node": "w2", "reason": "node_not_ready"}])
            proof_result = IdentityCollector("test", "serving-lab", "app in (serving-engine,byul-tetragon-proof)",
                                             Path(directory) / "proof.json", runner=Cluster(proof_on_w2=True)).collect()
            self.assertEqual(proof_result["state"], "ok", proof_result["error"])
            failed = IdentityCollector("test", "serving-lab", "app=serving-engine",
                                       Path(directory) / "failed.json", runner=Cluster(first_agent_ready=False)).collect()
            self.assertEqual(failed["state"], "error")

    def test_stream_excludes_stopped_worker_from_epochs(self):
        guard = AgentEpochGuard("test", namespace="serving-lab", runner=Cluster())
        self.assertEqual(list(guard.agents()), ["w1"])
        self.assertEqual(guard.unavailable_nodes, [{"node": "w2", "reason": "node_not_ready"}])
        self.assertEqual(guard.check(), [])
        # A Ready non-engine node with a broken exec path stays outside the stream.
        guard = AgentEpochGuard("test", namespace="serving-lab", runner=Cluster(second_ready=True))
        self.assertEqual(list(guard.agents()), ["w1"])
        guard = AgentEpochGuard("test", namespace="serving-lab", runner=Cluster(first_agent_ready=False))
        self.assertEqual(guard.check()[0]["error"], "AgentUnavailable")


if __name__ == "__main__":
    unittest.main()

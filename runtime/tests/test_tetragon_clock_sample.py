from dataclasses import replace
from datetime import timedelta
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from serving_runtime.enforcement.events import parse_tetragon
from tools.tetragon_clock_sample import Bracket, NODE_CLOCK_COMMAND, make_clock_sample, read_bracket
from tools.tetragon_identities import IdentityCollector, PROC_SCAN

from tests.test_tetragon_attribution import AT, CID, sample


_BOOT = "390dea70-1cdd-4ffa-b8c2-8db114812b63"
_OTHER_BOOT = "490dea70-1cdd-4ffa-b8c2-8db114812b63"
_SESSION = "8" * 32
_SECOND_CID = "f" * 64
_BASE = int(AT.timestamp()) * 1_000_000_000
_NS_PER_MS = 1_000_000
_SCOPE = {"node": "node", "session": _SESSION, "context": "kind-test", "agent_uid": "worker-agent-uid", "gateway": {}}


def pair(offset):
    first = Bracket(
        _BASE + offset + 249,
        _BASE + offset + 20_000_250,
        10_000_000,
        30_000_001,
        _BASE + 333,
        1,
        1_000_000_000,
        _BOOT,
    )
    last = Bracket(
        _BASE + offset + 100_000_249,
        _BASE + offset + 120_000_250,
        110_000_000,
        130_000_001,
        _BASE + 100_000_333,
        1,
        1_100_000_000,
        _BOOT,
    )
    return first, last


class ClockMathTests(TestCase):
    def test_read_brackets_remote_node_in_gateway_time_and_preserves_precision(self):
        for raw, expected_ns, expected_precision in (
            (str(_BASE + 123), _BASE + 123, 1),
            (f"{_BASE // 1_000_000_000}.123456", _BASE + 123_456_000, 1_000),
            (str(_BASE // 1_000_000_000), _BASE, 1_000_000_000),
        ):
            with self.subTest(raw=raw):
                stamps = iter([(_BASE - 101, 11), (_BASE + 143, 255)])
                bracket = read_bracket(lambda: f"{_BOOT}\n123.45\n{raw}\n", stamp=lambda: next(stamps))
                self.assertEqual(
                    bracket,
                    Bracket(_BASE - 101, _BASE + 143, 11, 255, expected_ns, expected_precision, 123_450_000_000, _BOOT),
                )

    def test_microsecond_probe_qualifies_an_interval_inside_one_wall_second(self):
        readings = pair(0)
        raw_seconds = str(_BASE // 1_000_000_000)

        def read_pair(wall_times):
            results = []
            for bracket, uptime, wall in zip(readings, ("1.00", "1.10"), wall_times):
                stamps = iter(
                    [
                        (bracket.gateway_before_ns, bracket.gateway_mono_before_ns),
                        (bracket.gateway_after_ns, bracket.gateway_mono_after_ns),
                    ]
                )
                results.append(read_bracket(lambda: f"{_BOOT}\n{uptime}\n{wall}\n", stamp=lambda: next(stamps)))
            return make_clock_sample(*results, **_SCOPE)

        self.assertIsNone(read_pair((raw_seconds, raw_seconds)))
        qualified = read_pair((f"{raw_seconds}.000000", f"{raw_seconds}.100000"))
        self.assertEqual(qualified["valid_from"], (AT + timedelta(microseconds=1)).isoformat())
        self.assertEqual(qualified["valid_until"], (AT + timedelta(microseconds=99_999)).isoformat())

    def test_offset_sign_rounding_and_rfc3339_validity_bounds(self):
        for offset, expected in ((1_300_000_000, (1199, 1421)), (-1_300_000_000, (-1401, -1179))):
            with self.subTest(offset=offset):
                first, last = pair(offset)
                result = make_clock_sample(first, last, **_SCOPE)
                lower, upper = result["offset_lower_ms"], result["offset_upper_ms"]
                self.assertEqual((lower, upper), expected)
                self.assertLessEqual(lower * _NS_PER_MS, first.gateway_before_ns - last.node_wall_ns)
                self.assertGreaterEqual(upper * _NS_PER_MS, last.gateway_after_ns - first.node_wall_ns + 999)
                self.assertEqual(result["valid_from"], (AT + timedelta(microseconds=1)).isoformat())
                self.assertEqual(result["valid_until"], (AT + timedelta(microseconds=99_999)).isoformat())

    def test_second_precision_shrinks_the_node_window_and_widens_offset(self):
        first, last = pair(0)
        first = replace(first, node_wall_ns=_BASE, node_wall_precision_ns=1_000_000_000)
        last = replace(
            last,
            node_wall_ns=_BASE + 2_000_000_000,
            node_wall_precision_ns=1_000_000_000,
            node_uptime_ns=3_000_000_000,
            gateway_before_ns=last.gateway_before_ns + 1_900_000_000,
            gateway_after_ns=last.gateway_after_ns + 1_900_000_000,
            gateway_mono_before_ns=last.gateway_mono_before_ns + 1_900_000_000,
            gateway_mono_after_ns=last.gateway_mono_after_ns + 1_900_000_000,
        )
        self.assertIsNone(make_clock_sample(first, last, **_SCOPE))  # Greater than five seconds of uncertainty.
        last = replace(
            last,
            node_uptime_ns=last.node_uptime_ns - 1_000_000_000,
            gateway_before_ns=last.gateway_before_ns - 1_000_000_000,
            gateway_after_ns=last.gateway_after_ns - 1_000_000_000,
            gateway_mono_before_ns=last.gateway_mono_before_ns - 1_000_000_000,
            gateway_mono_after_ns=last.gateway_mono_after_ns - 1_000_000_000,
        )
        result = make_clock_sample(first, last, **_SCOPE)
        self.assertEqual(result["valid_from"], (AT + timedelta(seconds=1)).isoformat())
        self.assertEqual(result["valid_until"], (AT + timedelta(microseconds=1_999_999)).isoformat())
        self.assertEqual((result["offset_lower_ms"], result["offset_upper_ms"]), (-3000, 1021))

    def test_restarts_clock_steps_invalid_probe_and_oversized_bounds_are_unqualified(self):
        first, last = pair(0)
        for bad in (
            None,
            replace(last, node_boot_id=_OTHER_BOOT),
            replace(last, node_uptime_ns=last.node_uptime_ns + 1_000_000_000),
            replace(last, gateway_after_ns=last.gateway_after_ns + 500_000_000),
            replace(
                last,
                gateway_after_ns=last.gateway_after_ns + 5_000_000_000,
                gateway_mono_after_ns=last.gateway_mono_after_ns + 5_000_000_000,
            ),
        ):
            with self.subTest(reading=bad):
                self.assertIsNone(make_clock_sample(first, bad, **_SCOPE))
        stamps = iter([(_BASE, 0), (_BASE + 1, 1)])
        self.assertIsNone(read_bracket(lambda: "not-a-node-clock", stamp=lambda: next(stamps)))

    def test_configured_snapshot_preserves_only_verified_provenance_reference(self):
        qualified = make_clock_sample(*pair(0), **_SCOPE)
        serialized = {key: value for key, value in qualified.items() if key != "evidence_sha256"}
        encoded = json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(qualified["evidence_sha256"], hashlib.sha256(encoded).hexdigest())
        raw, identity = sample()
        raw["time"] = identity["generated_at"] = (AT + timedelta(milliseconds=50)).isoformat()
        identity["clock_samples"] = [qualified]
        normalized = parse_tetragon(raw, data_origin="real", identity_index=identity)
        self.assertEqual(normalized["identity"]["clock_sample"]["evidence_sha256"], qualified["evidence_sha256"])
        self.assertNotIn("measurement", normalized["identity"]["clock_sample"])
        qualified["offset_upper_ms"] += 1
        tampered = parse_tetragon(raw, data_origin="real", identity_index=identity)
        self.assertNotIn("clock_sample", tampered["identity"])


class ClockCollectorTests(TestCase):
    def collect(
        self, output, *, gateway_boot=_BOOT, restart_after=False, second_worker=None, missing_second_agent=False
    ):
        calls = []
        gateway_reads = 0
        workers = {"node": CID}
        if second_worker is not None:
            workers["node-2"] = _SECOND_CID

        def runner(command, *, timeout=None):
            nonlocal gateway_reads
            calls.append((command, timeout))
            if "nodes" in command:
                value = {"items": [{"metadata": {"name": node}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}} for node in ("gateway-node", *workers.keys())]}
            elif command[-3:] == ["gateway-pod", "-o", "json"]:
                gateway_reads += 1
                value = {
                    "metadata": {"uid": "gateway-uid"},
                    "spec": {"nodeName": "gateway-node"},
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [
                            {
                                "name": "gateway",
                                "ready": True,
                                "containerID": "containerd://gateway",
                                "restartCount": int(restart_after and gateway_reads > 1),
                            }
                        ],
                    },
                }
            elif "app.kubernetes.io/name=tetragon" in command:
                value = {
                    "items": [
                        {
                            "metadata": {"name": node + "-agent", "uid": node + "-agent-uid"},
                            "spec": {"nodeName": node},
                            "status": {"containerStatuses": [{"name": "tetragon", "ready": True, "restartCount": 0}]},
                        }
                        for node in ("gateway-node", *workers.keys())
                        if node != "node-2" or not missing_second_agent
                    ]
                }
            elif "tracingpoliciesnamespaced" in command:
                value = {"items": []}
            elif PROC_SCAN in command:
                cid = command[-1]
                if cid == _SECOND_CID and second_worker == "empty":
                    value = ""
                else:
                    if cid == _SECOND_CID and second_worker == "wrong_cid":
                        cid = CID
                    value = "\0".join([cid, "77", "pid:[123]", "1000", "12", "/bin/python3", "100", "7:123", "", ""])
            else:
                value = {
                    "items": [
                        {
                            "metadata": {"name": f"engine-{node}", "uid": f"pod-{node}", "labels": {}},
                            "spec": {"nodeName": node},
                            "status": {
                                "phase": "Running",
                                "containerStatuses": [
                                    {
                                        "name": "engine",
                                        "containerID": "containerd://" + cid,
                                        "state": {"running": True},
                                    }
                                ],
                            },
                        }
                        for node, cid in workers.items()
                    ]
                }
            return SimpleNamespace(returncode=0, stdout=value if isinstance(value, str) else json.dumps(value))

        collector = IdentityCollector(
            "kind-test",
            "serving",
            "app=engine",
            output,
            runner=runner,
            gateway_pod="gateway-pod",
            gateway_session=_SESSION,
        )
        first, last = pair(0)
        gateway_probe = replace(first, node_boot_id=gateway_boot)
        worker_probes = (first, last) * (len(workers) - int(missing_second_agent))
        with (
            patch.object(Path, "read_text", return_value=_BOOT),
            patch.object(collector, "_node_clock", side_effect=(gateway_probe, *worker_probes, gateway_probe)) as probes,
        ):
            result = collector.collect()
        return result, calls, [call.args[0] for call in probes.call_args_list]

    def test_existing_snapshot_writer_publishes_bound_clock_only_for_stable_local_gateway(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "identities.json"
            result, calls, probes = self.collect(output)
            self.assertEqual(result["state"], "ok")
            self.assertEqual(output.stat().st_mode & 0o777, 0o640)
            self.assertEqual(json.loads(output.read_text()), result)
            clock = result["clock_samples"][0]
            self.assertEqual(clock["measurement"]["gateway"]["pod_uid"], "gateway-uid")
            self.assertEqual(clock["gateway_observation_session_id"], _SESSION)
            self.assertEqual(clock["node"], "node")
            self.assertEqual(probes, ["gateway-node-agent", "node-agent", "node-agent", "gateway-node-agent"])
            self.assertIn(("get", 2), [(command[5], timeout) for command, timeout in calls])

    def test_wrong_gateway_host_or_restarted_gateway_leaves_process_evidence_intact(self):
        for options in ({"gateway_boot": _OTHER_BOOT}, {"restart_after": True}):
            with self.subTest(options=options), TemporaryDirectory() as directory:
                result, _, _ = self.collect(Path(directory) / "identities.json", **options)
                self.assertEqual(result["state"], "ok")
                self.assertEqual(len(result["records"]), 1)
                self.assertNotIn("clock_samples", result)
                self.assertFalse(result["node_coverage"][0]["clock_sample"])

    def test_coverage_binds_both_workers_to_their_scoped_agent(self):
        with TemporaryDirectory() as directory:
            result, calls, _ = self.collect(Path(directory) / "identities.json", second_worker="present")
        self.assertEqual(result["state"], "ok")
        self.assertEqual([r["node"] for r in result["records"]], ["node", "node-2"])
        self.assertEqual([s["node"] for s in result["clock_samples"]], ["node", "node-2"])
        self.assertEqual(
            [(command[6], command[-1]) for command, _ in calls if PROC_SCAN in command],
            [("node-agent", CID), ("node-2-agent", _SECOND_CID)],
        )
        self.assertEqual(
            result["node_coverage"],
            [
                {
                    "node": node,
                    "agent_pod_uid": node + "-agent-uid",
                    "scoped_container_count": 1,
                    "sampled_container_count": 1,
                    "process_count": 1,
                    "clock_sample": True,
                }
                for node in ("node", "node-2")
            ],
        )

    def test_no_process_observed_is_distinct_from_unavailable_or_wrong_node(self):
        for second_worker, missing_agent in (("empty", False), ("wrong_cid", False), ("present", True)):
            with self.subTest(second_worker=second_worker, missing_agent=missing_agent), TemporaryDirectory() as directory:
                result, _, _ = self.collect(
                    Path(directory) / "identities.json",
                    second_worker=second_worker,
                    missing_second_agent=missing_agent,
                )
                first, second = result["node_coverage"]
                self.assertEqual(first["process_count"], 1)
                self.assertEqual(second["scoped_container_count"], 1)
                self.assertEqual(second["agent_pod_uid"], None if missing_agent else "node-2-agent-uid")
                if second_worker == "empty":
                    self.assertEqual(result["state"], "ok")
                    self.assertEqual(second["sampled_container_count"], 0)
                    self.assertEqual(second["process_count"], 0)
                else:
                    self.assertEqual(result["state"], "error")
                    self.assertEqual(result["records"], [])
                    self.assertNotIn("clock_samples", result)
                    self.assertIsNone(second["process_count"])
                    self.assertFalse(any(row["clock_sample"] for row in result["node_coverage"]))

    def test_node_probe_uses_only_trusted_agent_and_two_second_deadline(self):
        result = SimpleNamespace(returncode=0, stdout=f"{_BOOT}\n1.01\n{_BASE}\n")
        with TemporaryDirectory() as directory, patch("tools.tetragon_identities.run") as runner:
            runner.return_value = result
            collector = IdentityCollector("test", "serving", "app=engine", Path(directory) / "out", runner=runner)
            self.assertIsNotNone(collector._node_clock("agent-one"))
            runner.assert_called_once_with(
                [
                    "kubectl",
                    "--context",
                    "test",
                    "-n",
                    "kube-system",
                    "exec",
                    "agent-one",
                    "-c",
                    "tetragon",
                    "--",
                    "sh",
                    "-c",
                    NODE_CLOCK_COMMAND,
                ],
                timeout=2,
            )


def test_collector_automatically_rebinds_current_gateway_and_discards_racing_pod(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from tools.tetragon_identities import IdentityCollector

    collector = IdentityCollector(
        "test", "serving", "app=engine", tmp_path / "identities",
        gateway_selector="app=serving-gateway",
    )
    boot = "00000000-0000-0000-0000-000000000001"
    monkeypatch.setattr(Path, "read_text", lambda *args, **kwargs: boot)
    monkeypatch.setattr(collector, "_node_clock", lambda name: SimpleNamespace(node_boot_id=boot))

    def pod(number):
        return {
            "metadata": {"name": f"gateway-{number}", "uid": f"pod-{number}"},
            "spec": {"nodeName": "gateway-node"},
            "status": {
                "phase": "Running",
                "containerStatuses": [
                    {"name": "gateway", "ready": True, "containerID": f"generation-{number}", "restartCount": 0}
                ],
            },
        }

    seen = []
    selected = 1
    observed = 1

    def kubernetes(*args, **kwargs):
        seen.append(args)
        if args[:2] == ("get", "pods"):
            return json.dumps({"items": [pod(selected)]})
        if args[0] == "logs":
            return f"BYUL_CLOCK_SESSION {str(selected) * 32}\n"
        return json.dumps(pod(observed))

    monkeypatch.setattr(collector, "kube", kubernetes)
    agents = {"gateway-node": "local-agent"}
    assert collector._gateway_binding(agents)["pod_uid"] == "pod-1"
    assert collector.gateway_session == "1" * 32
    selected = 2
    assert collector._gateway_binding(agents) is None
    assert collector.gateway_session == "1" * 32
    observed = 2
    assert collector._gateway_binding(agents)["pod_uid"] == "pod-2"
    assert collector.gateway_session == "2" * 32
    assert sum(call[0] == "logs" for call in seen) == 3



def test_measured_clock_gap_rejects_wall_step_on_same_boot():
    from serving_runtime.enforcement.attribution import _clock_progress_uncertainty

    source = {"gateway": {"pod_uid": "same"}, "tetragon_pod_uid": "agent"}
    start = {"node_boot_sha256": "same", "gateway_after_ns": 2_000_000_000,
             "gateway_mono_after_ns": 3_000_000_000, "gateway_mono_before_ns": 2_990_000_000, "node_wall_ns": 5_000_000_000,
             "node_uptime_ns": 4_000_000_000, "node_wall_precision_ns": 1}
    end = {"node_boot_sha256": "same", "gateway_before_ns": 8_000_000_000,
           "gateway_mono_before_ns": 9_000_000_000, "gateway_mono_after_ns": 9_010_000_000, "node_wall_ns": 11_000_000_000,
           "node_uptime_ns": 10_000_000_000, "node_wall_precision_ns": 1}
    assert _clock_progress_uncertainty({**source, "last": start}, {**source, "first": end}) == 21
    stepped = {**end, "node_wall_ns": end["node_wall_ns"] + 1_000_000_000}
    assert _clock_progress_uncertainty({**source, "last": start}, {**source, "first": stepped}) is None
    gateway_step = {**end, "gateway_before_ns": end["gateway_before_ns"] + 80_000_000}
    assert _clock_progress_uncertainty({**source, "last": start}, {**source, "first": gateway_step}) is None

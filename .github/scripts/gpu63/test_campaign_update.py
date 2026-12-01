"""Campaign front step parts that need no cluster (decision A)."""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

import campaign_update as front
import stock_capture as stock
from guard.collectors import sensor_chain
from guard.executors.kubernetes_normal_startup_load import sensor_overlay
from tests.builders import environment

ARGV = ["/models", "--tensor-parallel-size", "1"]
SESSION = "ab" * 16
HOSTS = {"sensor-chain": "/run/chain", "lifecycle-assets": "/run/lifecycle", "lifecycle-data": "/run/data",
         "engine-callbacks": "/run/callbacks", "native-input": "/run/native", "native-input-data": "/run/native-data",
         "profiler-traces": "/run/traces"}
PARTS = {"lifecycle": "a" * 64, "engine_callbacks": "b" * 64, "native_input": "c" * 64}


def _stock():
    container = {"name": "engine", "args": list(ARGV), "env": [{"name": "HF_HUB_OFFLINE", "value": "1"}],
                 "volumeMounts": [{"name": "models", "mountPath": "/models", "readOnly": True}]}
    deployment = {"spec": {"template": {"spec": {"containers": [container],
                                                 "volumes": [{"name": "models", "hostPath": {"path": "/m"}}]}}}}
    return deployment, {"launch": {"argv": list(ARGV)}}


def test_sensors_are_added_as_the_declared_overlay_only():
    deployment, metadata = _stock()
    overlay = front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION)
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    # LIF-01 accepts exactly this declaration and compares argv + overlay args.
    env, args = sensor_overlay({"guard_sensor_overlay": overlay})
    assert container["args"] == ARGV + args and metadata["launch"]["argv"] == ARGV
    assert env["PYTHONPATH"] == sensor_chain.pythonpath(PARTS)
    assert {row["name"]: row["value"] for row in container["env"]} == {"HF_HUB_OFFLINE": "1", **env}
    mounts = {row["mountPath"]: row["readOnly"] for row in container["volumeMounts"]}
    assert mounts == {"/models": True, "/guard-sensor-chain": True, "/guard-lifecycle": True,
                      "/guard-lifecycle/data": False, "/guard-lifecycle/engine-callbacks": True,
                      "/guard-native-input": True, "/guard-native-input/data": False,
                      "/guard-profiler-traces": False}
    paths = [row["mountPath"] for row in container["volumeMounts"]]
    assert paths.index("/guard-lifecycle") < paths.index("/guard-lifecycle/engine-callbacks")
    assert json.loads(args[3])["torch_profiler_dir"] == "/guard-profiler-traces/" + SESSION


@pytest.mark.parametrize("damage", ["missing-required", "unknown-mount", "part-without-mount", "relative",
                                    "preset-env", "changed-argv", "part-without-data"])
def test_attachment_refuses_anything_outside_the_closed_overlay(damage):
    deployment, metadata = _stock()
    hosts, parts = dict(HOSTS), dict(PARTS)
    if damage == "missing-required":
        del hosts["profiler-traces"]
    elif damage == "unknown-mount":
        hosts["extra"] = "/run/extra"
    elif damage == "part-without-mount":
        del hosts["native-input"]
    elif damage == "part-without-data":
        del hosts["native-input-data"]
    elif damage == "relative":
        hosts["sensor-chain"] = "run/chain"
    elif damage == "preset-env":
        deployment["spec"]["template"]["spec"]["containers"][0]["env"].append({"name": "PYTHONPATH", "value": "/x"})
    else:
        metadata["launch"]["argv"] = ARGV[:1]
    before = deepcopy(deployment)
    with pytest.raises(ValueError):
        front.attach_sensors(deployment, metadata, hosts, parts, SESSION)
    assert deployment == before


def test_release_profiles_are_the_campaign_composites():
    assert front.campaign_profile("0.31.0").endswith("/38") and front.campaign_profile("0.30.0").endswith("/37")
    with pytest.raises(ValueError, match="^CAMPAIGN_RELEASE_PROFILE_UNAVAILABLE$"):
        front.campaign_profile("0.7.0")


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def test_handoff_waits_for_the_baseline_marker_then_publishes_the_verified_candidate(tmp_path):
    clock, calls = _Clock(), []

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 3:
            (tmp_path / "baseline-dispatched.txt").write_text("ATTEMPT\n")

    def start():
        calls.append("start")
        clock.now += 120
        return {"target": b"{}"}

    report = front.handoff(tmp_path, guard_alive=lambda: True, remove_baseline=lambda: calls.append("remove"),
                           start_candidate=start, publish_candidate=lambda c: calls.append(("publish", c["target"])),
                           deadline=1000, clock=clock, sleep=sleep)
    assert calls == ["remove", "start", ("publish", b"{}")]
    assert report["candidate_published"] and report["within_transition_wait"] is True


def test_handoff_stops_without_touching_workloads_when_guard_ends_first(tmp_path):
    clock = _Clock()
    touched = []
    report = front.handoff(tmp_path, guard_alive=lambda: False, remove_baseline=lambda: touched.append(1),
                           start_candidate=lambda: touched.append(2), publish_candidate=lambda c: touched.append(3),
                           deadline=1000, clock=clock, sleep=clock.sleep)
    assert touched == [] and report["stopped_before_marker"] and not report["baseline_dispatched"]


def test_a_late_candidate_is_reported_outside_the_transition_wait(tmp_path):
    (tmp_path / "baseline-dispatched.txt").write_text("ATTEMPT\n")
    clock = _Clock()

    def start():
        clock.now += front.TRANSITION_WAIT_SECONDS + 1

    report = front.handoff(tmp_path, guard_alive=lambda: True, remove_baseline=lambda: None, start_candidate=start,
                           publish_candidate=lambda c: None, deadline=1000, clock=clock, sleep=clock.sleep)
    assert report["within_transition_wait"] is False


def test_publish_is_atomic_and_readable(tmp_path):
    path = tmp_path / "candidate-target.json"
    front.publish(path, b'{"a": 1}')
    assert path.read_bytes() == b'{"a": 1}' and oct(path.stat().st_mode & 0o777) == "0o644"
    assert not list(tmp_path.glob(".*.partial"))


def test_stock_checks_see_the_stock_pod_under_the_declared_overlay():
    deployment, metadata = _stock()
    original = deepcopy(deployment["spec"]["template"])
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION)
    template = deployment["spec"]["template"]
    assert stock.strip_sensor_overlay(template, None) is template
    assert stock.strip_sensor_overlay(template, metadata["sensor_overlay"]) == original
    assert metadata["sensor_overlay"]["declaration"]["schema"] == "guard-sensor-overlay/1"


@pytest.mark.parametrize("change", ["extra-env", "dropped-arg", "moved-mount", "other-host"])
def test_anything_beyond_the_declared_overlay_still_fails_the_stock_checks(change):
    deployment, metadata = _stock()
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION)
    template = deployment["spec"]["template"]
    container = template["spec"]["containers"][0]
    if change == "extra-env":
        container["env"].append({"name": "LD_PRELOAD", "value": "/x.so"})
    elif change == "dropped-arg":
        container["args"].pop()
    elif change == "moved-mount":
        container["volumeMounts"][-1]["readOnly"] = True
    else:
        template["spec"]["volumes"][-1]["hostPath"]["path"] = "/elsewhere"
    with pytest.raises(ValueError, match="^MAIN_SENSOR_OVERLAY_CHANGED$"):
        stock.strip_sensor_overlay(template, metadata["sensor_overlay"])


def test_a_declared_environment_matches_only_the_same_recorded_facts():
    declared = environment(id="ENV-DECLARED", engine={"name": "vllm", "version": "0.31.0"})
    observed = environment(id="ENV-OBSERVED", engine={"name": "vllm", "version": "0.31.0"})
    other = environment(id="ENV-OTHER", engine={"name": "vllm", "version": "0.30.0"})
    assert stock.same_environment(declared, observed) and not stock.same_environment(declared, other)


def test_callback_manifests_bind_each_version_session_env_and_target(tmp_path):
    from guard.executors import cache_timing_group as group
    from guard.executors import engine_callback_projection as projection
    from guard.models import canonical_json, sha256_hex
    cases = front.callback_cases(tmp_path / "cases")
    env = environment(id="ENV-SIDE", engine={"name": "vllm", "version": "0.31.0"})
    target = {"lab": False, "kubernetes": {"run_id": "run"}, "guard_sensor_overlay": {"schema": "guard-sensor-overlay/1"}}
    written = []

    def write(path, raw):
        written.append(path.relative_to(tmp_path / "out").as_posix())
        path.write_bytes(raw)

    paths = front.callback_manifests({"session": SESSION}, env, target, cases, tmp_path / "out", write=write)
    assert set(paths) == set(front.CALLBACK_CHECKS) == {"REQ-17", "REQ-18"}
    # The group's parts exist before the group manifest that names them.
    assert written == ["REQ-17/part-1.json", "REQ-17/part-2.json", "REQ-17/manifest.json", "REQ-18/manifest.json"]
    for check, path in paths.items():
        manifest = json.loads(path.read_bytes())
        assert manifest["session"] == SESSION and manifest["target_sha256"] == sha256_hex(canonical_json(target))
        assert manifest["environment_ref"] == env.ref().model_dump(mode="json")
    timing = json.loads(paths["REQ-17"].read_bytes())
    assert timing["schema"] == group.SCHEMA and len(group.load_parts(timing, paths["REQ-17"].parent)) == group.PARTS
    assert json.loads(paths["REQ-18"].read_bytes())["schema"] == projection.SCHEMA


def test_both_versions_get_identical_callback_cases(tmp_path):
    first, second = front.callback_cases(tmp_path / "a"), front.callback_cases(tmp_path / "b")
    assert first == second and len(first["REQ-17"]) == 2


def test_a_missing_cilium_agent_leaves_plt07_its_own_gap_and_keeps_the_target():
    result = {}
    target = {"lab": False, "kubernetes": {}}
    augment = front.cilium_agent_pin(stock, "/nonexistent-kubeconfig", "baseline", result)
    assert augment(target, None) is target and "cilium_agent" not in target
    assert set(result["plt07_cilium_errors"]) == {"baseline"}

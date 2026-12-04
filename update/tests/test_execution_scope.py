"""SUP-04 execution-code scope evidence (stage 1): the guard sensor overlay is excluded only on an exact match."""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

from guard.collectors import sensor_chain
from guard.executors import execution_scope as scope
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA

ENTRY = ["/usr/local/bin/entry"]
ARGV = ["serve", "/models/fixture"]
SECRET = "EXAMPLE_SCOPE_PRIVATE_5d1e"
# Callback-only campaign shape plus the PLT-09 record transport.
HOSTS = {"sensor-chain": "/run/chain", "lifecycle-data": "/run/data", "engine-callbacks": "/run/callbacks",
         "record-transport": "/run/transport"}
PYTHONPATH = sensor_chain.pythonpath({"engine_callbacks": None})


def fixture(*, declare_mounts=True):
    names = [name for name in sensor_chain.OVERLAY_MOUNTS if name in HOSTS]
    mounts = [{"name": name, "mountPath": sensor_chain.OVERLAY_MOUNTS[name][0],
               "readOnly": sensor_chain.OVERLAY_MOUNTS[name][1]} for name in names]
    volumes = [{"name": name, "hostPath": {"path": HOSTS[name], "type": "Directory"}} for name in names]
    target = {"engine": {"command": list(ENTRY)}, "comparison_config": {"launch": {"argv": list(ARGV)}},
              "guard_sensor_overlay": {"schema": SENSOR_OVERLAY_SCHEMA, "env": {"PYTHONPATH": PYTHONPATH}, "args": []}}
    if declare_mounts:
        target["guard_sensor_mounts"] = {"schema": scope.SENSOR_MOUNTS_SCHEMA, "mounts": deepcopy(mounts),
                                         "volumes": deepcopy(volumes)}
    container = {"name": "engine", "command": list(ENTRY), "args": list(ARGV),
                 "env": [{"name": "HF_TOKEN", "value": SECRET}, {"name": "PYTHONPATH", "value": PYTHONPATH}],
                 "volumeMounts": [{"name": "models", "mountPath": "/models", "readOnly": True}, *deepcopy(mounts)]}
    pod = {"spec": {"containers": [container],
                    "volumes": [{"name": "models", "hostPath": {"path": "/srv/" + SECRET}}, *deepcopy(volumes)]}}
    return target, pod


def analyze(target, pod):
    result = scope.analyze(target, pod, "engine")
    assert result["complete"] is False and result["schema"] == scope.SCHEMA
    assert list(result["not_observed"]) == list(scope.NOT_OBSERVED)
    assert SECRET not in json.dumps(result)
    return result


def names(rows):
    return [row["name"] for row in rows]


def mount(pod, name):
    return next(row for row in pod["spec"]["containers"][0]["volumeMounts"] if row["name"] == name)


def volume(pod, name):
    return next(row for row in pod["spec"]["volumes"] if row["name"] == name)


@pytest.mark.parametrize("declare_mounts", [True, False])
def test_exact_overlay_is_excluded_and_everything_else_stays_visible(declare_mounts):
    result = analyze(*fixture(declare_mounts=declare_mounts))
    overlay = result["guard_sensor_overlay"]
    assert names(overlay["excluded"]["mounts"]) == ["sensor-chain", "lifecycle-data", "engine-callbacks",
                                                    "record-transport"]
    assert {row["name"]: row["host_path"] for row in overlay["excluded"]["mounts"]} == HOSTS
    assert overlay["excluded"]["env"] == [{"name": "PYTHONPATH", "value": PYTHONPATH}]
    assert overlay["excluded"]["args"] == [] and overlay["declared_not_observed"] == []
    assert overlay["mounts_declared"] is declare_mounts
    # The model mount is a candidate; its host path is not recorded.
    assert result["candidates"]["mounts"] == [{"name": "models", "mountPath": "/models", "readOnly": True,
                                               "host_path": None, "volume_kind": "hostPath", "extra_fields": []}]
    assert result["reasons"] == [] and result["diagnostic_codes"] == []


def test_the_api_servers_omitted_false_read_only_is_the_same_mount():
    target, pod = fixture()
    del mount(pod, "lifecycle-data")["readOnly"]
    assert "lifecycle-data" in names(analyze(target, pod)["guard_sensor_overlay"]["excluded"]["mounts"])


@pytest.mark.parametrize("change", ["chain-writable", "callbacks-host-type", "callbacks-empty-dir"])
def test_a_changed_required_or_part_mount_excludes_nothing(change):
    target, pod = fixture()
    if change == "chain-writable":
        mount(pod, "sensor-chain")["readOnly"] = False
    elif change == "callbacks-host-type":
        volume(pod, "engine-callbacks")["hostPath"]["type"] = "DirectoryOrCreate"
    else:
        row = volume(pod, "engine-callbacks")
        row.pop("hostPath")
        row["emptyDir"] = {}
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["excluded"]["mounts"] == []
    assert "SUP04_SENSOR_OVERLAY_INCOMPLETE" in result["diagnostic_codes"]
    assert set(names(result["candidates"]["mounts"])) == {"models", *HOSTS}
    assert all(row["host_path"] is None for row in result["candidates"]["mounts"])
    # A candidate on the PYTHONPATH is reported as such.
    assert "SUP04_CANDIDATE_MOUNT_ON_CODE_PATH" in result["reasons"]
    assert sensor_chain.CHAIN_ROOT in result["candidates"]["mounts_on_code_path"]


@pytest.mark.parametrize("change", ["sub-path", "propagation", "empty-dir", "declared-elsewhere"])
def test_an_optional_overlay_mount_that_differs_is_a_candidate(change):
    target, pod = fixture()
    if change == "sub-path":
        mount(pod, "record-transport")["subPath"] = "x"
    elif change == "propagation":
        mount(pod, "record-transport")["mountPropagation"] = "HostToContainer"
    elif change == "empty-dir":
        row = volume(pod, "record-transport")
        row.pop("hostPath")
        row["emptyDir"] = {}
    else:
        target["guard_sensor_mounts"]["volumes"][-1]["hostPath"]["path"] = "/run/other"
    result = analyze(target, pod)
    overlay = result["guard_sensor_overlay"]
    assert names(overlay["excluded"]["mounts"]) == ["sensor-chain", "lifecycle-data", "engine-callbacks"]
    candidate, = [row for row in result["candidates"]["mounts"] if row["name"] == "record-transport"]
    assert candidate["host_path"] is None
    if change == "sub-path":
        assert candidate["extra_fields"] == ["subPath"]
    if change == "empty-dir":
        assert candidate["volume_kind"] == "emptyDir"
    assert overlay["declared_not_observed"] == [{"name": "record-transport", "mountPath": "/guard-record-transport",
                                                 "readOnly": True}]
    assert "SUP04_SENSOR_MOUNTS_DECLARED_NOT_OBSERVED" in result["diagnostic_codes"]


def test_an_unlisted_host_mount_is_a_candidate():
    target, pod = fixture()
    pod["spec"]["containers"][0]["volumeMounts"].append({"name": "extra", "mountPath": "/opt/x"})
    pod["spec"]["volumes"].append({"name": "extra", "hostPath": {"path": "/srv/x", "type": "Directory"}})
    result = analyze(target, pod)
    assert names(result["candidates"]["mounts"]) == ["models", "extra"]
    assert len(result["guard_sensor_overlay"]["excluded"]["mounts"]) == 4


@pytest.mark.parametrize("change, reasons", [
    ("other-pythonpath", {"SUP04_OVERLAY_ENV_CHANGED", "SUP04_UNDECLARED_CODE_ENV", "SUP04_OVERLAY_ENV_MISSING"}),
    ("value-from", {"SUP04_OVERLAY_ENV_CHANGED", "SUP04_UNDECLARED_CODE_ENV", "SUP04_OVERLAY_ENV_MISSING"}),
    ("ld-preload", {"SUP04_UNDECLARED_CODE_ENV"}),
    ("env-from", {"SUP04_ENV_FROM_UNRESOLVED"}),
    ("extra-arg", {"SUP04_ARGS_CHANGED"}),
    ("other-command", {"SUP04_COMMAND_CHANGED"}),
    ("undeclared-launch", {"SUP04_LAUNCH_UNDECLARED"}),
])
def test_launch_and_code_path_env_outside_the_overlay_are_reasons(change, reasons):
    target, pod = fixture()
    container = pod["spec"]["containers"][0]
    if change == "other-pythonpath":
        container["env"][1]["value"] = PYTHONPATH + ":/opt/" + SECRET
    elif change == "value-from":
        container["env"][1] = {"name": "PYTHONPATH", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "k"}}}
    elif change == "ld-preload":
        container["env"].append({"name": "LD_PRELOAD", "value": "/opt/" + SECRET + ".so"})
    elif change == "env-from":
        container["envFrom"] = [{"secretRef": {"name": SECRET}}]
    elif change == "extra-arg":
        container["args"].append("--" + SECRET)
    elif change == "other-command":
        container["command"] = ["/bin/" + SECRET]
    else:
        del target["engine"]["command"]
    result = analyze(target, pod)
    assert set(result["reasons"]) == reasons
    for row in result["candidates"]["code_env"]:
        assert set(row) == {"name", "value_from", "value_sha256"}


@pytest.mark.parametrize("damage, code", [
    ("overlay-extra-key", "LIF01_BOOT_LAUNCH_UNQUALIFIED"),
    ("mounts-read-write-chain", "SUP04_SENSOR_MOUNTS_UNQUALIFIED"),
    ("mounts-unknown-name", "SUP04_SENSOR_MOUNTS_UNQUALIFIED"),
    ("mounts-other-schema", "SUP04_SENSOR_MOUNTS_UNQUALIFIED"),
    ("mounts-volume-mismatch", "SUP04_SENSOR_MOUNTS_UNQUALIFIED"),
])
def test_a_damaged_declaration_excludes_nothing(damage, code):
    target, pod = fixture()
    declared = target["guard_sensor_mounts"]
    if damage == "overlay-extra-key":
        target["guard_sensor_overlay"]["mounts"] = []
    elif damage == "mounts-read-write-chain":
        declared["mounts"][0]["readOnly"] = False
    elif damage == "mounts-unknown-name":
        declared["mounts"].append({"name": "extra", "mountPath": "/opt/x", "readOnly": True})
    elif damage == "mounts-other-schema":
        declared["schema"] = "guard-sensor-mounts/2"
    else:
        declared["volumes"].pop()
    result = analyze(target, pod)
    assert code in result["diagnostic_codes"]
    assert result["guard_sensor_overlay"]["excluded"]["mounts"] == []
    assert set(names(result["candidates"]["mounts"])) == {"models", *HOSTS}


def test_without_an_overlay_declaration_every_sensor_mount_stays_a_candidate():
    target, pod = fixture()
    del target["guard_sensor_overlay"], target["guard_sensor_mounts"]
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["declared"] is False
    assert result["guard_sensor_overlay"]["excluded"] == {"env": [], "args": [], "mounts": []}
    assert set(names(result["candidates"]["mounts"])) == {"models", *HOSTS}
    assert "SUP04_UNDECLARED_CODE_ENV" in result["reasons"]


@pytest.mark.parametrize("pod", [{}, {"spec": {"containers": []}}, {"spec": {"containers": [{"name": "other"}]}}])
def test_a_missing_engine_container_is_unavailable_not_empty(pod):
    target, _ = fixture()
    result = analyze(target, pod)
    assert result["collected"] is False and result["candidates"] is None
    assert result["diagnostic_codes"] == ["SUP04_EXECUTION_SCOPE_CONTAINER_UNAVAILABLE"]


# Lifecycle overlay: the LIF-01 closed settings path and LIF-14 profiler arguments appended after argv.
LIFECYCLE_HOSTS = {"sensor-chain": "/run/chain", "lifecycle-assets": "/run/lifecycle", "lifecycle-data": "/run/data",
                   "profiler-traces": "/run/traces"}
PROFILER_ARGS = ["--middleware", "guard_lifecycle_sensor.Middleware", "--profiler-config",
                 json.dumps({"profiler": "torch", "torch_profiler_dir": "/guard-profiler-traces/" + "ab" * 16,
                             "torch_profiler_with_stack": False, "ignore_frontend": True}, separators=(",", ":"))]


def lifecycle_fixture():
    env = {"PYTHONPATH": sensor_chain.pythonpath({"lifecycle": None}),
           "GUARD_LIFECYCLE_CONFIG": "/guard-lifecycle/settings.json"}
    names_ = [name for name in sensor_chain.OVERLAY_MOUNTS if name in LIFECYCLE_HOSTS]
    mounts = [{"name": name, "mountPath": sensor_chain.OVERLAY_MOUNTS[name][0],
               "readOnly": sensor_chain.OVERLAY_MOUNTS[name][1]} for name in names_]
    volumes = [{"name": name, "hostPath": {"path": LIFECYCLE_HOSTS[name], "type": "Directory"}} for name in names_]
    target = {"engine": {"command": list(ENTRY)}, "comparison_config": {"launch": {"argv": list(ARGV)}},
              "guard_sensor_overlay": {"schema": SENSOR_OVERLAY_SCHEMA, "env": dict(env), "args": list(PROFILER_ARGS)},
              "guard_sensor_mounts": {"schema": scope.SENSOR_MOUNTS_SCHEMA, "mounts": deepcopy(mounts),
                                      "volumes": deepcopy(volumes)}}
    container = {"name": "engine", "command": list(ENTRY), "args": [*ARGV, *PROFILER_ARGS],
                 "env": [{"name": "HF_TOKEN", "value": SECRET}, *({"name": k, "value": v} for k, v in env.items())],
                 "volumeMounts": deepcopy(mounts)}
    return target, {"spec": {"containers": [container], "volumes": deepcopy(volumes)}}, env


def test_the_lifecycle_overlay_args_and_settings_env_are_excluded_on_an_exact_match():
    target, pod, env = lifecycle_fixture()
    result = analyze(target, pod)
    excluded = result["guard_sensor_overlay"]["excluded"]
    assert excluded["args"] == PROFILER_ARGS
    assert excluded["env"] == [{"name": name, "value": value} for name, value in env.items()]
    assert names(excluded["mounts"]) == list(LIFECYCLE_HOSTS)
    assert result["reasons"] == [] and result["diagnostic_codes"] == []


MIDDLEWARE_ARGS = PROFILER_ARGS[:2]


def test_the_lifecycle_middleware_alone_is_excluded_on_an_exact_match():
    # 2026-12-04 user decision: the campaign overlay is the lifecycle middleware without profiler config.
    target, pod, env = lifecycle_fixture()
    target["guard_sensor_overlay"]["args"] = list(MIDDLEWARE_ARGS)
    pod["spec"]["containers"][0]["args"] = [*ARGV, *MIDDLEWARE_ARGS]
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["excluded"]["args"] == MIDDLEWARE_ARGS
    assert result["reasons"] == [] and result["diagnostic_codes"] == []


@pytest.mark.parametrize("change", ["declared-not-running", "running-not-declared"])
def test_the_lifecycle_middleware_must_be_both_declared_and_running(change):
    target, pod, _ = lifecycle_fixture()
    target["guard_sensor_overlay"]["args"] = list(MIDDLEWARE_ARGS) if change == "declared-not-running" else []
    pod["spec"]["containers"][0]["args"] = list(ARGV) if change == "declared-not-running" else [*ARGV, *MIDDLEWARE_ARGS]
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["excluded"]["args"] == []
    assert result["reasons"] == ["SUP04_ARGS_CHANGED"]


@pytest.mark.parametrize("change", ["extra-arg", "dropped-profiler-args"])
def test_overlay_args_the_pod_does_not_end_with_are_not_excluded(change):
    target, pod, _ = lifecycle_fixture()
    container = pod["spec"]["containers"][0]
    if change == "extra-arg":
        container["args"].append("--" + SECRET)
    else:
        container["args"] = list(ARGV)
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["excluded"]["args"] == []
    assert result["reasons"] == ["SUP04_ARGS_CHANGED"]


@pytest.mark.parametrize("change", ["profiler-traces-absent", "lifecycle-assets-writable"])
def test_a_lifecycle_part_mount_missing_or_changed_excludes_nothing(change):
    target, pod, _ = lifecycle_fixture()
    if change == "profiler-traces-absent":
        rows = pod["spec"]["containers"][0]["volumeMounts"]
        rows.remove(mount(pod, "profiler-traces"))
        pod["spec"]["volumes"].remove(volume(pod, "profiler-traces"))
    else:
        mount(pod, "lifecycle-assets")["readOnly"] = False
    result = analyze(target, pod)
    assert result["guard_sensor_overlay"]["excluded"]["mounts"] == []
    assert "SUP04_SENSOR_OVERLAY_INCOMPLETE" in result["diagnostic_codes"]
    assert all(row["host_path"] is None for row in result["candidates"]["mounts"])

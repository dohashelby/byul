"""LIF-01 accepts only what guard itself added for its sensors (2026-11-30 user decision, option 1)."""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

from guard.collectors import sensor_chain
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA, _verify_launch, sensor_overlay
from tests.test_kubernetes_normal_startup_load import ARGS, ENTRYPOINT, Adapter

SESSION = "ab" * 16
PROFILER = ["--middleware", "guard_lifecycle_sensor.Middleware", "--profiler-config",
            json.dumps({"profiler": "torch", "torch_profiler_dir": "/guard-profiler-traces/" + SESSION,
                        "torch_profiler_with_stack": False, "ignore_frontend": True}, separators=(",", ":"))]
# The lifecycle ASGI middleware alone (2026-12-04 user decision): no profiler config.
MIDDLEWARE = ["--middleware", "guard_lifecycle_sensor.Middleware"]
CHAIN_PATH = sensor_chain.pythonpath({"lifecycle": None, "engine_callbacks": None, "native_input": None})
OVERLAY = {"schema": SENSOR_OVERLAY_SCHEMA, "args": PROFILER,
           "env": {"PYTHONPATH": CHAIN_PATH, "GUARD_LIFECYCLE_CONFIG": "/guard-lifecycle/settings.json"}}


def launch(overlay=OVERLAY, *, args=None, env=None):
    source = Adapter(100).startup_load_source(None)
    target = {"comparison_config": {"launch": {"argv": list(ARGS)}}}
    if overlay is not None:
        target["guard_sensor_overlay"] = deepcopy(overlay)
    rows = [{"name": "VLLM_USE_V2_MODEL_RUNNER", "value": "0"}]
    if overlay is not None:
        rows += [{"name": name, "value": value} for name, value in overlay["env"].items()]
    container = {"command": ENTRYPOINT, "args": list(ARGS) + (list(overlay["args"]) if overlay else []) if args is None else args,
                 "env": rows if env is None else env,
                 "volumeMounts": [{"name": "chain", "mountPath": sensor_chain.CHAIN_ROOT, "readOnly": True},
                                  {"name": "lifecycle", "mountPath": "/guard-lifecycle", "readOnly": True}]}
    return target, container, source


def test_declared_guard_additions_keep_the_normal_launch_qualified():
    _verify_launch(*launch())
    _verify_launch(*launch({**OVERLAY, "args": []}))
    _verify_launch(*launch({**OVERLAY, "args": MIDDLEWARE}))
    assert sensor_overlay({"guard_sensor_overlay": {**OVERLAY, "args": MIDDLEWARE}})[1] == MIDDLEWARE
    assert sensor_overlay({}) == ({}, [])


@pytest.mark.parametrize("change", [
    "undeclared-pythonpath", "other-pythonpath", "extra-arg", "args-before-original", "missing-env", "other-settings",
    "middleware-extra-arg", "middleware-before-original", "middleware-undeclared", "middleware-missing",
])
def test_anything_beyond_the_declaration_still_disqualifies(change):
    target, container, source = launch()
    if change.startswith("middleware-"):
        target, container, source = launch({**OVERLAY, "args": MIDDLEWARE})
    if change == "undeclared-pythonpath":
        target, container, source = launch(None)
        container["env"].append({"name": "PYTHONPATH", "value": CHAIN_PATH})
    elif change == "other-pythonpath":
        container["env"][1]["value"] = "/elsewhere"
    elif change == "extra-arg":
        container["args"].append("--enforce-eager")
    elif change == "args-before-original":
        container["args"] = PROFILER + list(ARGS)
    elif change == "missing-env":
        container["env"].pop()
    elif change == "other-settings":
        target["guard_sensor_overlay"]["env"]["GUARD_LIFECYCLE_CONFIG"] = "/tmp/settings.json"
    elif change == "middleware-extra-arg":
        container["args"].append("--enforce-eager")
    elif change == "middleware-before-original":
        container["args"] = MIDDLEWARE + list(ARGS)
    elif change == "middleware-undeclared":
        target["guard_sensor_overlay"]["args"] = []
    elif change == "middleware-missing":
        container["args"] = list(ARGS)
    with pytest.raises(ValueError, match="^LIF01_BOOT_LAUNCH_UNQUALIFIED$"):
        _verify_launch(target, container, source)


@pytest.mark.parametrize("overlay", [
    {**OVERLAY, "schema": "other/1"},
    {**OVERLAY, "env": {"PYTHONPATH": CHAIN_PATH, "LD_PRELOAD": "/x.so"}},
    {**OVERLAY, "env": {}},
    {**OVERLAY, "args": ["--middleware", "other.Middleware", PROFILER[2], PROFILER[3]]},
    {**OVERLAY, "args": PROFILER[:2] + [PROFILER[2], PROFILER[3].replace("/guard-profiler-traces/", "/tmp/")]},
    {**OVERLAY, "extra": True},
    # Only the exact middleware pair is accepted on its own (2026-12-04).
    {**OVERLAY, "args": ["--middleware"]},
    {**OVERLAY, "args": ["--middleware", "other.Middleware"]},
    {**OVERLAY, "args": MIDDLEWARE[::-1]},
    {**OVERLAY, "args": MIDDLEWARE * 2},
    {**OVERLAY, "args": MIDDLEWARE + ["--profiler-config"]},
    {**OVERLAY, "args": ["--profiler-config", PROFILER[3]]},
    {**OVERLAY, "args": MIDDLEWARE + ["--enforce-eager"]},
    {**OVERLAY, "args": tuple(MIDDLEWARE)},
    {**OVERLAY, "args": "--middleware guard_lifecycle_sensor.Middleware"},
])
def test_overlay_declaration_is_closed(overlay):
    with pytest.raises(ValueError, match="^LIF01_BOOT_LAUNCH_UNQUALIFIED$"):
        sensor_overlay({"guard_sensor_overlay": overlay})


# Campaign request logging (2026-12-04 user decision, OBS-09): the same args end the stock launch
# argv on both versions and the native INFO environment is part of the stock environment.
REQUEST_LOGGING_ARGS = ["--enable-log-requests", "--max-log-len", "512"]


def _logging_launch(overlay):
    target, container, source = launch(overlay)
    source["optional_env"] = {**source["optional_env"], "VLLM_LOGGING_PREFIX": "", "VLLM_LOGGING_COLOR": "0"}
    target["comparison_config"]["launch"]["argv"] = [*ARGS, *REQUEST_LOGGING_ARGS]
    container["args"] = [*ARGS, *REQUEST_LOGGING_ARGS, *(overlay["args"] if overlay else [])]
    # As the API server returns it: the empty literal value has no `value` key.
    container["env"] += [{"name": "VLLM_LOGGING_PREFIX"}, {"name": "VLLM_LOGGING_COLOR", "value": "0"}]
    return target, container, source


@pytest.mark.parametrize("overlay", [None, {**OVERLAY, "args": MIDDLEWARE}, OVERLAY])
def test_request_logging_launch_with_api_empty_values_stays_qualified(overlay):
    _verify_launch(*_logging_launch(overlay))


@pytest.mark.parametrize("change", ["value-from", "other-value", "duplicate", "logging-after-overlay", "undeclared-logging"])
def test_request_logging_launch_changes_still_disqualify(change):
    target, container, source = _logging_launch({**OVERLAY, "args": MIDDLEWARE})
    prefix, = [row for row in container["env"] if row["name"] == "VLLM_LOGGING_PREFIX"]
    if change == "value-from":
        prefix["valueFrom"] = {"secretKeyRef": {"name": "x", "key": "y"}}
    elif change == "other-value":
        prefix["value"] = "guard"
    elif change == "duplicate":
        container["env"].append({"name": "VLLM_LOGGING_PREFIX"})
    elif change == "logging-after-overlay":
        container["args"] = [*ARGS, *MIDDLEWARE, *REQUEST_LOGGING_ARGS]
    elif change == "undeclared-logging":
        target["comparison_config"]["launch"]["argv"] = list(ARGS)
    with pytest.raises(ValueError, match="^LIF01_BOOT_LAUNCH_UNQUALIFIED$"):
        _verify_launch(target, container, source)

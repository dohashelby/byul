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
    assert sensor_overlay({}) == ({}, [])


@pytest.mark.parametrize("change", [
    "undeclared-pythonpath", "other-pythonpath", "extra-arg", "args-before-original", "missing-env", "other-settings",
])
def test_anything_beyond_the_declaration_still_disqualifies(change):
    target, container, source = launch()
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
    with pytest.raises(ValueError, match="^LIF01_BOOT_LAUNCH_UNQUALIFIED$"):
        _verify_launch(target, container, source)


@pytest.mark.parametrize("overlay", [
    {**OVERLAY, "schema": "other/1"},
    {**OVERLAY, "env": {"PYTHONPATH": CHAIN_PATH, "LD_PRELOAD": "/x.so"}},
    {**OVERLAY, "env": {}},
    {**OVERLAY, "args": ["--middleware", "other.Middleware", PROFILER[2], PROFILER[3]]},
    {**OVERLAY, "args": PROFILER[:2] + [PROFILER[2], PROFILER[3].replace("/guard-profiler-traces/", "/tmp/")]},
    {**OVERLAY, "extra": True},
])
def test_overlay_declaration_is_closed(overlay):
    with pytest.raises(ValueError, match="^LIF01_BOOT_LAUNCH_UNQUALIFIED$"):
        sensor_overlay({"guard_sensor_overlay": overlay})

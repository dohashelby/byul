"""One-button campaign front step on the owned L4 (2026-11-30 user decision A).

Per version one engine Pod carries every guard sensor through the sensor chain, and
one `guard update` (all selected checks, `after_baseline` candidate binding) runs
both versions. guard never deploys: this front step does, outside the product.

This module holds the parts that need no cluster:
- `attach_sensors`: mounts, environment and the LIF-14 profiler arguments added to
  the stock engine Pod, returned as the `guard_sensor_overlay` declaration that
  LIF-01 accepts (only closed values; anything else still disqualifies it).
- `handoff`: after guard marks the baseline as dispatched, remove the baseline
  workload, start the candidate, verify it and only then publish the candidate
  inputs, inside guard's read-only transition wait.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import time

from guard.adapters.vllm_campaign_lifecycle_sensor import CAMPAIGN_030_PROFILE, CAMPAIGN_031_PROFILE
from guard.collectors import sensor_chain
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA
from guard.runtime.kubernetes_transition import MAX_TRANSITION_SECONDS

# The composite lifecycle profile of each release in the MVP pair (operator data).
CAMPAIGN_PROFILES = {"0.30.0": CAMPAIGN_030_PROFILE, "0.31.0": CAMPAIGN_031_PROFILE}
PROFILER_MIDDLEWARE = "guard_lifecycle_sensor.Middleware"
LIFECYCLE_SETTINGS = "/guard-lifecycle/settings.json"
PROFILER_TRACES = "/guard-profiler-traces"
# guard waits at most this long for the candidate; the campaign config sets this bound.
TRANSITION_WAIT_SECONDS = MAX_TRANSITION_SECONDS
# In-container mount points a campaign engine Pod may add, and whether each is writable.
SENSOR_MOUNTS = {
    "sensor-chain": (sensor_chain.CHAIN_ROOT, True),
    "lifecycle-assets": (sensor_chain.ROOTS["lifecycle"], True),
    "lifecycle-data": (sensor_chain.ROOTS["lifecycle"] + "/data", False),
    "engine-callbacks": (sensor_chain.ROOTS["engine_callbacks"], True),
    "native-input": (sensor_chain.ROOTS["native_input"], True),
    "profiler-traces": (PROFILER_TRACES, False),
}
REQUIRED_MOUNTS = {"sensor-chain", "lifecycle-assets", "lifecycle-data", "profiler-traces"}
PART_MOUNTS = {"lifecycle": "lifecycle-assets", "engine_callbacks": "engine-callbacks", "native_input": "native-input"}


def campaign_profile(version):
    try:
        return CAMPAIGN_PROFILES[version]
    except KeyError:
        raise ValueError("CAMPAIGN_RELEASE_PROFILE_UNAVAILABLE") from None


def profiler_args(session):
    if type(session) is not str or len(session) != 32 or set(session) - set("0123456789abcdef"):
        raise ValueError("CAMPAIGN_SESSION_INVALID")
    config = {"profiler": "torch", "torch_profiler_dir": PROFILER_TRACES + "/" + session,
              "torch_profiler_with_stack": False, "ignore_frontend": True}
    return ["--middleware", PROFILER_MIDDLEWARE, "--profiler-config", json.dumps(config, separators=(",", ":"))]


def attach_sensors(deployment, metadata, hosts, parts, session):
    """Add the sensors to a rendered stock engine Deployment in place.

    `hosts`: {mount name: host directory}; `parts`: the chain parts {sensor: sha256}.
    The original argv in `metadata["launch"]` stays unchanged: LIF-01 compares the
    running argv with it plus the declared overlay. Returns that overlay.
    """
    if (type(hosts) is not dict or set(hosts) - set(SENSOR_MOUNTS) or not REQUIRED_MOUNTS <= set(hosts)
            or any(type(v) is not str or not v.startswith("/") for v in hosts.values())
            or type(parts) is not dict or "lifecycle" not in parts
            or {PART_MOUNTS[name] for name in parts} - set(hosts)):
        raise ValueError("CAMPAIGN_SENSOR_MOUNTS_INVALID")
    spec = deployment["spec"]["template"]["spec"]
    container, = spec["containers"]
    environment = container.setdefault("env", [])
    if any(row.get("name") in {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"} for row in environment):
        raise ValueError("CAMPAIGN_SENSOR_ENVIRONMENT_PRESENT")
    if container["args"] != metadata["launch"]["argv"]:
        raise ValueError("CAMPAIGN_STOCK_LAUNCH_CHANGED")
    overlay_env = {"PYTHONPATH": sensor_chain.pythonpath(parts), "GUARD_LIFECYCLE_CONFIG": LIFECYCLE_SETTINGS}
    environment.extend({"name": name, "value": value} for name, value in overlay_env.items())
    used = {row["mountPath"] for row in container.get("volumeMounts", [])}
    for name in SENSOR_MOUNTS:  # Fixed order: a parent mount precedes its nested mounts.
        if name not in hosts:
            continue
        path, read_only = SENSOR_MOUNTS[name]
        if path in used or any(volume["name"] == name for volume in spec.get("volumes", [])):
            raise ValueError("CAMPAIGN_SENSOR_MOUNT_CONFLICT")
        spec.setdefault("volumes", []).append({"name": name, "hostPath": {"path": hosts[name], "type": "Directory"}})
        container.setdefault("volumeMounts", []).append({"name": name, "mountPath": path, "readOnly": read_only})
    overlay_args = profiler_args(session)
    container["args"] = [*container["args"], *overlay_args]
    return {"schema": SENSOR_OVERLAY_SCHEMA, "env": overlay_env, "args": overlay_args}


def publish(path, data):
    """Write one candidate input atomically: guard's transition polls for its appearance."""
    path = Path(path)
    temporary = path.with_name("." + path.name + ".partial")
    with temporary.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.chmod(0o644)
    os.replace(temporary, path)


def handoff(run_dir, *, guard_alive, remove_baseline, start_candidate, publish_candidate,
            deadline, clock=time.monotonic, sleep=time.sleep, poll=1.0):
    """Baseline → candidate between the two sides of one `guard update`.

    Waits for guard's `baseline-dispatched.txt`, then removes the baseline workload,
    starts and verifies the candidate, and publishes its inputs (target last). Returns
    a diagnostic report; publishing after guard's transition wait only means the
    candidate side is aborted by guard, never that it is treated as observed.
    """
    marker = Path(run_dir) / "baseline-dispatched.txt"
    report = {"schema": "byul-campaign-handoff/1", "baseline_dispatched": False, "baseline_removed": False,
              "candidate_started": False, "candidate_published": False, "seconds": {},
              "within_transition_wait": None}
    while not marker.exists():
        if not guard_alive() or clock() >= deadline:
            report["stopped_before_marker"] = True
            return report
        sleep(poll)
    report["baseline_dispatched"] = True
    start = clock()
    remove_baseline()
    report["baseline_removed"] = True
    report["seconds"]["remove_baseline"] = round(clock() - start, 3)
    candidate = start_candidate()
    report["candidate_started"] = True
    report["seconds"]["start_candidate"] = round(clock() - start, 3)
    publish_candidate(candidate)
    report["candidate_published"] = True
    elapsed = clock() - start
    report["seconds"]["published"] = round(elapsed, 3)
    report["within_transition_wait"] = elapsed < TRANSITION_WAIT_SECONDS
    return report

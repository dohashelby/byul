"""Worker process marks are collected without exercising a command path."""
import json
import os
from pathlib import Path
import sys

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.worker_trust_markers import SCHEMA
from guard_sglang.provider import SGLangProvider
from test_native_c_worker_permission_binding import context, env_for, namespaces, record, roster


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("case", ["exact", "reused_pid", "roster_changed", "overlap", "wrong_hash"])
def test_worker_markers_are_bound_but_never_command_evidence(version, case):
    ctx = context()
    source = {
        "schema": SCHEMA, "session": "d" * 32, "boot_sha256": ctx["boot_sha256"],
        "processes": [{"rank": 0, "pid": ctx["pid"], "start_ticks": ctx["start_ticks"], "comm": "worker0"}],
    }
    if case == "reused_pid":
        source["processes"][0]["start_ticks"] += 1
    observed_roster = roster([context(uid_effective=1001) if case == "roster_changed" else ctx])
    values = {"worker_isolation_requirement": "shared-trust-group",
              "worker_trust_group_markers": ["worker", "worker0"] if case == "overlap" else ["worker"]}
    raw = canonical_json(source)
    args = dict(env=env_for(version), records=[record()], roster=observed_roster, policy_values=values,
                marker_raw=raw, marker_sha256=("0" * 64) if case == "wrong_hash" else sha256_hex(raw))
    review = SGLangProvider().evidence_contract
    contract = "sglang_owned_worker_trust_markers"
    if case == "wrong_hash":
        with pytest.raises(ValueError, match="ORIGINAL_CHANGED"):
            review(contract, **args)
        return
    result = review(contract, **args)
    assert bool(result["worker_group_candidates"]) == (case == "exact")
    assert not result["worker_role_authenticated"] and not result["worker_trust_map_complete"]
    assert not result["worker_command_impact_verified"] and not result["whole_check_verified"]
    assert "worker_command_effect_and_independent_receipt_unverified" in result["gaps"]


@pytest.mark.skipif(sys.platform != "linux", reason="Live self-observation reads Linux procfs")
@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("stale", [False, True])
def test_collect_only_current_worker_name_before_review(version, stale):
    from guard_sglang.native_b.process_observation import inspect_process

    live = inspect_process(os.getpid())["context"]
    current = context(pid=live["pid"], uid_effective=live["uid"],
                      pid_namespace_inode=live["pid_namespace"], boot_sha256=live["boot_sha256"],
                      mount_namespace_inode=os.stat("/proc/self/ns/mnt").st_ino,
                      start_ticks=live["start_ticks"] + stale)
    selected = roster([current])
    selected["boot_sha256"] = live["boot_sha256"]
    env = env_for(version)
    inputs = {"env": env, "records": [record(context=current, namespaces=namespaces(current))],
              "roster": selected}
    provider = SGLangProvider()
    if stale:
        with pytest.raises(ValueError, match="PROCESS_CHANGED"):
            provider.evidence_contract("sglang_owned_worker_trust_marker_capture", **inputs)
        return
    original = provider.evidence_contract("sglang_owned_worker_trust_marker_capture", **inputs)
    comm = Path("/proc/self/comm").read_text(encoding="utf-8").removesuffix("\n")
    assert json.loads(original["marker_raw"])["processes"][0]["comm"] == comm
    values = {"worker_isolation_requirement": "shared-trust-group", "worker_trust_group_markers": [comm]}
    reviewed = provider.evidence_contract("sglang_owned_worker_trust_markers",
                                         policy_values=values, **inputs, **original)
    assert reviewed["worker_group_candidates"][0]["start_ticks"] == live["start_ticks"]
    assert not reviewed["worker_role_authenticated"] and not reviewed["whole_check_verified"]

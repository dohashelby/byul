"""Regression cases for incident evidence gates."""
from datetime import timedelta

from serving_runtime.enforcement.events import parse_tetragon
from test_tetragon_attribution import AT, CID, sample


def test_exit_binds_native_identity_and_clock():
    raw, index = sample()
    process = {"pid": 77, "tid": 77, "binary": "/usr/bin/python3", "exec_id": "actor",
               "docker": CID[:16], "pod": {"uid": "uid", "container": {"name": "engine"}}}
    raw.pop("process_kprobe")
    raw["process_exit"] = {"process": process, "status": 137}
    clock = {
        "schema_version": "runtime-node-clock-sample/1.0", "node": "node",
        "gateway_observation_session_id": "a" * 32, "evidence_sha256": "b" * 64,
        "valid_from": (AT - timedelta(seconds=1)).isoformat(), "sampled_at": AT.isoformat(),
        "valid_until": (AT + timedelta(seconds=1)).isoformat(), "offset_lower_ms": 0, "offset_upper_ms": 0,
    }
    index["clock_samples"] = [clock]
    exit_row = parse_tetragon(raw, data_origin="real", identity_index=index)
    assert exit_row["identity"]["state"] == "confirmed"
    assert exit_row["identity"]["pod_uid"] == "uid"
    assert exit_row["identity"]["clock_sample"]["gateway_observation_session_id"] == "a" * 32
    assert exit_row["exit_code"] == 137
    process["docker"] = "c" * 16
    assert parse_tetragon(raw, data_origin="real", identity_index=index)["identity"]["state"] == "unavailable"

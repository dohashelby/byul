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


def test_exit_uses_container_pid_and_slot_container():
    from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

    raw, index = sample()
    raw.pop("process_kprobe")
    raw["process_exit"] = {"process": {
        "pid": 77, "tid": 78, "binary": "/usr/bin/python3", "exec_id": "actor",
        "docker": CID[:16], "pod": {"uid": "uid", "container": {
            "name": "engine", "id": CID, "pid": 12, "start_time": (AT - timedelta(seconds=20)).isoformat(),
        }},
    }}
    event = parse_tetragon(raw, data_origin="real", identity_index=index)
    slot = {"record_kind": "sync_stage_slot", "state": "entered", "pid": 12, "tid": 13,
            "pod_uid": "uid", "container_name": "engine", "gateway_request_id": "marker",
            "wall": (AT - timedelta(seconds=1)).isoformat()}
    evidence = lambda row: build_plugin_attribution_evidence(event, [{"request_id": "marker", "upstream_request_id": "up"}], [row], AT, AT)
    assert evidence(slot)["tier"] == "plugin_matched"
    for changed in ({"pid": 77}, {"pod_uid": None}, {"container_name": "sidecar"},
                    {"container_id": "b" * 64}, {"wall": (AT - timedelta(seconds=21)).isoformat()}):
        assert evidence({**slot, **changed})["plugin_match"] is None


def test_incident_stage_span_is_not_causal_evidence():
    from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

    stage = {"stage": "tokenize", "pod_uid": "uid", "pid": 12, "tid": 12, "gateway_request_id": "marker",
             "start_wall": (AT - timedelta(seconds=1)).isoformat(), "end_wall": AT.isoformat()}
    for kind in ("process_exec", "process_exit", "process_connect"):
        event = {"kind": kind, "pid": 12, "tid": 12, "identity": {"pod_uid": "uid"}}
        result = build_plugin_attribution_evidence(
            event, [{"request_id": "marker", "upstream_request_id": "up"}], [stage], AT, AT,
        )
        assert result["tier"] == "time_window_only"

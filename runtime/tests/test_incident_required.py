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
                    {"wall": (AT + timedelta(milliseconds=10)).isoformat()},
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


def test_stage_pod_uid_is_written_and_scoped(monkeypatch, tmp_path):
    import json
    from serving_runtime.audit_plugin.plugin import AuditSpan, AuditSpanWriter, WriterOptions
    from serving_runtime.observation.plugin_attribution import _collect_long_stage_hits, _ids_match

    monkeypatch.setenv("BYUL_AUDIT_POD_UID", "uid")
    path = tmp_path / "stages.jsonl"
    writer = AuditSpanWriter(path, options=WriterOptions(async_write=False))
    writer.write_record(AuditSpan("tokenize", "rq", 0, 200_000_000, AT.isoformat(),
                                 (AT + timedelta(seconds=1)).isoformat(), "ok", cpu_ns=200_000_000))
    writer.close()
    row = json.loads(path.read_text())
    assert row["pod_uid"] == "uid"
    candidates = [{"request_id": "rq", "upstream_request_id": "up", "principal_id": None,
                   "pod": {"pod_uid": "uid", "pod_name": "engine"}}]
    args = (candidates, AT, AT + timedelta(seconds=1), 100, "engine")
    assert len(_collect_long_stage_hits([row], *args)[1]) == 1
    assert not _collect_long_stage_hits([{**row, "pod_uid": None}], *args)[1]
    assert not _ids_match({"pid": 12, "tid": 12}, "uid", 12, 12)


def test_split_slot_without_relay_sidecar_is_stale(tmp_path):
    from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable
    from serving_runtime.observation.relay_gaps import read_slots_file

    path = tmp_path / "audit.slots"
    table = SyncStageSlotTable(path)
    try:
        table.enter("tokenize", "rq")
    finally:
        table.close()
    assert not read_slots_file(path)[0][0].get("_slot_relay_meta_error")
    (tmp_path / "relay-provenance.jsonl").touch()
    assert read_slots_file(path)[0][0]["_slot_relay_meta_error"] is True


def test_cli_clock_is_scoped_and_relay_gap_is_padded(tmp_path):
    import json
    from serving_runtime.observation.incident_clock import (
        clock_gap_window, gateway_clock_scope, load_latest_clock_sample,
    )

    def t(seconds):
        return (AT + timedelta(seconds=seconds)).isoformat()

    observations = tmp_path / "obs.jsonl"
    required = {"schema_version": "runtime-node-clock-sample/1.0", "node": "node",
                "gateway_observation_session_id": "a" * 32, "evidence_sha256": "b" * 64,
                "valid_from": t(-5), "valid_until": t(5), "sampled_at": t(0),
                "offset_lower_ms": -100, "offset_upper_ms": 200}
    samples = [required, {**required, "node": "other"},
               {**required, "gateway_observation_session_id": "c" * 32}]
    observations.write_text("".join(json.dumps({"observed_at": t(0), "clock_sample": x}) + "\n" for x in samples))
    gateway = [{"phase": "final", "recorded_at": t(-1), "observation_session_id": "a" * 32,
                "delivery": {"attempted": True, "backend_pod": {"source": "direct_pod", "node": "node",
                                                               "pod_name": "engine", "pod_uid": "uid"}}}]
    scope = gateway_clock_scope(gateway, "engine", AT)
    assert scope == ("node", "a" * 32)
    qualified = load_latest_clock_sample(observations, start_dt=AT, end_dt=AT, scope=scope)
    assert qualified == required
    assert clock_gap_window(AT, AT, qualified) == (
        AT - timedelta(milliseconds=200), AT + timedelta(milliseconds=200),
    )
    assert gateway_clock_scope(gateway, "other", AT) is None


def test_batch_sys_audit_keeps_every_resolved_member_and_never_sole():
    from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

    event = {"kind": "process_connect", "pid": 12, "tid": 14, "identity": {"pod_uid": "uid"}}
    candidates = [{"request_id": key, "upstream_request_id": f"chatcmpl-{key}"} for key in ("a", "b", "other")]
    batch = {"record_kind": "sys_audit", "scope": "batch", "audit_event": "socket.connect",
             "pid": 12, "tid": 14, "pod_uid": "uid", "wall": AT.isoformat(),
             "batch_request_ids": ["chatcmpl-a", "chatcmpl-b", "not-scoped"]}
    for batch_ids, expected in ((batch["batch_request_ids"], {"a", "b"}), (["chatcmpl-a"], {"a"})):
        result = build_plugin_attribution_evidence(
            event, candidates, [{**batch, "batch_request_ids": batch_ids}], AT, AT,
        )
        assert result["tier"] == "plugin_candidates" and result["reason"] == "batch_scope"
        assert result["plugin_match"] is None
        assert {row["request_id"] for row in result["plugin_matches"]} == expected


def test_target_limits_report_configured_grace(tmp_path):
    from pathlib import Path
    from serving_runtime.target.target import TargetRegistry, load_target

    reg = TargetRegistry(load_target(None), data_dir=tmp_path, observation_session_id="session")
    status = reg.status(policy_target_id=None, backend_kind="vllm", engine_info=None,
                        kubernetes={"stale_grace_s": 35})
    assert any("35초" in text and "503" in text for text in status["limits"])
    readme = Path(__file__).resolve().parents[1] / "deploy/gpu-lab-split-full/README.md"
    assert "기본 600초" in readme.read_text()
    assert "현재 확인된 경로가 없으면" not in readme.read_text()

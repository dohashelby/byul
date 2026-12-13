"""Defensive regressions from the December 2 attribution review."""

import gzip
import json
from pathlib import Path

import pytest

from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation import plugin_attribution as attribution
from serving_runtime.observation.request_attribution import attribute_incident_window
from test_node_observation_relay import Origin, gap_lines, make


FIXTURES = Path(__file__).parent / "fixtures" / "attribution_review_20261202"
AT = "2026-12-02T08:00:11Z"
WINDOW = {"start_at": AT, "end_at": AT}


def _input(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture
def relay_paths(tmp_path):
    origin = Origin(tmp_path)
    paths = {name: tmp_path / name for name in ("management", "audit", "state")}
    for path in paths.values():
        path.mkdir()
    try:
        yield Path(origin.roots["engine_audit"]), paths["audit"], make(origin, paths, audit=True)
    finally:
        origin.recorder.close()


def test_corrupt_concurrent_stage_cannot_prove_sole_request():
    clock_sample = {
        "schema_version": "runtime-node-clock-sample/1.0",
        "node": "gpu-node-1",
        "gateway_observation_session_id": "1" * 32,
        "evidence_sha256": "a" * 64,
        "valid_from": "2026-12-02T08:00:10Z",
        "sampled_at": AT,
        "valid_until": "2026-12-02T08:00:12Z",
        "offset_lower_ms": 0,
        "offset_upper_ms": 0,
    }
    result = attribution.query_stage_latency_window(
        FIXTURES / "concurrent_gateway.jsonl",
        FIXTURES / "corrupt_audit.jsonl",
        clock_sample=clock_sample,
        **WINDOW,
    )
    assert result["coverage"]["corrupt_lines"] == 1
    assert result["matched_stages"], result
    assert result["window"]["clock_state"] == "bounded"
    assert result["verdict"] == "candidate_set"
    assert result["sole_request"] is None
    assert result["reason"] == "degraded_coverage"


def test_stage_candidates_do_not_change_exec_audit_match():
    data = _input("matching.json")
    observed = timestamp(data["event"]["observed_at"])
    result = attribution.build_plugin_attribution_evidence(
        data["event"], data["candidates"], [data["sys_audit"], data["stage_span"]], observed, observed,
    )
    assert result["plugin_match"]["request_id"] == "A", result
    assert len(result["plugin_matches"]) == 1


def test_entered_slot_does_not_attribute_non_exit_event():
    data = _input("matching.json")
    observed = timestamp(data["event"]["observed_at"])
    result = attribution.build_plugin_attribution_evidence(
        data["event"], data["candidates"], [data["entered_slot"]], observed, observed,
    )
    assert result["plugin_match"] is None, result


def test_slot_saturation_preserves_active_ownership(tmp_path):
    data = _input("slot_saturation.json")
    stage = data["stage"]
    requests = data["request_ids"]
    path = tmp_path / "probe.slots"
    table = SyncStageSlotTable(path)
    try:
        handles = [table.enter(stage, request) for request in requests]
        table.exit(handles[0], stage, requests[0])
    finally:
        table.close()
    rows = (json.loads(line) for line in path.read_bytes().splitlines() if line.strip())
    active = {row["request_id"] for row in rows if row["state"] == "entered"}
    assert set(requests[1:-1]) <= active
    assert handles[-1] is None or requests[-1] in active


def test_incident_view_extracts_native_tetragon_event_and_process():
    result = attribute_incident_window(
        gateway_records_path=FIXTURES / "concurrent_gateway.jsonl",
        engine_audit_path=None,
        observation_records_path=FIXTURES / "tetragon_exec.native.jsonl",
        **WINDOW,
    )
    (event,) = result["events"]
    assert event["event_type"] == "process_exec"
    assert event["process"]["pid"] == 100


def test_relay_copies_slot_update_beyond_initial_block(relay_paths):
    upstream, downstream, relay = relay_paths
    data = _input("relay_inputs.json")["in_place_slot"]
    source, copy = upstream / data["file"], downstream / data["file"]
    original = gzip.decompress((FIXTURES / "saturated_review.slots.gz").read_bytes())
    source.write_bytes(original)
    relay.run_once()
    assert copy.is_file() and copy.read_bytes() == original
    with source.open("r+b") as handle:
        offset = data["offset"]
        handle.seek(offset)
        slot = handle.read(1024)
        changed = {**json.loads(slot), **data["replacement"]}
        handle.seek(offset)
        handle.write(json.dumps(changed).encode().ljust(1023, b" ") + b"\n")
    result = relay.run_once()
    assert copy.read_bytes() == source.read_bytes() or result["gaps_open"] > 0 or not result["ok"]


def test_relay_reports_missing_middle_rotation(relay_paths):
    upstream, downstream, relay = relay_paths
    data = _input("relay_inputs.json")["rotation"]
    source = upstream / data["file"]

    def write(items):
        source.write_text("".join(json.dumps({"n": item}) + "\n" for item in items), encoding="utf-8")

    def backup(index):
        return source.with_name(f"{source.name}.{index}")

    write(data["initial"])
    relay.run_once()
    for items in data["writes_after_initial_pull"]:
        for index in (2, 1):
            if backup(index).exists():
                backup(index).replace(backup(index + 1))
        source.replace(backup(1))
        write(items)
    source.with_name(source.name + data["missing_suffix"]).unlink()
    relay.run_once()
    output = downstream / data["file"]
    copied = [json.loads(line)["n"] for line in output.read_text().splitlines()]
    assert copied == data["visible_after_gap"]
    gaps = gap_lines({"audit": downstream})
    assert any(
        gap["stream"] == f"engine_audit/{source.name}"
        and gap["cause"] == {"name": "source_rotated", "error": "MissingGeneration"}
        and gap["closed_at"] is not None
        for gap in gaps
    ), gaps

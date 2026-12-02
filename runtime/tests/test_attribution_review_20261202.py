"""Pending defensive regressions from the December 2 attribution review."""

import gzip
import importlib.util
import json
from pathlib import Path

import pytest

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation import plugin_attribution as attribution
from test_node_observation_relay import Origin, make


FIXTURES = Path(__file__).parent / "fixtures" / "attribution_review_20261202"
AT = "2026-12-02T08:00:11Z"
WINDOW = {"start_at": AT, "end_at": AT}


def _input(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _phase2_function(name):
    function = getattr(attribution, name, None)
    if function is None:
        pytest.skip(f"phase 2 incident API is missing ({name})")
    return function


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


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="damaged audit evidence still yields a sole request")
def test_corrupt_concurrent_stage_cannot_prove_sole_request():
    query = _phase2_function("query_stage_latency_window")
    result = query(FIXTURES / "concurrent_gateway.jsonl", FIXTURES / "corrupt_audit.jsonl", **WINDOW)
    assert result["coverage"]["corrupt_lines"] == 1
    assert result["verdict"] != "sole"


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="first audit matcher hides the other stage candidate")
def test_distinct_audit_and_stage_candidates_cannot_prove_one_request():
    data = _input("matching.json")
    observed = timestamp(data["event"]["observed_at"])
    result = attribution.build_plugin_attribution_evidence(
        data["event"], data["candidates"], [data["sys_audit"], data["stage_span"]], observed, observed,
    )
    assert result["plugin_match"] is None, result


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="entered slots attest a stage, not a process exec")
def test_entered_slot_does_not_attribute_non_exit_event():
    if importlib.util.find_spec("serving_runtime.audit_plugin.sync_slots") is None:
        pytest.skip("phase 2 synchronous stage slots are missing")
    data = _input("matching.json")
    observed = timestamp(data["event"]["observed_at"])
    result = attribution.build_plugin_attribution_evidence(
        data["event"], data["candidates"], [data["entered_slot"]], observed, observed,
    )
    assert result["plugin_match"] is None, result


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="slot saturation reuses an in-flight handle")
def test_slot_saturation_preserves_active_ownership(tmp_path):
    if importlib.util.find_spec("serving_runtime.audit_plugin.sync_slots") is None:
        pytest.skip("phase 2 synchronous stage slots are missing")
    from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable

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


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="incident view ignores the native nested envelope")
def test_incident_view_extracts_native_tetragon_event_and_process():
    query = _phase2_function("attribute_incident_window")
    result = query(
        gateway_records_path=FIXTURES / "concurrent_gateway.jsonl",
        engine_audit_path=None,
        observation_records_path=FIXTURES / "tetragon_exec.native.jsonl",
        **WINDOW,
    )
    (event,) = result["events"]
    assert event["event_type"] == "process_exec"
    assert event["process"]["pid"] == 100


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="relay reports healthy with an old mutable slot copy")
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


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="a missing middle rotation does not open a gap")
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
    result = relay.run_once()
    output = downstream / data["file"]
    copied = [json.loads(line)["n"] for line in output.read_text().splitlines()]
    assert copied == data["visible_after_gap"]
    assert result["gaps_open"] > 0 or not result["ok"]

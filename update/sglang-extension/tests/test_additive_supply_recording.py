"""Closed wire parsing in the new namespace, with clearly incomplete fixtures."""

from copy import deepcopy
import hashlib
import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.cli import main
from guard_sglang.native_b import recording, sensor
from guard_sglang.native_b.review import review_supply_recording
from guard_sglang.native_b.supply import prepare_supply_session, release


def fixture_rows(receipt):
    slot = receipt["slot"]
    settings, key = sensor.paths(slot)
    context = {"pid": 1, "start_ticks": 1, "uid": 1000, "boot_sha256": "a" * 64,
               "pid_namespace": 1, "time_namespace": 1, "time_offsets_sha256": "b" * 64}
    return [("START", {
        "schema": sensor.SCHEMA, "profile": sensor.PROFILE,
        "commit": release(receipt["version"])["source_commit"], "session": receipt["session"],
        "settings_sha256": receipt["assets"][settings]["sha256"],
        "sensor_sha256": receipt["assets"]["guard_supply_sensor.py"]["sha256"],
        "context": context, "producer_authenticated": False, "supply_slot": slot,
        "key_sha256": receipt["private_files"][key]["sha256"], "catalog_sha256": sensor.CATALOG_SHA256,
    }), ("END", {"reason": "SEALED"})]


def wire(events):
    previous, lines = "0" * 64, []
    for index, (event, payload) in enumerate(events):
        line = recording.canonical({"seq": index, "event": event, "payload": payload,
                                    "monotonic_ns": 100 + index, "previous_sha256": previous})
        lines.append(line)
        previous = hashlib.sha256(line).hexdigest()
    return b"".join(lines)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("slot", ["sup07", "sup12", "supconsumption"])
def test_empty_but_closed_record_retains_source_and_call_gaps(version, slot):
    _, _, receipt = prepare_supply_session(version, slot)
    records, summary = recording.parse_recording(wire(fixture_rows(receipt)), receipt)
    assert len(records) == 2 and summary["recording_closed"] is True
    assert "supply_source_binding_unobserved" in summary["gaps"]
    assert summary["whole_scope_complete"] is summary["producer_authenticated"] is False
    assert summary["gpu_completion_verified"] is summary["physical_process_binding_verified"] is False


@pytest.mark.parametrize("damage", ["principal_claim", "extra_payload", "different_session", "different_source"])
def test_unowned_or_changed_header_is_rejected(damage):
    _, _, receipt = prepare_supply_session("0.5.23", "sup12")
    rows = fixture_rows(receipt)
    header = rows[0][1]
    if damage == "principal_claim":
        header["producer_authenticated"] = True
    elif damage == "extra_payload":
        header["prompt"] = "EXAMPLE-private"
    elif damage == "different_session":
        header["session"] = "0" * 32
    else:
        header["sensor_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_HEADER_INVALID"):
        recording.parse_recording(wire(rows), receipt)


def test_broken_hash_chain_is_rejected_and_missing_end_is_explicit():
    _, _, receipt = prepare_supply_session("0.5.22", "sup12")
    rows = fixture_rows(receipt)
    raw = wire(rows)
    start, end = raw.splitlines(keepends=True)
    changed = json.loads(end)
    changed["previous_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_CHAIN_INVALID"):
        recording.parse_recording(start + recording.canonical(changed), receipt)
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_RECORDING_BOUND"):
        recording.parse_recording(start, receipt)
    # Two lines are required by the wire contract; the second may be a genuine
    # source rejection, rather than an END. That gap must not become a pass.
    incomplete = [(rows[0][0], deepcopy(rows[0][1])),
                  ("MODULE", {"module": sensor.WEIGHTS, "verified": False})]
    _, summary = recording.parse_recording(wire(incomplete), receipt)
    assert summary["recording_closed"] is False
    assert "supply_recording_end_unobserved" in summary["gaps"]


def test_cli_receipt_and_pinned_record_reach_review_without_live_or_grade_promotion(tmp_path):
    _, _, receipt = prepare_supply_session("0.5.23", "sup12")
    receipt_path, log, output = tmp_path / "receipt.json", tmp_path / "record.jsonl", tmp_path / "review.json"
    receipt_path.write_bytes(canonical_json(receipt))
    raw = wire(fixture_rows(receipt))
    log.write_bytes(raw)
    assert main(["review-supply", "--receipt", str(receipt_path), "--recording", str(log),
                 "--recording-sha256", sha256_hex(raw), "--out", str(output)]) == 0
    review = json.loads(output.read_bytes())
    assert review["new_live_execution"] is False
    assert review["summary"]["whole_scope_complete"] is False
    assert review["record_count"] == 2
    log.write_bytes(raw + b"\n")
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_RECORDING_FILE_CHANGED"):
        review_supply_recording(receipt, log, sha256_hex(raw))

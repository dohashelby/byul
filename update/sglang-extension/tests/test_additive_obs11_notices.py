"""POSIX replay of owned notice metadata in the standalone SGLang extension."""

import json
import os
from pathlib import Path

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.cli import main
from guard_sglang.obs11_notice_contract import scope_digest

pytestmark = pytest.mark.skipif(os.name != "posix", reason="The notice reader checks POSIX ownership and mode")


def write(path, value):
    raw = canonical_json(value)
    path.write_bytes(raw)
    path.chmod(0o600)
    return {"path": str(path), "sha256": sha256_hex(raw)}


def documents(root):
    scope = {
        "cycle_id": "EXAMPLE", "version": "0.5.23", "side": "candidate", "session": "1" * 32,
        "environment_ref": {"sha256": "e" * 64}, "policy_ref": {"sha256": "f" * 64},
        "target_sha256": "d" * 64, "runtime_environment": "example", "run_id": "example-run",
        "runtime_target_ref": "example", "runtime_policy_ref": "example", "generation_started_ms": 0,
        "max_source_clock_error_ms": 1, "trial_nonce": "2" * 32,
    }
    boot = "c" * 64
    selections = []
    references = []
    for index, key in enumerate(("3"*64, "4"*64)):
        event_at = 100 + index * 1000
        marked, arrived = event_at + 30, event_at + 40
        marker = {
            "schema": "guard-env-s-obs11-gap-notice/1", "data_origin": "EXAMPLE",
            "record": "access", "run_id": scope["run_id"], "event_key": key,
            "target_sha256": scope["target_sha256"], "policy_sha256": scope["policy_ref"]["sha256"],
            "source_line_sha256": "a"*64, "during_snapshot_sha256": "b"*64, "failed_snapshot_sha256": "0"*64,
            "boot_id_sha256": boot, "epoch_ns": marked * 10**6, "monotonic_ns": marked * 10**6,
            "event_at_ms": event_at, "gap_marked_at_ms": marked,
        }
        marker_ref = write(root / f"{index}-marker.json", marker)
        ack_ref = write(root / f"{index}-ack.json", {
            "schema": "guard-env-s-obs11-alert-ack/1", "marker_sha256": marker_ref["sha256"],
            "boot_id_sha256": boot, "epoch_ns": arrived * 10**6, "monotonic_ns": arrived * 10**6,
        })
        stamps = [(arrived - 1) * 10**6, (arrived + 1) * 10**6]
        context_ref = write(root / f"{index}-context.json", {
            "schema": "guard-obs11-receiver-context/1", "scope_sha256": scope_digest(scope),
            "marker_sha256": marker_ref["sha256"], "ack_sha256": ack_ref["sha256"],
            "clock": {"boot_sha256": boot, "epoch_ns": stamps, "monotonic_ns": stamps},
            "process": {"pid": 15, "uid": 1000, "start_ticks": 3}, "producer_source_sha256": "0"*64,
        })
        references.append({"marker": marker_ref, "ack": ack_ref, "context": context_ref})
        selections.append({"record": "access", "event_key": key, "event_at_ms": event_at,
                           "absence_confirmed_through_ms": event_at + 20, "recovery_started_ms": event_at + 50,
                           "detection_deadline_ms": 50, "alert_deadline_ms": 60, "max_clock_uncertainty_ms": 1})
    return {"scope": scope, "selections": selections,
            "record_bindings": {"access": [item["event_key"] for item in selections]},
            "notice_refs": references, "base_error_ms": 0, "owner_uid": os.geteuid(),
            "reference_clocks": [{"boot_sha256": boot, "epoch_ns": [10, 20], "monotonic_ns": [10, 20]}]}


@pytest.mark.parametrize("fault,error", [(None, None), ("mode", "UNSAFE_SOURCE"),
                                         ("missing", "NOT_PUBLISHED"), ("scope", "NOTICE_RELATION_UNVERIFIED"),
                                         ("duplicate_typed_key", "NOTICE_RELATION_UNVERIFIED")])
def test_cli_retains_only_bound_metadata_and_never_issues_an_event(tmp_path, fault, error):
    value = documents(tmp_path)
    second_marker = Path(value["notice_refs"][1]["marker"]["path"])
    if fault == "mode":
        second_marker.chmod(0o644)
    elif fault == "missing":
        second_marker.unlink()
    elif fault == "scope":
        value["record_bindings"] = {"policy": value["record_bindings"]["access"]}
    elif fault == "duplicate_typed_key":
        value["record_bindings"]["result"] = value["record_bindings"]["access"][:1]
    inputs = tmp_path / "input.json"
    write(inputs, value)
    evidence = tmp_path / "saved"
    review = tmp_path / "review.json"
    assert main(["review-obs11-notices", "--inputs", str(inputs), "--directory", str(evidence),
                 "--out", str(review)]) == 0
    result = json.loads(review.read_bytes())
    assert result["dependency_document"] is None and not result["producer_authenticated"]
    assert not result["reader_capture"]["read_time_is_original_notice_arrival_time"]
    if error is None:
        assert result["source_read_state"] == "READ_OK"
        assert [row["timing_state"] for row in result["structural_review"]["relations"]] == ["WITHIN_DEADLINES"] * 2
        assert len(list(evidence.iterdir())) == 7
    else:
        assert result["errors"] == [error] and result["structural_review"] is None
        assert len(list(evidence.iterdir())) == 1

"""Offline readiness counts follow each version's evidence."""

import hashlib
import json

import pytest

from guard_sglang.catalog import CHECKS, RELEASES
from guard_sglang.readiness import STAGES, assess_readiness, read_readiness


def inputs():
    return {
        "schema": "guard-sglang-offline-readiness-input/1", "source_commit": "1" * 40,
        "rows": [
            {
                "check_id": check, "version": version, "owner": "A",
                "field_pending": ["Check the actual worker on the owned target"],
                "external_input_blocked": [], "whole_check_evidence": [],
                "last_closed_condition": {"summary": "Example only", "references": []},
                "remaining_code_tasks": [],
                "stage_evidence": {
                    key: {"state": "ready", "detail": "EXAMPLE",
                          "references": [{"path": "example.json", "sha256": "2" * 64}]}
                    for key in STAGES
                },
            } for check in CHECKS for version in RELEASES.values()
        ],
    }


def test_counting_distinguishes_paired_code_from_missing_live_evidence():
    doc = inputs()
    doc["rows"][0]["stage_evidence"]["implementation_ready"]["state"] = "partial"
    result = assess_readiness(doc)
    assert result["counts"]["code_ready_rows"] == 87
    assert result["counts"]["code_ready_checks"] == 43
    assert result["counts"]["whole_check_verified_rows"] == 0
    assert result["rows"][1]["development_status"] == "CODE_READY_FIELD_PENDING"
    assert not result["offline_code_gate_passed"]


def test_external_input_can_block_field_dispatch_after_code_completion():
    doc = inputs()
    doc["rows"][0]["external_input_blocked"] = [
        {"owner": "Deployment operator", "input": "Approved fixture", "resolution": "Supply fixture approval",
         "affected_stages": []}
    ]
    result = assess_readiness(doc)
    assert result["counts"]["code_ready_checks"] == 44
    assert result["counts"]["external_input_blocked_rows"] == 1
    assert not result["offline_code_gate_passed"]


def test_stage_without_evidence_and_duplicate_versions_are_rejected():
    doc = inputs()
    doc["rows"][0]["stage_evidence"]["integration_verified"]["references"] = []
    with pytest.raises(ValueError, match="STAGE_INVALID"):
        assess_readiness(doc)
    doc = inputs()
    doc["rows"][0]["version"] = doc["rows"][1]["version"]
    with pytest.raises(ValueError, match="CHECKLIST_MISMATCH"):
        assess_readiness(doc)


def test_file_reader_rechecks_evidence_bytes(tmp_path):
    doc = inputs()
    original = tmp_path / "example.json"
    original.write_bytes(b"{}")
    digest = hashlib.sha256(b"{}").hexdigest()
    for row in doc["rows"]:
        for stage in row["stage_evidence"].values():
            stage["references"][0]["sha256"] = digest
    path = tmp_path / "input.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert read_readiness(path, tmp_path)["offline_code_gate_passed"]
    original.write_bytes(b"[]")
    with pytest.raises(ValueError, match="REFERENCE_HASH_MISMATCH"):
        read_readiness(path, tmp_path)

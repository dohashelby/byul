from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b.supply import prepare_supply_session
from guard_sglang.native_c.sglang_combined_preparation import candidate_session, validate_session
from guard_sglang.supply_execution import SupplyExecution


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_selected_sup04_launch_pins_new_helper_and_keeps_default_boot(version):
    original, _, combined = candidate_session(version, include_model_selection=True)
    supply_assets, _, supply = prepare_supply_session(version, "supconsumption")
    provider = get_provider("sglang")
    assets, receipt = provider.evidence_contract("sglang_owned_sup04_source_launch", combined, supply)
    assert validate_session(combined) == original
    assert all(assets[name] == value for name, value in supply_assets.items())
    assert assets["sup04-combined-identity-helper.py"] == original["guard_request_identity_sensor.py"]
    assert receipt["assets"]["guard_source_provenance.py"] == sha256_hex(assets["guard_source_provenance.py"])
    assert receipt["supply_sha256"] == sha256_hex(canonical_json(supply))
    assert b"source_file_provenance=True" in assets["combined-bootstrap.py"]
    assert b"source_file_provenance=True" not in original["combined-bootstrap.py"]
    assert assets["combined-bootstrap.py"].count(b"finder = SharedFinder(bases)") == 1
    without_model = candidate_session(version)[2]
    with pytest.raises(ValueError, match="SOURCE_LAUNCH_SCOPE_INVALID"):
        provider.evidence_contract("sglang_owned_sup04_source_launch", without_model, supply)


def test_supply_executor_consumes_same_batches_without_changing_original(monkeypatch, tmp_path):
    _, _, receipt = prepare_supply_session("0.5.23", "supconsumption")
    path = Path(tmp_path) / "receipt.json"
    raw = canonical_json(receipt)
    path.write_bytes(raw)
    source = {"body_file_receipt": str(path), "body_file_receipt_sha256": sha256_hex(raw),
              "capture_attempt_sha256": "a" * 64}
    records, probe, config, batches = [], {}, {}, [{"config": {}, "envelope": {}}]
    archive = [("source-original.json", b"original")]

    class RefValue:
        def model_dump(self, *, mode):
            return {"sha256": "e" * 64}

    class Env:
        def ref(self):
            return RefValue()

    def correlate(capture, selected, selected_records, **context):
        assert selected == receipt and selected_records is records
        assert context["probe_envelope"] is probe and context["probe_config"] is config
        assert context["collections"] is batches and context["batch_total_file_bytes"] == 18
        return {"whole_scope_complete": False}

    monkeypatch.setattr("guard_sglang.native_b.source_consumption.correlate_worker_body_files", correlate)
    runner = SupplyExecution({"record_set_budget": 18})
    consume = runner._body_file_collector(source, {}, Env(), {"target_sha256": "f" * 64}, archive)
    consume(records, probe, config, batches)
    assert archive == [
        ("source-original.json", b"original"),
        ("dependency-callback-diagnostics.json", canonical_json({
            "schema": "guard-sglang-bound-dependency-diagnostics/1",
            "status": "DEPENDENCY_DIAGNOSTIC_ORIGINAL_UNVERIFIED", "whole_check_verified": False,
        })),
        ("worker-body-file-correspondence.json", canonical_json({"whole_scope_complete": False})),
    ]

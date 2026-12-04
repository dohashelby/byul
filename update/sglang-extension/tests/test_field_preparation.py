"""Prepare real passive assets with synthetic policy and sealed study inputs."""

import json
from pathlib import Path

import pytest

from guard.core.select import select
from guard.adapters.engine_provider import get_provider
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.catalog import RELEASES
from guard_sglang.cli import main
from tests.builders import environment, policy

VALUES = {
    "OBS-04": {"usage_allowed": False, "usage_report_paths": [], "usage_settings_fresh_process": True},
    "OBS-05": {"usage_allowed": True, "usage_report_paths": [], "usage_settings_fresh_process": True,
               "allowed_usage_fields": ["example_count"], "allowed_usage_sinks": ["internal-example"]},
    "OBS-09": {"collector_profile": "test-only", "required_trusted_fields": ["actor"],
               "client_request_id_trust": "untrusted"},
    "PLT-07": {"forbidden_protocol": "TCP", "forbidden_operation": "example"},
    "REQ-06": {"stored_origins": ["example"], "stored_operations": ["read"], "stored_retention": "test-only"},
}


@pytest.mark.parametrize("side", tuple(RELEASES))
def test_prepare_field_observers_from_a_sealed_update_plan(tmp_path, side):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    choices = policy(pack.ref(), scope={"include": list(VALUES)}, values=VALUES)
    envs = [environment(id=f"ENV-{name.upper()}", engine={"name": "sglang", "version": version})
            for name, version in RELEASES.items()]
    plan = select(pack, envs, choices, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([choices, *envs, plan])
    ref_file, assets, output = (tmp_path / name for name in ("plan.json", "assets", "out.json"))
    ref_file.write_bytes(canonical_json(plan.ref().model_dump(mode="json")))
    args = ["prepare-field-observers", "--store", str(store.root), "--plan-ref", str(ref_file),
            "--side", side, "--directory", str(assets), "--out", str(output)]
    for check in VALUES:
        args.extend(("--check", check))
    assert main(args) == 0
    report = json.loads(output.read_bytes())
    receipt = (assets / "candidate-session.json").read_bytes()
    assert report["candidate_session_sha256"] == sha256_hex(receipt)
    assert report["version"] == RELEASES[side]
    assert report["source_policy"] == choices.ref().model_dump(mode="json")
    assert set(json.loads(receipt)["usage_network"]) == {"obs04", "obs05", "plt07"}
    assert json.loads(receipt)["stored_responses_integrated"]
    assert assets.stat().st_mode & 0o777 == 0o700
    assert all(item.stat().st_mode & 0o777 == 0o600 for item in assets.iterdir())
    assert len(report["rows"]) == len(VALUES) and not report["new_live_observation"]
    assert not any(row["field_inputs_verified"] for row in report["rows"])
    assert not list(store.iter_kind("EVD"))
    provider = get_provider("sglang")
    log_capture = provider.evidence_contract("sglang_owned_log_integrity_capture", envs[list(RELEASES).index(side)],
                                            json.loads(receipt), action="seal")
    assert log_capture["source_group"] == "log_integrity_candidate_collection"
    assert callable(log_capture["project"])
    sink = provider.evidence_contract("sglang_owned_usage_receiver_preparation",
                                      store, plan.ref(), side, "internal-example")
    assert sink["scope"]["environment_sha256"] == report["environment"]["sha256"]
    assert sink["allowed_fields"] == ["example_count"] and not sink["receiver_started"]
    with pytest.raises(ValueError, match="RECEIVER_NOT_ALLOWED"):
        provider.evidence_contract("sglang_owned_usage_receiver_preparation",
                                   store, plan.ref(), side, "unapproved")

"""The PLT-09 CLI binds the selected plan before reading protected originals."""

import json
from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang import delivery_review
from guard_sglang.catalog import RELEASES
from guard_sglang.cli import main
from tests.builders import environment, policy


@pytest.mark.parametrize("foreign_environment", [False, True])
def test_protected_delivery_selects_the_sealed_release_and_policy(tmp_path, monkeypatch, foreign_environment):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    values = {"record_transport_segments": ["engine-to-collector"],
              "record_tls_required_segments": ["engine-to-collector"]}
    policy_obj = policy(pack.ref(), scope={"include": ["PLT-09"]}, values={"PLT-09": values})
    envs = [environment(id=f"ENV-{side.upper()}", engine={"name": "sglang", "version": version})
            for side, version in RELEASES.items()]
    plan = select(pack, envs, policy_obj, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([policy_obj, *envs, plan])
    calls = []
    monkeypatch.setattr(delivery_review, "collect_protected",
                        lambda **kwargs: calls.append(kwargs) or {"schema": "EXAMPLE-protected-reader"})
    inputs = {
        "scope": {
            "plan": plan.ref().model_dump(mode="json"), "policy": policy_obj.ref().model_dump(mode="json"),
            "environment": envs[0 if foreign_environment else 1].ref().model_dump(mode="json"),
            "version": RELEASES["candidate"],
        },
        "originals": dict.fromkeys(delivery_review._INPUTS, "EXAMPLE-reader-argument"),
    }
    plan_path, inputs_path, report_path = (tmp_path / name for name in ("plan.json", "in.json", "out.json"))
    plan_path.write_bytes(canonical_json(inputs["scope"]["plan"]))
    inputs_path.write_bytes(canonical_json(inputs))
    args = ["review-protected-delivery", "--store", str(store.root), "--plan-ref", str(plan_path),
            "--side", "candidate", "--inputs", str(inputs_path), "--out", str(report_path)]
    if foreign_environment:
        with pytest.raises(ValueError, match="PLAN_SCOPE_INVALID"):
            main(args)
        assert not calls and not report_path.exists()
        return
    assert main(args) == 0
    report = json.loads(report_path.read_bytes())
    assert calls == [inputs["originals"]]
    assert report["planned_segments"] == values["record_transport_segments"]
    assert not report["per_hop_transport_verified"] and not report["whole_scope_complete"]
    assert not list(store.iter_kind("EVD"))

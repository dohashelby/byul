"""Keep sealed request metadata in the selected release and attempt."""

from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.catalog import RELEASES
from guard_sglang.request_boundary_review import review_request_boundary
from tests.builders import environment, policy

from test_native_a_identity_collection import packet
import test_native_a_identity_recording as identity


@pytest.mark.parametrize("side", tuple(RELEASES))
def test_request_boundary_archive_is_tied_to_plan_policy_version_and_attempt(tmp_path, monkeypatch, side):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["REQ-11"]}, values={"REQ-11": {
        "result_binding": "connection", "client_request_id_trust": "untrusted",
    }})
    envs = {label: environment(id=f"ENV-{label.upper()}", engine={"name": "sglang", "version": version})
            for label, version in RELEASES.items()}
    plan = select(pack, list(envs.values()), rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([rule, *envs.values(), plan])
    original_fixture = identity.fixture

    def fixture_with_plan(version):
        registry, permit, scope = original_fixture(version)
        registry.scope.update({
            "plan_ref": plan.ref().model_dump(mode="json"),
            "policy_ref": rule.ref().model_dump(mode="json"),
            "environment_ref": envs[side].ref().model_dump(mode="json"),
            "attempt_id": "owned-fixture",
        })
        return registry, permit, scope

    monkeypatch.setattr(identity, "fixture", fixture_with_plan)
    capture, prepared = packet(RELEASES[side])
    inputs = {"attempt_id": "owned-fixture"}
    for name, value in (("packet", capture), ("prepared", prepared)):
        path = tmp_path / f"{name}.json"
        raw = canonical_json(value)
        path.write_bytes(raw)
        inputs.update({name: str(path), f"{name}_sha256": sha256_hex(raw)})
    result = review_request_boundary(store, plan.ref(), side, "REQ-11", inputs)
    assert result["evidence_scope"]["qualified_candidate_counts"]["assignments"] == 1
    assert result["process_bound_asgi_send_event_count"] == 2
    assert not result["whole_scope_complete"] and not result["independent_receiver_verified"]
    with pytest.raises(ValueError, match="SELECTION_MISMATCH"):
        review_request_boundary(store, plan.ref(), side, "REQ-11", {**inputs, "attempt_id": "other"})
    with pytest.raises(ValueError, match="ARCHIVE_PIN_MISMATCH"):
        review_request_boundary(store, plan.ref(), side, "REQ-11", {**inputs, "packet_sha256": "0" * 64})

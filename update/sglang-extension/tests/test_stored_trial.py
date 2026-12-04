"""Verify the normal response pair and persistent reservation without a transport."""

import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import policy

from test_native_c_owned_inputs import body, inputs


def selected(tmp_path, side):
    candidates = {name: inputs(version)
                  for name, version in (("baseline", "0.5.22"), ("candidate", "0.5.23"))}
    for name, candidate in candidates.items():
        env = candidate["env"].model_copy(update={"id": f"ENV-{name.upper()}"}).seal()
        candidate["env"] = env
        candidate["target"]["environment_ref"] = env.ref().model_dump(mode="json")
    fields = candidates[side]
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["REQ-06"]}, values=fields["policy"].values)
    envs = [candidates[name]["env"] for name in candidates]
    plan = select(pack, envs, rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([*envs, rule, plan])
    private_root = tmp_path / "attempts"
    private_root.mkdir(mode=0o700)
    trial_inputs = {key: value for key, value in fields.items() if key not in {"env", "policy", "side"}}
    return store, plan.ref(), private_root, trial_inputs


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_selected_normal_trial_reserves_one_create_get_pair(tmp_path, side):
    store, plan_ref, root, trial_inputs = selected(tmp_path, side)
    seen = []

    def fixture_transport(request):
        seen.append(request)
        if len(seen) == 2:
            assert request["path"] == "/v1/responses/" + seen[0]["body"]["request_id"]
        return body(seen[0], trial_inputs["target"]["model_mapping"]["api_model"]), 200

    provider = get_provider("sglang")

    def run():
        return provider.evidence_contract("sglang_owned_store_normal_trial", store, plan_ref, side,
                                          journal_root=root, send=fixture_transport, **trial_inputs)

    result = run()
    assert [request["method"] for request in seen] == ["POST", "GET"]
    assert not result["actual_principal_verified"] and not result["whole_scope_complete"]
    for proof in [result["reservation"], result["originals"]["capture"], *result["prepared_inputs"].values()]:
        assert sha256_hex(Path(proof["path"]).read_bytes()) == proof["sha256"]
    attempt, = root.iterdir()
    assert json.loads((attempt / "get-dispatch.json").read_bytes())["outcome"] == "RETURNED"
    with pytest.raises(FileExistsError):
        run()
    assert len(seen) == 2


def test_uncertain_create_keeps_receipt_and_never_replays(tmp_path):
    store, plan_ref, root, trial_inputs = selected(tmp_path, "candidate")
    calls = []

    def uncertain(request):
        calls.append(request["method"])
        raise TimeoutError("fixture message must not be copied")

    provider = get_provider("sglang")

    def run():
        return provider.evidence_contract("sglang_owned_store_normal_trial", store, plan_ref, "candidate",
                                          journal_root=root, send=uncertain, **trial_inputs)

    with pytest.raises(TimeoutError):
        run()
    attempt, = root.iterdir()
    raw = (attempt / "post-dispatch.json").read_bytes()
    assert b"fixture message" not in raw and json.loads(raw)["callback_entered"]
    assert not (attempt / "get-planned.json").exists()
    with pytest.raises(FileExistsError):
        run()
    assert calls == ["POST"]

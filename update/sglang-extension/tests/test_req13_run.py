"""Exercise the real selected Guard run with owned transport and source fixtures."""

from contextlib import contextmanager
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, Ref, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang import req13_run
from guard_sglang.native_c.response_wire import ARTIFACT as WIRE_ARTIFACT
from guard_sglang.native_c.response_wire_report import review_response_wire_report
from test_native_c_response_execution import example
from tests.builders import policy as example_policy


@pytest.mark.parametrize("damaged_side", [None, "baseline"])
@pytest.mark.parametrize(("require_native", "require_startup"), [(False, False), (True, False), (True, True)])
def test_selected_guard_run_uses_the_same_plan_and_attempt_in_both_versions(tmp_path, monkeypatch, damaged_side, require_native, require_startup):
    store = Store(tmp_path / "store")
    attempt = "ATTEMPT-EXAMPLE-RESPONSE-PAIRED"
    versions = {"baseline": "0.5.22", "candidate": "0.5.23"}
    worlds, envs, targets, source_paths = {}, {}, {}, {}
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    for side, version in versions.items():
        root = tmp_path / side
        root.mkdir()
        env, old_policy, _, _, worlds[side], cfg = example(root, version)
        env = env.model_copy(update={"id": "ENV-REQ13-" + side.upper()}).seal()
        target = json.loads((root / "target.json").read_bytes())
        target.update(environment_ref=env.ref().model_dump(mode="json"), lab=True)
        target["model_mapping"]["environment_ref"] = target["environment_ref"]
        envs[side] = env
        targets[side] = target
        source_paths[side] = Path(cfg["protocol_source"])

    policy = example_policy(pack.ref(), scope={"include": ["REQ-13"]}, values=old_policy.values)
    put_pack(store, pack.path, expected_ref=pack.ref())
    original = select(pack, list(envs.values()), policy, mode=Mode.update)
    store.put_many([*envs.values(), policy, original])
    provider = get_provider("sglang")
    setup = provider.evidence_contract("sglang_owned_req13_run_preparation", store.root, original.ref(),
                                       require_native=require_native, require_startup=require_startup)
    plan_ref = Ref.model_validate(setup["plan"])
    assert plan_ref != original.ref()
    events = []
    preserved = []
    native_lifecycle = []

    def collect(store, selected, side, target, **inputs):
        assert selected == plan_ref and inputs["attempt_id"] == attempt and target == targets[side]
        assert not worlds[side].calls
        events.append(("read", side))
        pin = sha256_hex(canonical_json(target))
        scope = {"attempt_id": attempt + "-different" if damaged_side == side else attempt, "target_sha256": pin}
        return {"status": "METADATA_MATCH", "plan": plan_ref.model_dump(mode="json"),
                "policy": policy.ref().model_dump(mode="json"), "environment": envs[side].ref().model_dump(mode="json"),
                **scope, "raw_stdout_sha256": "7" * 64, "review": {**scope,
                 "selected_file_metadata_match_pinned_sources": True, "actual_loaded_response_code_verified": False}}

    @contextmanager
    def open_target(side, selected, run_attempt):
        assert selected == plan_ref and run_attempt == attempt
        key = side.value
        events.append(("open", key))

        @contextmanager
        def native(prepared):
            assert prepared["version"] == versions[key] and prepared["attempt_id"] == attempt
            assert not worlds[key].calls
            native_lifecycle.append(("attach", key))

            def collect_native(scope):
                assert scope == prepared and worlds[key].calls
                native_lifecycle.append(("read", key))
                return b"{}"

            yield collect_native

        yield req13_run.Req13Target(targets[key], {"endpoint": "/v1/chat/completions", "request_timeout": 1},
            source_paths[key], "/EXAMPLE/site-packages", {}, 1, preserved.append, worlds[key].runner, {}, native)

    monkeypatch.setattr(req13_run, "collect_selected_response_sources", collect)
    result = provider.evidence_contract("sglang_owned_req13_run", store.root, plan_ref,
                                       attempt_id=attempt, open_target=open_target, require_native=require_native, require_startup=require_startup)
    assert events == [("open", "candidate"), ("read", "candidate"), ("open", "baseline"), ("read", "baseline")]
    assert native_lifecycle == ([(phase, side) for side in ("candidate", "baseline") if side != damaged_side
                                for phase in (("attach",) if require_startup else ("attach", "read"))] if require_native else [])
    if require_startup:
        assert result["startup_supplements"] == {side: {"status": "STARTUP_ORIGINAL_UNVERIFIED"} for side in versions}
    assert len(result["evidence"]) == len(result["results"]) == len(preserved) == 2
    for evidence in result["evidence"]:
        evd = store.resolve(Ref.model_validate(evidence))
        side = evd.side.value
        assert evd.execution.attempt_id == attempt and evd.plan == plan_ref
        artifacts = {art.name for art in evd.artifacts}
        if side == damaged_side or require_startup:
            assert not worlds[side].calls and "sglang-response-installed-source-metadata.json" not in artifacts
        else:
            assert worlds[side].calls and "sglang-response-installed-source-metadata.json" in artifacts
            assert WIRE_ARTIFACT in artifacts
            assert ("sglang-response-native-collection-status.json" in artifacts) == require_native
            if require_native:
                assert evd.execution.status.value == "ABORTED"
            view = review_response_wire_report(store, Ref.model_validate(result["report"]), evd.ref())
            assert view["wire_cases_correlated_to_original_samples"]
            assert not view["native_option_consumption_verified"] and not view["whole_check_verified"]
    with pytest.raises(FileExistsError):
        provider.evidence_contract("sglang_owned_req13_run", store.root, plan_ref,
                                   attempt_id=attempt, open_target=open_target, require_native=require_native, require_startup=require_startup)

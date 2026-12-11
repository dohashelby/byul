"""Exercise the real selected Guard run with owned transport and source fixtures."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Evidence, Mode, Ref, Side, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang import req13_run
from guard_sglang import req13_mailbox_transport
from guard_sglang import selected_run
from guard_sglang.native_c.response_wire import ARTIFACT as WIRE_ARTIFACT
from guard_sglang.native_c.response_wire_report import review_response_wire_report
from test_native_c_response_execution import example
from tests.builders import policy as example_policy
from tests.builders import environment


@pytest.mark.parametrize("candidate_only", [True, False])
def test_selected_release_order_preserves_update_plan(tmp_path, monkeypatch, candidate_only):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    baseline = environment(id="ENV-REQ13-ONLY-BASELINE", engine={"name": "sglang", "version": "0.5.22"})
    candidate = environment(id="ENV-REQ13-ONLY-CANDIDATE", engine={"name": "sglang", "version": "0.5.23"})
    policy = example_policy(pack.ref(), scope={"include": ["REQ-13"]})
    selection = select(pack, [baseline, candidate], policy, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path, expected_ref=pack.ref())
    store.put_many([baseline, candidate, policy, selection])
    attempt = "ATTEMPT-REQ13-ONLY-CANDIDATE"
    events = []
    environments = {Side.candidate: candidate, Side.baseline: baseline}
    selected_sides = [Side.candidate] if candidate_only else [Side.candidate, Side.baseline]

    @contextmanager
    def open_target(side, plan, attempt_id):
        assert plan == selection.ref() and attempt_id == attempt
        events.append(("open", side))
        yield environments[side].ref()
        events.append(("close", side))

    @contextmanager
    def bind(side, env, target):
        assert env.ref() == target == environments[side].ref()
        events.append(("bind", side))
        yield

    def dispatch(current_store, _, plan, config, *, only_side):
        assert plan.ref() == selection.ref() and config.attempt_id == attempt
        events.append(("run", only_side))
        original = Evidence(id=f"EVD-REQ13-SELECTED-{only_side.value.upper()}", plan=plan.ref(), check_id="REQ-13", side=only_side,
                            environment=environments[only_side].ref(), data_origin="EXAMPLE",
                            execution={"status": "ABORTED", "attempt_id": attempt},
                            normal_control={"attempted": True, "succeeded": False}).seal()
        current_store.put(original)
        return [original]

    monkeypatch.setattr(selected_run, "run_plan_locked", dispatch)
    evidence, results, report_ref = selected_run.run_selected_pair(
        store, pack, selection, [baseline, candidate], {"executors": {}, "sides": {}},
        attempt_id=attempt, attempt_suffix="req13", open_target=open_target, bind_executor=bind, candidate_only=candidate_only,
    )
    report = store.resolve(report_ref)
    assert events == [(action, side) for side in selected_sides for action in ("open", "bind", "run", "close")]
    assert len(evidence) == len(selected_sides) and all(item.ref() in report.inputs_manifest for item in evidence)
    assert all(result.verdicts.security.value != "PASS" for result in results)
    assert not report.official


@pytest.mark.parametrize("native", [False, True])
def test_selected_gateway_opener_binds_the_executor_that_dispatches(tmp_path, monkeypatch, native):
    from guard_sglang.native_c import response_gateway_execution, response_startup_execution
    from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor

    events = []

    @contextmanager
    def open_gateway(*_args):
        yield

    @contextmanager
    def open_native(_prepared):
        yield object()

    chosen = req13_run.Req13Target(
        {}, {}, tmp_path / "source.py", "/EXAMPLE", {}, 1, lambda _: None,
        open_native=open_native, open_gateway=open_gateway,
    )
    draft = SimpleNamespace(artifacts=[])

    def bind(executor, *, open_gateway):
        assert open_gateway is chosen.open_gateway
        events.append(("bind", executor))

    def run(executor, *_args):
        events.append(("dispatch", executor))
        return draft

    inner = SimpleNamespace()
    inner.run = lambda *_args: run(inner)
    monkeypatch.setattr(response_gateway_execution, "bind_response_gateway", bind)
    monkeypatch.setattr(response_startup_execution, "native_response_executor", lambda *_a, **_k: inner)
    monkeypatch.setattr(ObservedResponseContentExecutor, "run", run)
    monkeypatch.setattr(req13_run._SelectedResponseExecutor, "prepare", lambda *_: (None, None, None, {}, None))
    expected = {"attempt_id":"ATTEMPT-EXAMPLE", "target_sha256":"a" * 64}
    captured = {**expected,"status":"METADATA_MATCH","raw_stdout_sha256":"b" * 64,
                "review":{**expected,"selected_file_metadata_match_pinned_sources":True}}
    selected = req13_run._SelectedResponseExecutor(
        {}, chosen, lambda: captured, expected, require_native=native, require_startup=False,
    )
    expected_executor = inner if native else selected
    assert selected.run(None, None, {}, None, tmp_path) is draft
    assert events == [("bind", expected_executor), ("dispatch", expected_executor)]


@pytest.mark.parametrize(("raw_code", "reported"), [
    ("C_RESPONSE_OWNED_BINDING_CHANGED", "C_RESPONSE_OWNED_BINDING_CHANGED"),
    ("C_RESPONSE_RAW private-fixture-value", "SGLANG_REQ13_SELECTED_EXECUTOR_STAGE_FAILED"),
])
def test_selected_failure_preserves_stage_without_changing_guard_error(tmp_path, monkeypatch, raw_code, reported):
    diagnostics = []
    chosen = req13_run.Req13Target(
        {}, {}, tmp_path / "source.py", "/EXAMPLE", {}, 1, lambda _: None,
        preserve_diagnostic=diagnostics.append,
    )
    failure = ValueError(raw_code)

    def collect():
        raise failure

    monkeypatch.setattr(req13_run._SelectedResponseExecutor, "prepare", lambda *_: (None, None, None, {}, None))
    selected = req13_run._SelectedResponseExecutor(
        {}, chosen, collect, {"target_sha256": "a" * 64}, require_native=False, require_startup=False,
    )
    with pytest.raises(ValueError) as error:
        selected.run(None, None, {}, None, tmp_path)
    assert error.value is failure
    assert json.loads(diagnostics[0]) == {
        "schema": "guard-sglang-req13-execution-diagnostic/1", "stage": "installed_source_metadata",
        "reason": reported, "target_sha256": "a" * 64,
    }


@pytest.mark.parametrize(("damaged_side", "require_native", "require_startup", "activation"), [
    (damage, native, startup, None)
    for damage in (None, "baseline")
    for native, startup in ((False, False), (True, False), (True, True))
] + [
    (None, True, True, "selected"),
    ("baseline", True, True, "selected"),
    (None, True, True, "foreign_command"),
])
def test_selected_guard_run_uses_the_same_plan_and_attempt_in_both_versions(
    tmp_path, monkeypatch, damaged_side, require_native, require_startup, activation,
):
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
    cleanups = []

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
    if activation:
        archived = Path(__file__).resolve().parents[4] / "output/sglang-env-s-prelaunch-example-20261202/workloads"
        entries = json.loads((archived / "workloads.json").read_bytes())["sides"]
        side_inputs = {}
        for key, env in envs.items():
            manifest = yaml.safe_load((archived / f"{key}-engine.deployment.yaml").read_bytes())
            engine = next(c for c in manifest["spec"]["template"]["spec"]["containers"] if c["name"] == "engine")
            engine["image"] = env.engine.image_digest
            rendered = canonical_json(manifest)
            side_inputs[key] = {
                "endpoint": "/v1/chat/completions",
                "output_directory": "/guard-lifecycle/data/" + "a" * 32,
                "startup_output_directory": "/guard-lifecycle/data/" + "b" * 32,
                "rendered_deployment": rendered,
                "workload_entry": {**entries[key], "image": engine["image"], "deployment_sha256": sha256_hex(rendered)},
            }

        @contextmanager
        def activate(*, side, plan_ref, attempt_id, deployment, assets, preparation):
            engine = next(c for c in deployment["spec"]["template"]["spec"]["containers"] if c["name"] == "engine")
            assert engine["command"] == preparation["command"]
            assert sha256_hex(assets["req13-launch.json"]) == preparation["launch_config_sha256"]
            with open_target(side, plan_ref, attempt_id) as selected:
                target = deepcopy(selected.target)
                targets[side.value]["engine"]["command"] = preparation["command"]
                target["engine"]["command"] = (
                    ["foreign-command"] if activation == "foreign_command" else preparation["command"]
                )
                try:
                    yield replace(selected, open_native=None, target=target)
                finally:
                    cleanups.append(side.value)

        @contextmanager
        def mailbox(env, target, prepared, startup, *, runner):
            key = next(key for key, version in versions.items() if version == env.engine.version)
            assert prepared["attempt_id"] == attempt and target == targets[key]
            assert startup["native_bootstrap"]["version"] == versions[key]
            native_lifecycle.append(("attach", key))
            raise ValueError("SGLANG_REQ13_STARTUP_ORIGINAL_REQUIRED")
            yield

        monkeypatch.setattr(req13_mailbox_transport, "open_selected_req13_mailbox", mailbox)
        if activation == "foreign_command":
            with pytest.raises(ValueError, match="SGLANG_REQ13_OWNED_TARGET_UNBOUND"):
                provider.evidence_contract(
                    "sglang_owned_req13_startup_run", store.root, plan_ref,
                    attempt_id=attempt, side_inputs=side_inputs, activate=activate,
                )
            assert events == [("open", "candidate")]
            assert cleanups == ["candidate"] and not preserved and not native_lifecycle
            return
        result = provider.evidence_contract(
            "sglang_owned_req13_startup_run", store.root, plan_ref,
            attempt_id=attempt, side_inputs=side_inputs, activate=activate,
        )
        assert cleanups == ["candidate", "baseline"]
    else:
        result = provider.evidence_contract(
            "sglang_owned_req13_run", store.root, plan_ref, attempt_id=attempt,
            open_target=open_target, require_native=require_native, require_startup=require_startup,
        )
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

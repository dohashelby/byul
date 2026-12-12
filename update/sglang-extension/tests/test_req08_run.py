"""Run the two-release REQ-08 product entry on controlled EXAMPLE callbacks."""

from contextlib import contextmanager
from dataclasses import replace
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, Ref, Side, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang import req08_run
from guard_sglang.req08_timing import Req08StageTimeout
from guard_sglang.native_a.sglang_reuse_a_field_review import GATEWAY_CATALOG_SHA256, case_binding
from guard_sglang.native_a.sglang_reuse_a_live_target import SglangReuseALiveTargetIdentity
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from tests.builders import environment, policy
from tests.test_kubernetes_request_binding import IMAGE
from test_native_a_deferred_token_input import controlled_result
from test_native_a_field_inputs import values
from test_native_a_reused_collection import setup

ATTEMPT = "ATTEMPT-REUSEDINPUT-EXAMPLE"


def healthy_gateway_target(last_confirmed_at):
    return {
        "registration": "ok", "target_id": "EXAMPLE-target", "instance_id": "owned",
        "instance_state": "ok", "verification_state": "ok", "pod_uid": "current",
        "container_id": "containerd://owned", "restart_count": 0, "image_digest": "sha256:" + "a" * 64,
        "last_confirmed_at": last_confirmed_at,
    }


@pytest.fixture
def recorded_plan(tmp_path):
    baseline = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    pack = load_pack(baseline)
    envs = [
        environment(id=f"ENV-REQ08-{side.upper()}", engine={"name": "sglang", "version": version, "image_digest": IMAGE},
                    model={"id": MODEL_ID, "revision": MODEL_REVISION},
                    runtime={"gpu_count": 1, "gpu_model": "L4", "tp_size": 1, "pp_size": 1, "dp_size": 1})
        for side, version in (("baseline", "0.5.22"), ("candidate", "0.5.23"))
    ]
    approved = policy(pack.ref(), values={"REQ-08": values("REQ-08")}, scope={"include": ["REQ-08"]})
    store = Store(tmp_path / "store")
    put_pack(store, baseline, expected_ref=pack.ref())
    plan = select(pack, envs, approved, mode=Mode.update)
    store.put_many([*envs, approved, plan])
    return store, plan, approved


@pytest.mark.parametrize(("missing", "candidate_timeout"), [(False, False), (True, False), (False, True)])
def test_both_versions_reach_original_guard_verdict_and_report(recorded_plan, tmp_path, monkeypatch, missing,
                                                            candidate_timeout):
    store, original, approved = recorded_plan
    provider = get_provider("sglang")
    prepared = provider.evidence_contract("sglang_owned_req08_run_preparation", store.root, original.ref())
    plan_ref = Ref.model_validate(prepared["plan"])
    selected = store.resolve(plan_ref)
    opened = []
    retained = []

    @contextmanager
    def open_target(side, plan, attempt):
        assert plan == plan_ref and attempt == ATTEMPT
        opened.append(("open", side.value))
        env_ref = selected.inputs.environments[0 if side.value == "baseline" else 1]
        target = {"schema": "guard-kubernetes-request-binding-target/1", "lab": True,
                  "environment_ref": env_ref.model_dump(mode="json")}
        cwd = tmp_path / side.value
        cwd.mkdir()
        with monkeypatch.context() as temporary:
            import test_native_a_reused_collection as example_collection
            from guard_sglang.native_a import sglang_reuse_a_input_preparation as input_preparation

            original_session = input_preparation.candidate_session
            original_trial = example_collection.trial
            private_inputs = {}
            admitted_target = healthy_gateway_target("2026-12-05T04:30:15Z")
            initial_target = healthy_gateway_target("2026-12-05T04:30:00Z")
            target_identity = SglangReuseALiveTargetIdentity(canonical_json(initial_target), 15, "a" * 64, "b" * 64)

            def confirmed_trial(*args, **kwargs):
                plan, expected, originals, captures, path = original_trial(*args, **kwargs)
                expected["target_sha256"] = target_identity.reference_sha256
                for name, raw in originals.items():
                    rows = [json.loads(line) for line in raw.splitlines()]
                    for row in rows:
                        row["target"] = admitted_target
                        row["recorded_at"] = ("2026-12-05T04:31:00Z" if len(rows) == 2 and row["phase"] == "final"
                                              else "2026-12-05T04:30:16Z")
                    originals[name] = b"\n".join(map(canonical_json, rows))
                    captures[name] = replace(captures[name], case_binding_sha256=case_binding(plan, name, expected),
                                             journal_sha256=sha256_hex(originals[name]))
                return plan, expected, originals, captures, path

            def capture_session(*args, **kwargs):
                bundle = original_session(*args, **kwargs)
                private_inputs.update(bundle[1])
                return bundle

            temporary.setattr(input_preparation, "candidate_session", capture_session)
            temporary.setattr(example_collection, "trial", confirmed_trial)
            a_plan, callbacks, exe, _, events = setup(cwd, temporary, store.resolve(env_ref).engine.version,
                scope_updates={"plan_ref": plan.model_dump(mode="json"),
                    "policy_ref": approved.ref().model_dump(mode="json"),
                    "environment_ref": env_ref.model_dump(mode="json"), "attempt_id": attempt,
                    "gateway_source_sha256": GATEWAY_CATALOG_SHA256,
                    "target_sha256": sha256_hex(canonical_json(target))})
            temporary.setattr(req08_run, "collect_req08_native",
                lambda _store, _plan, _side, _target, _prepared, names: callbacks.capture_native(a_plan, names))
            private_key, = private_inputs.values()

            def dispatch(spec, body, headers):
                assert body == canonical_json(spec.body)
                assert bool(headers.get("X-Byul-Guard-Case")) == (not spec.case_id.endswith("-challenge"))
                return callbacks.send_case(spec)

            def verify_normal(*, original_reference, **details):
                assert len(original_reference["gateway_native_identity_binding_sha256"]) == 64
                if not missing:
                    return callbacks.verify_normal(original_reference=original_reference, **details)

            yield req08_run.Req08Target(
                target=target, observer=callbacks.prepared, expected=callbacks.expected,
                model_alias="owned-model", engine_window=512, private_key_file=private_key, dispatch_case=dispatch,
                send_tokenizer_control=lambda request: controlled_result(request, a_plan.scope),
                verify_normal=verify_normal,
                verify_path=lambda _: exe.path_capture, preserve_native=lambda original: retained.append(original),
                target_identity=target_identity)
            assert events.count("seal-once") == 1
        opened.append(("closed", side.value))

    if missing:
        report = provider.evidence_contract("sglang_owned_req08_run", store.root, plan_ref,
                                            attempt_id=ATTEMPT, open_target=open_target)
    else:
        from test_req08_gateway_deployment import bind_campaign_fixture

        def open_selected(_, ref, side, _target):
            return open_target(Side(side), ref, ATTEMPT)

        selections, deployer, operations = bind_campaign_fixture(
            (store, original, approved), monkeypatch, open_selected, candidate_timeout=candidate_timeout)
        report = provider.evidence_contract("sglang_owned_req08_env_s_campaign", store.root, plan_ref,
                                            attempt_id=ATTEMPT, sides=selections, deployer=deployer)
        expected = [("candidate", "restore"), ("baseline", "open"), ("baseline", "restore")]
        if not candidate_timeout:
            expected.insert(0, ("candidate", "open"))
        assert [entry for entry in operations if entry[1] in ("open", "restore")] == expected
    assert opened == ([] if candidate_timeout else [("open", "candidate"), ("closed", "candidate")]) + [
        ("open", "baseline"), ("closed", "baseline")]
    assert len(retained) == (1 if candidate_timeout else 2)
    assert len(report["evidence"]) == len(report["results"]) == 2
    report_obj = store.resolve(Ref.model_validate(report["report"]))
    for field in ("evidence", "results"):
        assert all(Ref.model_validate(ref) in report_obj.inputs_manifest for ref in report[field])
    evidence = [store.resolve(Ref.model_validate(ref)) for ref in report["evidence"]]
    assert all(item.execution.attempt_id == ATTEMPT for item in evidence)
    results = [store.resolve(Ref.model_validate(ref)) for ref in report["results"]]
    if candidate_timeout:
        timed_out = next(item for item in evidence if item.side == Side.candidate)
        assert timed_out.execution.status.value == "ABORTED"
        assert timed_out.execution.abort_reason == str(Req08StageTimeout("engine", "ready"))
        assert not timed_out.normal_control.attempted
        assert all(not observation.collected for observation in timed_out.observations.values())
        candidate_result = next(item for item in results if item.evidence == timed_out.ref())
        baseline_result = next(item for item in results if item.evidence != timed_out.ref())
        assert "ABORTED" in candidate_result.security_failure_tags
        assert "CONFIRMED_VIOLATION" not in candidate_result.security_failure_tags
        assert baseline_result.verdicts.security.value == "PASS"
    else:
        assert all(item.data_origin == "EXAMPLE" for item in evidence)
    if missing:
        assert {item.verdicts.security.value for item in results} == {"FAIL"}
        assert all("INSUFFICIENT_EVIDENCE" in item.security_failure_tags
                   and "CONFIRMED_VIOLATION" not in item.security_failure_tags for item in results)
        assert all(item.observations["reused_matrix_complete"].value is False for item in evidence)
    elif not candidate_timeout:
        assert {item.verdicts.security.value for item in results} == {"PASS"}
        assert all(not item.security_failure_tags for item in results)
    assert store.verify() == []
    with pytest.raises(FileExistsError):
        req08_run.execute_req08_run(store.root, plan_ref, attempt_id=ATTEMPT, open_target=open_target)


def test_missing_gateway_input_produces_two_aborted_results_without_staging(recorded_plan, monkeypatch):
    from guard_sglang import req08_campaign
    from test_req08_gateway_deployment import bind_campaign_fixture

    store, original, _ = recorded_plan
    plan_ref = Ref.model_validate(req08_run.prepare_req08_run(store.root, original.ref())["plan"])
    selections, deployer, operations = bind_campaign_fixture(recorded_plan, monkeypatch, None)
    sides = {side: replace(item, inference_authorization="") for side, item in selections.items()}
    report = req08_campaign.execute_req08_env_s_campaign(
        store.root, plan_ref, attempt_id=ATTEMPT, sides=sides, deployer=deployer)
    assert operations == []
    evds = [store.resolve(Ref.model_validate(ref)) for ref in report["evidence"]]
    assert {item.side for item in evds} == {Side.candidate, Side.baseline}
    assert {item.execution.status.value for item in evds} == {"ABORTED"}
    assert {item.execution.abort_reason for item in evds} == {"SGLANG_REQ08_GATEWAY_AUTH_INPUT_UNAVAILABLE"}
    results = [store.resolve(Ref.model_validate(ref)) for ref in report["results"]]
    assert len(results) == 2 and all("ABORTED" in item.security_failure_tags for item in results)
    report_obj = store.resolve(Ref.model_validate(report["report"]))
    assert all(Ref.model_validate(ref) in report_obj.inputs_manifest for ref in report["results"])
    assert store.verify() == []


def test_field_factory_rejects_serialized_authority():
    with pytest.raises(ValueError, match="FIELD_TARGET_REQUIRED"):
        req08_run.req08_field_factory({"input_validation": {"qualified": True}})


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_worker_bootstrap_uses_exact_selected_assets_and_keeps_key_separate(recorded_plan, side):
    from guard.runtime.bounded import strict_json
    from guard_sglang import req08_field

    store, plan, _ = recorded_plan
    _, private, observer = req08_field.prepare_req08_observation(store, plan.ref(), side,
        target_sha256="a" * 64, binding_sha256="b" * 64, source_manifest_sha256="c" * 64,
        context_sha256="d" * 64, attempt_id=ATTEMPT, window_ns={"start_ns": 1, "end_ns": 2})
    assets, receipt = get_provider("sglang").evidence_contract(
        "sglang_owned_req08_worker_assets", store, plan.ref(), side, observer)
    settings = assets[receipt["settings"]]
    decoded = strict_json(settings)
    assert receipt["settings_sha256"] == sha256_hex(settings)
    assert receipt["private_key_file"] in private and receipt["private_key_file"] not in assets
    assert private[receipt["private_key_file"]] not in settings
    assert decoded["scopes"] == observer["cohort_selection_scopes"]
    assert decoded["http_source_bytes"] > 0 and not receipt["field_installation"]
    assert all(pin == {"sha256": sha256_hex(assets[name]), "bytes": len(assets[name])}
               for name, pin in decoded["assets"].items())
    compile(assets[receipt["installer"]], receipt["installer"], "exec")
    with pytest.raises(ValueError, match="FIELD_SCOPE_INVALID"):
        req08_field.prepare_req08_worker_assets(store, plan.ref(),
                                               "candidate" if side == "baseline" else "baseline", observer)


def test_bound_pod_reader_seals_once_and_keeps_absent_case_uncollected(recorded_plan, monkeypatch):
    from types import SimpleNamespace

    from guard_sglang import req08_field

    store, plan, _ = recorded_plan
    env = store.resolve(plan.inputs.environments[0])
    target = {"schema": "guard-kubernetes-request-binding-target/1", "lab": True,
              "environment_ref": env.ref().model_dump(mode="json")}
    binding = {"context": "owned-example"}
    digest = sha256_hex(canonical_json(binding))
    key = sha256_hex(canonical_json(target))
    _, _, prepared = req08_field.prepare_req08_observation(store, plan.ref(), "baseline",
        target_sha256=key, binding_sha256=digest, source_manifest_sha256="a" * 64,
        context_sha256="b" * 64, attempt_id=ATTEMPT, window_ns={"start_ns": 1, "end_ns": 2})
    monkeypatch.setattr(req08_field, "KubernetesHTTP",
                        lambda *args, **kwargs: SimpleNamespace(binding=binding, target_sha256=key))
    calls = []

    def read(reader, recipe, limit):
        calls.append(limit)
        if limit > 16384:
            return b'{"example":"sealed"}'
        return b'{"unavailable":true}'

    monkeypatch.setattr(req08_field, "_read", read)
    result = req08_field.collect_req08_native(store, plan.ref(), "baseline", target, prepared,
                                             ("0-before", "0-after"))
    assert result.packet == b'{"example":"sealed"}' and result.membership_wires == {}
    assert calls == [12 * 1024**2, 16384, 16384]
    with pytest.raises(ValueError, match="SCOPE_INVALID"):
        req08_field.collect_req08_native(store, plan.ref(), "baseline", target, prepared, ("0-challenge",))
    assert len(calls) == 3

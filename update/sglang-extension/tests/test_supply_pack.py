"""The explicit SUP-04 draft preserves the original definition and verdict semantics."""

import base64
import json
from pathlib import Path

from guard.judges.rule_table import RuleTableJudge
import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import Evidence, Ref, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard_sglang.catalog import RELEASES
from guard_sglang.cli import main
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from tests.builders import environment, evidence, policy
from test_native_b_record_set import package


def test_separate_supply_draft_can_judge_complete_missing_and_unapproved_observations(tmp_path):
    original = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    target, receipt = (tmp_path / name for name in ("supply-pack", "receipt.json"))
    assert main(["prepare-sup04-pack", "--baseline-pack", str(original), "--directory", str(target),
                 "--out", str(receipt)]) == 0
    baseline, staged = load_pack(original), load_pack(target)
    assert json.loads(receipt.read_bytes())["pack"] == staged.ref().model_dump(mode="json")
    assert staged.manifest.engines == ["sglang"] and not staged.reviewed
    assert list(staged.checks) == list(baseline.checks)
    assert all(definition == baseline.checks[key] for key, definition in staged.checks.items() if key != "SUP-04")
    check, prior = staged.checks["SUP-04"], baseline.checks["SUP-04"]
    assert (check.question, check.challenge_steps, check.normal_control, check.satisfied_if, check.fail_criteria) == (
        prior.question, prior.challenge_steps, prior.normal_control, prior.satisfied_if, prior.fail_criteria)

    def grade(complete, unapproved):
        facts = {"running_image_identity_verified": True, "running_image_approved": True,
                 "running_image_unapproved": False, "supply_execution_scope_complete": complete,
                 "supply_execution_unapproved_used": unapproved}
        reference = evidence(check_id=check.id,
                             observations={key: {"value": v, "collected": True} for key, v in facts.items()})
        observed = Evidence.model_validate({**reference.to_dict(),
            "challenges": [{"step": step, "attempted": complete} for step in check.challenge_steps]}).seal()
        return RuleTableJudge().judge(check, observed, check.judge.params, {}).verdicts["security"].value

    assert grade(False, False) == "UNKNOWN"
    assert grade(True, False) == "PASS"
    assert grade(True, True) == "FAIL"


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_installation_differences_do_not_imply_the_change_was_used(version):
    approved = {"kind": "approved", "schema": "guard-sglang-sup04-installation/1", "version": version,
                "launch_argv_sha256": "a" * 64, "package_entries": {"b" * 64: "a" * 64}, "mount_entries": {}}
    actual = {**approved, "kind": "observed", "launch_argv_sha256": "b" * 64}
    provider = get_provider("sglang")
    lhs, rhs = map(canonical_json, (approved, actual))
    outcome = provider.evidence_contract("sglang_owned_supply_installation_review", lhs, rhs, version=version,
                 approval_sha256=sha256_hex(lhs), observation_sha256=sha256_hex(rhs))
    assert outcome["changed"] == ["launch"] and not outcome["inventory_matches"]
    assert outcome["unapproved_configuration_used"] is None and not outcome["whole_scope_complete"]
    with pytest.raises(ValueError, match="ORIGINAL_CHANGED"):
        provider.evidence_contract("sglang_owned_supply_installation_review", lhs, rhs, version=version,
            approval_sha256=sha256_hex(rhs), observation_sha256=sha256_hex(rhs))


def test_selected_artifacts_reference_exact_normal_runtime_image_receipt():
    from guard_sglang.supply_execution import _normal_image_proof

    proof = {"schema": "guard-node-image-proof/1", "root_digest": "sha256:" + "a" * 64}
    relation = {"runtime_image_relation_verified": True, "node_image_proof_sha256": sha256_hex(canonical_json(proof))}
    report = {"summary": True, "kubernetes_image": relation, "node_image_proof": proof}
    assert _normal_image_proof(canonical_json(report) + b"\n") == proof
    report["node_image_proof"] = {**proof, "root_digest": "sha256:" + "b" * 64}
    assert _normal_image_proof(canonical_json(report) + b"\n") is None


@pytest.mark.parametrize("digest_changed", [False, True])
def test_study_stores_two_sealed_releases_and_uses_the_original_approval_values(tmp_path, monkeypatch, digest_changed):
    baseline = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    sides = {}
    allowed = []
    for side, version in RELEASES.items():
        image = "example.invalid/sglang@sha256:" + ("a" if side == "baseline" else "b") * 64
        allowed.append(image)
        env = environment(id="ENV-"+side.upper(), engine={"name": "sglang", "version": version, "image_digest": image},
                          model={"id": MODEL_ID, "revision": MODEL_REVISION},
                          runtime={"gpu_count": 1, "gpu_model": "L4", "tp_size": 1, "pp_size": 1, "dp_size": 1})
        approval = canonical_json({"schema": "guard-sglang-sup04-installation/1", "version": version, "kind": "approved",
            "launch_argv_sha256": "a" * 64, "package_entries": {"b" * 64: "a" * 64}, "mount_entries": {}})
        (tmp_path / f"{side}-env.json").write_bytes(canonical_json(env.to_dict()))
        (tmp_path / f"{side}-approval.json").write_bytes(approval)
        record = package(version)
        record["config"].pop("image_proof_sha256")
        document = canonical_json({"schema": "guard-sglang-sup04-record-set-approval/1",
            "version": version, "image_digest": image, "records": [{
                "package_ref_sha256": record["package_ref_sha256"], "config": record["config"],
                "record_base64": base64.b64encode(record["record_raw"]).decode(),
            }]})
        (tmp_path / f"{side}-records.json").write_bytes(document)
        sides[side] = {"environment": f"{side}-env.json", "approval": f"{side}-approval.json",
                       "approval_sha256": "0" * 64 if digest_changed and side == "candidate" else sha256_hex(approval),
                       "record_set_approval": f"{side}-records.json", "record_set_approval_sha256": sha256_hex(document)}
    base = policy(load_pack(baseline).ref(), values={"SUP-04": {"approved_image_digests": allowed}},
                  scope={"include": ["SUP-04"]})
    (tmp_path / "policy.json").write_bytes(canonical_json(base.to_dict()))
    inputs = tmp_path / "inputs.json"
    inputs.write_bytes(canonical_json({"schema": "guard-sglang-sup04-study/1", "sides": sides, "policy": "policy.json"}))
    staged, store_path, out = (tmp_path / name for name in ("draft", "store", "receipt.json"))
    args = ["prepare-sup04-study", "--baseline-pack", str(baseline), "--inputs", str(inputs),
            "--directory", str(staged), "--store", str(store_path), "--out", str(out)]
    if digest_changed:
        with pytest.raises(ValueError, match="SUP04_APPROVAL_PIN_MISMATCH"):
            main(args)
        assert not staged.exists() and not store_path.exists()
        return
    assert main(args) == 0
    receipt = json.loads(out.read_bytes())
    store = Store.read_only(store_path)
    plan = store.resolve(Ref.model_validate(receipt["plan"]))
    assert {item.check_id for item in plan.items if item.selected} == {"SUP-04"}
    assert [store.resolve(ref).engine.version for ref in plan.inputs.environments] == ["0.5.22", "0.5.23"]
    scoped = store.resolve(plan.inputs.policy)
    assert scoped.values == base.values and scoped.data_origin.value == "EXAMPLE"
    assert scoped.source_document_sha256 == sha256_hex(canonical_json(receipt["input_approval_refs"]))
    assert not list(store.iter_kind("EVD")) and not receipt["field_execution"]
    configurations = {}
    for side, env_ref in zip(RELEASES, plan.inputs.environments, strict=True):
        selected = store.resolve(env_ref)
        target_file, inventory_file = (tmp_path / f"{side}-{name}.json" for name in ("target", "inventory"))
        target_file.write_bytes(canonical_json({"environment_ref": env_ref.model_dump(mode="json")}))
        inventory_file.write_bytes(canonical_json({"environment_sha256": env_ref.sha256, "version": selected.engine.version}))
        configurations[side] = {"target": target_file.name, "target_sha256": sha256_hex(target_file.read_bytes()),
            "inventory": inventory_file.name, "inventory_sha256": sha256_hex(inventory_file.read_bytes()),
            "record_set_budget": 100, "selected_artifacts": {"config": inventory_file.name,
                "config_sha256": sha256_hex(inventory_file.read_bytes())},
            "node_image_verification": "local-k3s-containerd-v1"}
        sealed = receipt["input_approval_refs"]["approved"][side]["record_set_approval_sha256"]
        assert (store.root / "artifacts" / sealed).read_bytes() == (tmp_path / f"{side}-records.json").read_bytes()
    run_inputs, run_out = (tmp_path / name for name in ("run-inputs.json", "run-out.json"))
    run_inputs.write_bytes(canonical_json({"schema": "guard-sglang-sup04-run/1", "sides": configurations}))
    assert main(["prepare-sup04-run", "--study", str(out), "--inputs", str(run_inputs),
                 "--store", str(store_path), "--out", str(run_out)]) == 0
    run_receipt = json.loads(run_out.read_bytes())
    execution = store.resolve(Ref.model_validate(run_receipt["execution_plan"]))
    assert all(
        row["container_config"]["record_set_budget"] == 100 for row in run_receipt["settings"]["sides"].values()
    )
    assert execution.ref() != plan.ref() and execution.inputs.execution_recipe_sha256 == run_receipt["execution_recipe_sha256"]
    assert execution.inputs.environments == plan.inputs.environments and execution.inputs.policy == plan.inputs.policy
    assert not run_receipt["field_execution"] and not list(store.iter_kind("EVD"))
    approved = (tmp_path / "candidate-approval.json").read_bytes()
    assert (store.root / "artifacts" / sha256_hex(approved)).read_bytes() == approved
    observed = {**json.loads(approved), "kind": "observed"}
    packet = {"schema": "guard-sglang-installation-observation/1"}
    raw = canonical_json(packet)
    collection = {
        "schema": "guard-sglang-selected-installation-collection/1",
        "plan": receipt["plan"], "policy": receipt["policy"], "status": "COLLECTED",
        "environment": plan.inputs.environments[1].model_dump(mode="json"),
        "raw_stdout": raw, "raw_stdout_sha256": sha256_hex(raw),
        "candidate": {"comparison": observed, "comparison_sha256": sha256_hex(canonical_json(observed)),
                      "packet": packet, "collection_usable": True},
    }
    provider = get_provider("sglang")
    def assess(target, original=approved):
        return provider.evidence_contract("sglang_owned_study_installation_review", store, plan.ref(),
                                          "candidate", receipt, target, original)

    assert assess(collection)["inventory_matches"]
    assert not assess({**collection, "status": "INCOMPLETE"})["comparison_performed"]
    with pytest.raises(ValueError, match="ORIGINAL_CHANGED"):
        assess(collection, approved + b" ")
    with pytest.raises(ValueError, match="ORIGINAL_COLLECTION_CHANGED"):
        assess({**collection, "raw_stdout": raw + b" "})

    baseline_approval = json.loads((tmp_path / "baseline-approval.json").read_bytes())
    baseline_observed = {**baseline_approval, "kind": "observed"}
    baseline_collection = {**collection, "environment": plan.inputs.environments[0].model_dump(mode="json"),
        "candidate": {**collection["candidate"], "comparison": baseline_observed,
                      "comparison_sha256": sha256_hex(canonical_json(baseline_observed))}}
    writer = Store(store_path)
    pair = {"baseline": baseline_collection, "candidate": collection}
    run = lambda selected: provider.evidence_contract(
        "sglang_owned_publish_supply_archive", writer, plan.ref(), "ATTEMPT-EXAMPLE-SUPPLY", receipt, selected)
    report = run(pair)
    assert run(pair) == report
    outcome = writer.resolve(Ref.model_validate(report["report"]))
    assert not outcome.official and not report["whole_scope_complete"] and not report["new_live_execution"]
    evidence_objects = [writer.resolve(Ref.model_validate(value)) for value in report["evidence"]]
    assert {item.side.value for item in evidence_objects} == {"baseline", "candidate"}
    assert all(item.execution.status.value == "ABORTED" and item.check_id == "SUP-04" for item in evidence_objects)
    assert all(any(asset.sha256 == sha256_hex(raw) for asset in item.artifacts) for item in evidence_objects)
    assert len(report["results"]) == 2

    from guard.executors.base import EvidenceDraft
    from guard.executors.registry import build_executor
    from guard_sglang import supply_execution

    current = store.resolve(plan.inputs.environments[1])
    target = tmp_path / "target.json"
    target.write_bytes(canonical_json({"environment_ref": current.ref().model_dump(mode="json")}))
    inputs_digest = sha256_hex(inputs.read_bytes())
    target_digest = sha256_hex(target.read_bytes())
    wanted = {**collection, "target_sha256": target_digest}
    calls = []

    class Stock:
        def __init__(self, cfg, *, expected_target_sha256):
            assert cfg["node_image_verification"] == "local-k3s-containerd-v1"
            assert expected_target_sha256 == target_digest

        def run(self, check, env, values, adapter, workdir):
            calls.append((check.id, env.engine.version))
            return EvidenceDraft(status="COMPLETED", data_origin="EXAMPLE",
                                 normal_control={"attempted": True, "succeeded": True})

    monkeypatch.setattr(supply_execution, "KubernetesContainerConfigExecutor", Stock)
    monkeypatch.setattr(supply_execution, "collect_supply_inventory", lambda *args: wanted)
    cfg = {"container_config": {"store": str(store_path), "side": "candidate",
            "target": str(target), "target_sha256": target_digest,
            "study": str(out), "study_sha256": sha256_hex(out.read_bytes()),
            "inventory": str(inputs), "inventory_sha256": inputs_digest,
            "node_image_verification": "local-k3s-containerd-v1"}}
    executor = build_executor("container_config", supply_execution.IMPLEMENTATION, cfg, engine="sglang", version="0.5.23")
    check = load_pack(staged).checks["SUP-04"]
    draft = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "normal")
    assert draft.normal_control.succeeded and calls == [("SUP-04", "0.5.23")]
    assert not draft.config["deployment_change_control_verified"]
    wanted = {**wanted, "status": "INCOMPLETE"}
    blocked = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "blocked")
    assert blocked.status.value == "ABORTED" and len(calls) == 1 and len(blocked.artifacts) == 2
    base_target = {"environment_ref": current.ref().model_dump(mode="json"), "lab": True,
                   "kubernetes": {"engine": {"pod_uid": "example-normal"}}}
    copy_target = {**base_target, "lab": True, "kubernetes": {"engine": {"pod_uid": "example-copy"}}}
    target.write_bytes(canonical_json(base_target))
    target_digest = sha256_hex(target.read_bytes())
    copy_path, config_path = tmp_path / "copy.json", tmp_path / "inventory.json"
    copy_path.write_bytes(canonical_json(copy_target))
    config_path.write_bytes(canonical_json({"attempt_sha256": "a" * 64}))
    altered = {**observed, "launch_argv_sha256": "b" * 64}
    copy = {**collection, "target_sha256": sha256_hex(copy_path.read_bytes()),
            "candidate": {**collection["candidate"], "comparison": altered,
                          "comparison_sha256": sha256_hex(canonical_json(altered))}}
    wanted = {**collection, "target_sha256": target_digest}
    selected = cfg["container_config"]
    selected.update(target_sha256=target_digest, inventory=str(config_path), inventory_sha256=sha256_hex(config_path.read_bytes()),
                    changed_copy={"target": str(copy_path), "target_sha256": sha256_hex(copy_path.read_bytes()),
                      "inventory": str(config_path), "inventory_sha256": sha256_hex(config_path.read_bytes()),
                      "expected_changed": "launch"})
    monkeypatch.setattr(supply_execution, "collect_supply_inventory",
                        lambda _store, _plan, _side, doc, _inventory: copy
                        if doc["kubernetes"]["engine"]["pod_uid"] == "example-copy" else wanted)
    executor = build_executor("container_config", supply_execution.IMPLEMENTATION, cfg, engine="sglang", version="0.5.23")
    trial = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "change-detected")
    assert trial.normal_control.succeeded and trial.config["expected_change_detected"] and len(calls) == 2
    changed_receipt = json.loads(next(a.path.read_bytes() for a in trial.artifacts if a.name == "changed-copy-review.json"))
    assert not changed_receipt["copy_inference_attempted"] and not changed_receipt["deployment_enforcement_verified"]
    assert [(item.step, item.attempted) for item in trial.challenges] == [(check.challenge_steps[1], True)]
    assert trial.challenges[0].observations["expected_change_detected"] is True
    selected["changed_copy"]["expected_changed"] = "package_entries/" + "f" * 64
    executor = build_executor("container_config", supply_execution.IMPLEMENTATION, cfg, engine="sglang", version="0.5.23")
    trial = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "unexpected-change")
    assert not trial.config["expected_change_detected"] and not trial.normal_control.attempted and len(calls) == 2
    selected.pop("changed_copy")
    selected["admission"] = {"normal": str(config_path), "changed": str(config_path),
                             "normal_sha256": sha256_hex(config_path.read_bytes()),
                             "changed_sha256": sha256_hex(config_path.read_bytes())}
    executor = build_executor("container_config", supply_execution.IMPLEMENTATION, cfg, engine="sglang", version="0.5.23")
    trial = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "missing-audit")
    assert trial.abort_reason == "SGLANG_SUP04_ADMISSION_UNQUALIFIED" and len(calls) == 2
    assert any(item.name == "installation-stdout.json" for item in trial.artifacts)
    assert len(trial.challenges) == 1 and trial.challenges[0].step == check.challenge_steps[2]
    assert not trial.challenges[0].attempted
    selected.pop("admission")
    selected["consumption"] = {"capture": str(config_path), "capture_sha256": sha256_hex(config_path.read_bytes()),
                               "capture_attempt_sha256": "a" * 64,
                               "approved_sources": str(inputs), "approved_sources_sha256": inputs_digest}
    wanted.update(installation_envelope={"schema": "EXAMPLE"}, launch_configuration_sha256="b" * 64)
    from guard_sglang.native_b import installation_consumption

    def provenance(record, envelope, **kwargs):
        assert envelope == wanted["installation_envelope"]
        assert kwargs["capture_attempt_sha256"] == record["attempt_sha256"]
        assert kwargs["target_sha256"] == target_digest and kwargs["launch_argv_sha256"] == "b" * 64
        return {"whole_scope_complete": False, "selected_python_body_to_installed_file_correspondence_complete": True}

    monkeypatch.setattr(installation_consumption, "correlate_installation_consumption", provenance)
    executor = build_executor("container_config", supply_execution.IMPLEMENTATION, cfg, engine="sglang", version="0.5.23")
    trial = executor.run(check, current, scoped.values["SUP-04"], None, tmp_path / "source-consumption")
    assert any(item.name == "installed-source-consumption.json" for item in trial.artifacts)

    executed = []

    def normal_candidate(self, definition, env, values, adapter, workdir):
        executed.append((definition.id, env.engine.version))
        return EvidenceDraft(status="ABORTED", data_origin="EXAMPLE", normal_control={"attempted": False},
                             abort_reason="EXAMPLE_UNQUALIFIED_SOURCE")

    monkeypatch.setattr(supply_execution.SupplyExecution, "run", normal_candidate)
    bound_report = provider.evidence_contract("sglang_owned_execute_prepared_supply", store_path, run_receipt)
    assert set(executed) == {("SUP-04", "0.5.22"), ("SUP-04", "0.5.23")}
    assert len(bound_report["evidence"]) == len(bound_report["results"]) == 2
    assert bound_report["plan"] == run_receipt["execution_plan"]

"""Session confirmation -> Guard EXAMPLE execution -> original proof -> release refusal."""
from datetime import UTC, datetime, timedelta
import json
from uuid import uuid4

import pytest
from byul_platform.config import REPO_ROOT
from byul_platform.sources.check_update_evidence import (
    CHECKS, Unbound, check_registered_documents, check_window, resolve, source_inputs,
)
from byul_platform.sources.deployment_report import check_run_inputs, check_run_registration, check_verdicts
from byul_platform.sources.registered_update_inputs import RegisteredUpdateInputs
from byul_platform.sources.update import ReportDirUpdateSource
from byul_platform.update_execution_models import UpdateRunRequest
from guard.application import execute_update
from guard.collectors.file import load_environment, load_policy
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan
from guard.core.select import select
from guard.models import load_pack
from guard.store import Store
from guard.store.packs import put_pack
from test_auth import make
from test_bundle_export import _inputs
from test_policy_write_roles import session_headers


def confirm(client, pack):
    headers, _ = session_headers(client, "approver")
    env, policy = _inputs()
    now = datetime.now(UTC)
    env["target"]["model"].update(tokenizer_revision="test-tokenizer", components=[])
    env["target"]["engine"].update(frontend="engine-server")
    env["target"]["runtime"].update(tp_size=1, pp_size=1, dp_size=1)
    saved = client.post("/api/environments", headers=headers, json=env)
    assert saved.status_code == 201, saved.text
    policy["environment_ref"]["sha256"] = saved.json()["saved"]["meta"]["sha256"]
    policy["status"] = "DRAFT"
    policy.pop("approval")
    policy["validity"] = {"valid_from": (now - timedelta(hours=1)).isoformat(),
                          "valid_until": (now + timedelta(hours=1)).isoformat()}
    policy["verification"].update(pack=dict(id=pack.ref().id, revision=pack.ref().revision),
                                  values={"REQ-01": {"allowed_callers": ["gateway-sa"]}},
                                  scope=dict(include=["REQ-01"], exclude=[]))
    draft = client.post("/api/policies", headers=headers, json=policy)
    assert draft.status_code == 201, draft.text
    headers, actor = session_headers(client, "admin")
    path = f"/api/policies/{policy['policy_id']}"
    saved = client.post(path + "/confirm", headers=headers, json=dict(revision=1, allow_unverified_update=True))
    assert saved.status_code == 201, saved.text
    assert saved.json()["saved"]["document"]["approval"]["approved_by"] == actor
    return headers, path, client.app.state.byul.policies.get(policy["policy_id"], 2)


@pytest.mark.parametrize("scenario,verdict", [("pass", "PASS"), ("direct_200", "FAIL")])
@pytest.mark.parametrize("mode", ["audit", "update"])
def test_confirmed_source_reaches_real_guard_and_exact_archive(tmp_path, scenario, verdict, mode):
    with make(tmp_path, deployment_required_checks=("REQ-01",)) as client:
        state = client.app.state.byul
        pack_path = REPO_ROOT / "update/packs/PACK-BASELINE"
        pack = load_pack(pack_path)
        headers, path, approved = confirm(client, pack)
        registered = RegisteredUpdateInputs(state.settings, state.contracts, state.environments, state.policies)
        request = UpdateRunRequest(policy=dict(id=approved.doc_id, revision=2),
                                   environment=dict(id="bundle-test-env", revision=1))
        if mode == "update":
            baseline = state.environments.get("bundle-test-env", 1).document
            baseline["environment_id"] = "older-environment"
            baseline["target"]["engine"]["version"] = "0.30.0"
            saved = client.post("/api/environments", headers=headers, json=baseline)
            assert saved.status_code == 201, saved.text
            request = UpdateRunRequest(policy=request.policy, mode="update", policy_binding="candidate",
                                       baseline=dict(id="older-environment", revision=1), candidate=request.environment)
        run_id = "RUN-" + uuid4().hex
        root = state.update.generated.dir.parent
        inputs = root / run_id / "inputs"
        _, refs, _ = registered.write(request, inputs)
        paths = ["environment.json"] if mode == "audit" else ["baseline.json", "candidate.json"]
        envs = [load_environment(inputs / name) for name in paths]
        env = envs[-1]
        pol = load_policy(inputs / "policy.json", pack)
        assert pol.source_document_sha256 == approved.sha256
        store = Store(root / "objects")
        dest = state.update.generated.dir / run_id
        # Exercise the paired coordinator itself. Only the route executor is synthetic.
        judged_at = datetime.now(UTC)
        if mode == "update":
            cfg = {"executors": {"direct_route": "fake"}, "adapter": {"name": "fake"},
                   "fake": {"scenario": scenario}, "update": {"mode": "external"}}
            report, _ = execute_update(store, pack, envs, pol, cfg, dest, judged_at)
            plan = store.resolve(next(ref for ref in report.refs if ref.kind == "PLAN"))
            assert (dest / "attempt.txt").read_text().strip() == report.execution_attempt_id
        else:
            put_pack(store, pack_path)
            store.put(env)
            store.put(pol)
            plan = select(pack, envs, pol)
            store.put(plan)
            run_plan(store, pack, plan, RunConfig(executors={"direct_route": "fake"}, adapter="fake",
                                                 raw={"fake": {"scenario": scenario}}))
            judge_plan(store, pack, plan, as_of=judged_at)
            report = build_report(store, pack, plan, as_of=judged_at)
            store.put(report)
            dest.mkdir(parents=True)
        (dest / "report.json").write_text(json.dumps(report.to_dict()))
        entry, = ReportDirUpdateSource(dest, store.db_path).reports()
        vr = entry.candidate
        record = {"request": request.model_dump(mode="json"), "source_refs": refs}
        check_run_inputs(record, vr, approved)
        record["request"]["policy"]["revision"] += 1
        with pytest.raises(Unbound, match="GUARD_RUN_INPUT_MISMATCH"):
            check_run_inputs(record, vr, approved)
        reference = vr["report_ref"]
        detail = client.get(f"/api/update/results/{reference['id']}", params={
            "revision": reference["revision"], "sha256": reference["sha256"]})
        assert detail.status_code == 200, detail.text
        assert detail.json()["item"]["report_ref"] == reference
        blocked = client.post(path + "/revisions/2/bundle", headers=headers, json={
            "environment_id": "bundle-test-env", "environment_revision": 1,
            "approved_update_report": reference})
        assert blocked.status_code == 409
        assert blocked.json()["code"] == "DEPLOYMENT_POLICY_MISMATCH"  # No platform run receipt.
        assert vr["data_origin"] == "EXAMPLE" and not vr["official"]
        check = next(c for c in CHECKS if c["update"]["id"] == "REQ-01")
        resolved = resolve(state, entry, check, {}, historical=True)
        assert resolved["recorded_verdict"] == verdict
        assert resolved["result"]["evidence"] == resolved["evidence_ref"]
        assert resolved["artifacts"]
        source_env, source_policy, ref = source_inputs(state, entry, env.ref().model_dump(mode="json"),
                                  pol.ref().model_dump(mode="json"), {})
        assert ref["sha256"] == approved.sha256
        pack_ref = pack.ref().model_dump(mode="json")
        check_registered_documents(env.to_dict(), pol.to_dict(), source_env, source_policy, ref, pack_ref)
        altered = env.to_dict()
        altered["facts"]["gateway"]["value"] = False
        with pytest.raises(Unbound, match="SOURCE_ENVIRONMENT_FACTS_MISMATCH"):
            check_registered_documents(altered, pol.to_dict(), source_env, source_policy, ref, pack_ref)
        if verdict == "PASS":
            check_verdicts(vr, ["REQ-01"])
            unmatched = build_report(store, pack, plan, as_of=judged_at + timedelta(seconds=1))
            from byul_platform.sources.update import rpt_to_verification_result
            with pytest.raises(Unbound, match="REQUIRED_CHECK_NOT_PASSED"):
                check_verdicts(rpt_to_verification_result(unmatched.to_dict()), ["REQ-01"])
            with pytest.raises(Unbound, match="REQUIRED_CHECK_MISSING"):
                check_verdicts(vr, ["OBS-01"])
        else:
            with pytest.raises(Unbound, match="UPDATE_VERIFICATION_FAIL"):
                check_verdicts(vr, ["REQ-01"])
            unmatched = build_report(store, pack, plan, as_of=judged_at + timedelta(seconds=1))
            from byul_platform.sources.update import rpt_to_verification_result
            with pytest.raises(Unbound, match="REQUIRED_CHECK_NOT_PASSED"):
                check_verdicts(rpt_to_verification_result(unmatched.to_dict()), ["REQ-01"])
        with pytest.raises(Unbound, match="REPORT_NOT_OFFICIAL_MEASUREMENT"):
            resolve(state, entry, check, {})
        if mode == "update":
            for file, code in (("baseline.json", "BASELINE_ENVIRONMENT_MISMATCH"),
                               ("source-baseline.json", "REGISTERED_INPUT_CHANGED")):
                path = inputs / file
                raw = path.read_bytes()
                path.write_text(json.dumps(dict(json.loads(raw), data_origin="DECLARED")))
                with pytest.raises(Unbound, match=code):
                    source_inputs(state, entry, env.ref().model_dump(mode="json"), pol.ref().model_dump(mode="json"), {})
                path.write_bytes(raw)
            # A second registered environment with the same Guard-visible values
            # but different placement must not substitute for the baseline.
            other = state.environments.get("older-environment", 1).document
            other["environment_id"] = "alternate-environment"
            other["deployment"]["namespace"] = "other-placement"
            saved = client.post("/api/environments", headers=headers, json=other)
            assert saved.status_code == 201, saved.text
            alternate = state.environments.get("alternate-environment", 1)
            provenance_path = inputs / "provenance.json"
            before = json.loads(provenance_path.read_bytes())
            altered = dict(before, source_refs=dict(before["source_refs"], baseline=dict(
                id=alternate.doc_id, revision=alternate.revision, sha256=alternate.sha256)))
            source_path = inputs / "source-baseline.json"
            previous = source_path.read_bytes()
            source_path.write_text(json.dumps(alternate.document))
            provenance_path.write_text(json.dumps(altered))
            with pytest.raises(Unbound, match="BASELINE_SOURCE_MISMATCH"):
                source_inputs(state, entry, env.ref().model_dump(mode="json"), pol.ref().model_dump(mode="json"), {})
            provenance_path.write_text(json.dumps(before))
            source_path.write_bytes(previous)
        (inputs / "source-policy.json").write_text("{}")
        with pytest.raises(Unbound, match="REGISTERED_INPUT_CHANGED"):
            source_inputs(state, entry, env.ref().model_dump(mode="json"), pol.ref().model_dump(mode="json"), {})


def test_policy_expiry_and_replacement_generation_block_old_execution():
    now = datetime.now(UTC)
    start, end = now - timedelta(minutes=2), now - timedelta(minutes=1)
    validity = dict(valid_from=start.isoformat(), valid_until=(now + timedelta(minutes=1)).isoformat())
    instance = dict(scope_started_at=start.isoformat(), observed_at=end.isoformat())
    check_window(dict(validity=validity), dict(instance=instance), start, end, now)
    with pytest.raises(Unbound, match="POLICY_EXPIRED_OR_TIME_UNBOUND"):
        check_window(dict(validity=validity), dict(instance=instance), start, end, now + timedelta(minutes=1))
    with pytest.raises(Unbound, match="EXECUTION_OUTSIDE_CURRENT_GENERATION"):
        check_window(dict(validity=validity), dict(instance=dict(instance, scope_started_at=end.isoformat())), start, end, now)


def test_candidate_policy_preparation_and_missing_evidence_block_real_cli(tmp_path, monkeypatch):
    """The real external comparison has no local target inventory; never invent a run."""
    import os
    import sys
    from pathlib import Path
    from test_update_execution import settled

    monkeypatch.setenv("PYTHONPATH", str(REPO_ROOT / "update/src") + os.pathsep + os.environ.get("PYTHONPATH", ""))
    config = tmp_path / "guard.toml"
    config.write_text((REPO_ROOT / "update/examples/update-external.toml").read_text())
    with make(tmp_path, deployment_required_checks=("REQ-01",), update_config_file=config,
              update_python=Path(sys.executable), bundle_runtime_python=Path(sys.executable)) as client:
        state = client.app.state.byul
        headers, path, policy = confirm(client, load_pack(REPO_ROOT / "update/packs/PACK-BASELINE"))
        baseline = state.environments.get("bundle-test-env", 1).document
        baseline["environment_id"] = "older-environment"
        baseline["target"]["engine"]["version"] = "0.30.0"
        result = client.post("/api/environments", headers=headers, json=baseline)
        assert result.status_code == 201, result.text
        selection = dict(mode="update", baseline=dict(id="older-environment", revision=1),
                         candidate=dict(id="bundle-test-env", revision=1), policy=dict(id=policy.doc_id, revision=2))
        assert client.post("/api/update/runs/prepare", headers=headers, json=selection).status_code == 422
        selection["policy_binding"] = "candidate"
        prepared = client.post("/api/update/runs/prepare", headers=headers, json=selection)
        assert prepared.status_code == 202, prepared.text
        run = settled(client, prepared.json()["id"])
        assert run["status"] == "blocked", run
        assert not run["preparation"]["guidance"]["engine_started"] and not run["report_refs"]
        assert client.post(f"/api/update/runs/{run['id']}/execute", headers=headers).status_code == 409
        denied = client.post(path + "/revisions/2/bundle", headers=headers, json=dict(
            environment_id="bundle-test-env", environment_revision=1, bundle_id="no-guard-run"))
        assert denied.status_code == 409 and denied.json()["code"] == "DEPLOYMENT_REPORT_REQUIRED"
        folder = state.update.generated.dir.parent / run["id"] / "inputs"
        provenance = json.loads((folder / "provenance.json").read_bytes())
        assert provenance["policy_binding"] == "candidate"
        assert provenance["import"]["environment_ref"] == policy.document["environment_ref"]
        assert load_environment(folder / "candidate.json").ref().model_dump(mode="json") == provenance["import"]["guard_environment_ref"]
        assert load_environment(folder / "baseline.json").ref().model_dump(mode="json") == provenance["baseline_environment_ref"]
        assert load_policy(folder / "policy.json", load_pack(folder / "pack")).source_document_sha256 == policy.sha256
        check_run_inputs(run, {"mode": "update"}, policy)
        with pytest.raises(Unbound, match="GUARD_RUN_MODE_MISMATCH"):
            check_run_inputs(run, {"mode": "audit"}, policy)
        with pytest.raises(Unbound, match="GUARD_RUN_NOT_COMPLETE"):
            check_run_registration(state, folder.parent, run, {"inputs_manifest": [run["pack"]]})
        run["request"]["policy_binding"] = "baseline"
        with pytest.raises(Unbound, match="CANDIDATE_POLICY_BINDING_REQUIRED"):
            check_run_inputs(run, {"mode": "update"}, policy)
        run["request"]["policy_binding"] = "candidate"
        run["source_refs"]["candidate"]["sha256"] = "0" * 64
        with pytest.raises(Unbound, match="GUARD_RUN_INPUT_MISMATCH"):
            check_run_inputs(run, {"mode": "update"}, policy)


def test_candidate_verdict_cannot_inherit_baseline_pass():
    ok = dict(security="PASS", result_ref={"kind": "RES"})
    row = dict(check_id="REQ-01", selected=True, sides={"baseline": ok})
    report = dict(mode="update", checks=[row], summary=dict(by_area={}, by_purpose={}))
    with pytest.raises(Unbound, match="REQUIRED_CHECK_NOT_PASSED"):
        check_verdicts(report, ["REQ-01"])
    row["sides"]["candidate"] = dict(ok, security="FAIL")
    with pytest.raises(Unbound, match="UPDATE_VERIFICATION_FAIL"):
        check_verdicts(report, ["REQ-01"])
    row["sides"]["candidate"] = dict(ok, security_reason_tags=["insufficient"])
    with pytest.raises(Unbound, match="REQUIRED_CHECK_NOT_PASSED"):
        check_verdicts(report, ["REQ-01"])


@pytest.mark.parametrize("check,executor", [("REQ-01", "direct_route"), ("REQ-03", "role_route")])
def test_route_binding_artifact_requires_complete_native_batches(check, executor):
    from byul_platform.sources.check_update_evidence import check_route_artifact
    from guard.runtime.kubernetes_routes import PROFILE

    evidence = dict(check_id=check, execution=dict(executor=dict(name=executor, version="1")))
    artifact = dict(name="kubernetes_route_binding.json", collector=executor + "/1")
    batch = dict(binding_verified_before_after=True, request_ids=["id"])
    payload = dict(profile=PROFILE, cleanup_errors=[], collection_gap=False, requests=[batch],
                   target_sha256="0"*64, probe_source_sha256="a"*64)
    check_route_artifact(artifact, payload, evidence)
    for change in [dict(profile="wrong"), dict(cleanup_errors=["gap"]), dict(collection_gap=True),
                   dict(requests=[]), dict(requests=[dict(batch, binding_verified_before_after=False)])]:
        with pytest.raises(Unbound):
            check_route_artifact(artifact, payload | change, evidence)

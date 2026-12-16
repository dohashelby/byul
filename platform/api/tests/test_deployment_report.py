"""Session confirmation -> Guard EXAMPLE execution -> original proof -> release refusal."""
from datetime import UTC, datetime, timedelta
import json
from uuid import uuid4

import pytest
from byul_platform.config import REPO_ROOT
from byul_platform.sources.check_update_evidence import (
    CHECKS, Unbound, check_registered_documents, check_window, resolve, source_inputs,
)
from byul_platform.sources.deployment_report import check_verdicts
from byul_platform.sources.registered_update_inputs import RegisteredUpdateInputs
from byul_platform.sources.update import ReportDirUpdateSource
from byul_platform.update_execution_models import UpdateRunRequest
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
def test_confirmed_source_reaches_real_guard_and_exact_archive(tmp_path, scenario, verdict):
    with make(tmp_path, deployment_required_checks=("REQ-01",)) as client:
        state = client.app.state.byul
        pack_path = REPO_ROOT / "update/packs/PACK-BASELINE"
        pack = load_pack(pack_path)
        headers, path, approved = confirm(client, pack)
        registered = RegisteredUpdateInputs(state.settings, state.contracts, state.environments, state.policies)
        request = UpdateRunRequest(policy=dict(id=approved.doc_id, revision=2),
                                   environment=dict(id="bundle-test-env", revision=1))
        run_id = "RUN-" + uuid4().hex
        root = state.update.generated.dir.parent
        inputs = root / run_id / "inputs"
        registered.write(request, inputs)
        env = load_environment(inputs / "environment.json")
        pol = load_policy(inputs / "policy.json", pack)
        assert pol.source_document_sha256 == approved.sha256
        store = Store(root / "objects")
        put_pack(store, pack_path)
        store.put(env)
        store.put(pol)
        plan = select(pack, [env], pol)
        store.put(plan)
        # The executor is synthetic. The real judge and report must retain EXAMPLE.
        run_plan(store, pack, plan, RunConfig(executors={"direct_route": "fake"}, adapter="fake",
                                             raw={"fake": {"scenario": scenario}}))
        judged_at = datetime.now(UTC)
        judge_plan(store, pack, plan, as_of=judged_at)
        report = build_report(store, pack, plan, as_of=judged_at)
        store.put(report)
        dest = state.update.generated.dir / run_id
        dest.mkdir(parents=True)
        (dest / "report.json").write_text(json.dumps(report.to_dict()))
        entry, = ReportDirUpdateSource(dest, store.db_path).reports()
        vr = entry.candidate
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

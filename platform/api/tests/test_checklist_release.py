"""Real operation routes and store; no cluster or deployment is contacted."""
from datetime import UTC, datetime
from types import SimpleNamespace
from hashlib import sha256
from dataclasses import replace
import json

import pytest

from byul_platform.operations import OperationStore
from byul_platform.sources import checklist_release as release
from byul_platform.sources.checklist_operation import operation
from test_operations import BASE, auth, ops, request as create_operation


def now():
    return datetime.now(UTC).isoformat()


def sample(bundle_id):
    policy = dict(target_id="target", sha256="a"*64, approval={"state": "verified"}, test_only=False,
                  valid=True, gateway_active=True, loaded=True, loaded_at=now())
    files = [dict(role="gateway_policy", applied=True, sha256=policy["sha256"])]
    return dict(state="current", status=dict(policy=policy, policy_bundle=dict(bundle_id=bundle_id, sha256="b"*64, files=files),
                observation_session_id="session", target=dict(instance=dict(current=dict(instance_id="i")))),
                since=now(), checked_at=now())


@pytest.fixture
def observed(ops, request):
    rollback = getattr(request, "param", False)
    item = create_operation(ops).json()
    path = BASE + "/" + item["id"]
    agent = auth("agent-01")
    claim = ops.post(path + "/claim", headers=agent, json={}).json()
    before = dict(bundle_id="old", approval="verified")
    body = dict(lease_id=claim["lease_id"], state="running", code="OK", started_at=now(), before=before)
    snap = sample("old" if rollback else "previous")
    digest = release._binding(snap["status"])
    if not rollback:
        assert digest == "54a83379a96b03df3b19006d2b6f7458386dcecb2a82df598cd1eb7e1c915736"
    assert ops.post(path+"/result", headers=agent, json={**body, "release_binding_sha256": digest}).status_code == 422
    assert ops.post(path+"/result", headers=agent, json=body).status_code == 200
    steps = [dict(stage="validation", state="passed")]
    if rollback:
        steps.append(dict(stage="rollback", state="passed"))
    steps.extend(dict(stage=s, state="unknown" if rollback else "passed") for s in ("link","restart","status"))
    body.update(state="rolled_back" if rollback else "succeeded", code="ROLLED_BACK" if rollback else "OK",
                release_binding_sha256=digest, after=before if rollback else dict(bundle_id="previous", approval="verified"),
                evidence_sha256=["b"*64], steps=steps, finished_at=now())
    response = ops.post(path+"/result", headers=agent, json=body)
    assert response.status_code == 200, response.text
    state = ops.app.state.byul
    release.load(state, snap)
    snap["checked_at"] = now()
    return state, snap


@pytest.mark.parametrize("observed", [True,False], indirect=True)
def test_switch_and_restore(observed):
    state, snap = observed
    op = operation("LIF-15", snap)
    assert op["state"] == "monitoring" and op["observed_at"]
    assert operation("SUP-14", snap)["state"] == "unknown"
    assert "server-01" not in str(op)
    snap["status"]["observation_session_id"] = "new"
    assert operation("LIF-15", snap)["state"] == "mismatch"


@pytest.mark.parametrize("field", ["test_only","valid","digest","instance","steps","clock","lab","agent","expired","dry","file"])
def test_missing_or_changed(observed, field):
    state, snap = observed
    op = snap["release"]["operation"]
    result = op["result"]
    if field == "file":
        snap["status"]["policy_bundle"]["files"][0]["sha256"] = "c"*64
    if field == "test_only":
        snap["status"]["policy"]["test_only"] = True
    if field == "valid":
        snap["status"]["policy"]["valid"] = False
    if field == "digest":
        del result["release_binding_sha256"]
    if field == "instance":
        snap["status"]["target"]["instance"]["current"]["instance_id"] = "new"
    if field == "steps":
        result["steps"].pop()
    if field == "clock":
        snap["checked_at"] = op["created_at"]
    if field == "expired":
        snap["status"]["policy_bundle"]["valid_until"] = op["created_at"]
    if field in ("lab", "agent", "dry"):
        if field=="lab":
            op["lab_self_approval"] = True
        elif field=="agent":
            op["claimed_by"] = "agent-02"
        else:
            result["dry_run"] = True
        OperationStore(state.policies.dir.parent).append({"operation":op})
        release.load(state,snap)
    assert operation("LIF-15",snap)["state"] in {"unknown","issue","expired","mismatch"}


def test_required_receipt_and_separate_approver(observed, monkeypatch):
    state, snap = observed
    op = snap["release"]["operation"]
    payload = op["payload"]
    payload.update(policy_id="p",policy_revision=1,archive_sha256="c"*64,bundle_sha256="b"*64)
    op["result"]["evidence_sha256"] = ["c"*64,"b"*64]
    report = dict(kind="RPT",id="verified",revision=2,sha256="e"*64)
    required = ["REQ-03"]
    op.update(kind="bundle.apply",approval_required=True,approvals=[dict(role="approver",token_id="different",
              self_approval=False,at=op["created_at"])],deployment_profile=required,approved_update_report=report)
    bundle = snap["status"]["policy_bundle"]
    doc = {"approval":{"approved_by":"approver"},"policy_version":"1"}
    ref = dict(policy_id="p",policy_version="1",sha256=release.canonical_sha256(doc))
    bundle.update(policy_ref=ref,update_verification=dict(state="report_found",report_ref=report))
    policy = SimpleNamespace(doc_id="p",revision=1,sha256=ref["sha256"],author_id="writer",
                             document=doc)
    monkeypatch.setattr(state,"settings",replace(state.settings,deployment_required_checks=tuple(required),login_enabled=True))
    monkeypatch.setattr(state.policies,"get",lambda *a:policy)
    # The report resolver itself is covered by test_deployment_report. Isolate its successful return here.
    candidate = dict(report_ref=report,byul_policy_ref=ref,official=True,data_origin="MEASURED",
                     mode="audit",summary={"by_area":{},"by_purpose":{}},
                     checks=[dict(check_id="REQ-03",selected=True,
                                  sides={"single":dict(security="PASS",result_ref={"id":"result"})})])
    monkeypatch.setattr(state.update,"snapshot",lambda:([SimpleNamespace(candidate=candidate)],None))
    control = dict(attempted=True, succeeded=True)
    def historical(*args, historical, cache):
        assert historical is True
        return dict(recorded_verdict="PASS", report_ref=report,
                    result=dict(verification_level="MEASURED", verdicts=dict(security="PASS")),
                    evidence=dict(data_origin="MEASURED", execution=dict(status="COMPLETED"),
                                  observations={"route": {"collected": True}}, normal_control=control))
    monkeypatch.setattr(release,"resolve",historical)
    store=OperationStore(state.policies.dir.parent)
    store.append({"operation":op})
    release.load(state,snap)
    assert operation("SUP-14",snap)["state"] == "unknown"
    approval=dict(bundle_id="previous",approved_by="approver",approved_at=op["created_at"],policy_sha256=policy.sha256,
                  report_ref=report,required_checks=required)
    receipt=dict(requested_by_role="approver",bundle_id="previous",bundle_sha256=bundle["sha256"],
                 deployment_approval={**approval,"identity_sha256":"f"*64},policy_sha256=policy.sha256,policy={"id":"p","revision":1})
    path=state.policies.dir.parent/"bundle_exports"/("approval-"+sha256(b"previous").hexdigest()+".json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(receipt))
    release.load(state,snap)
    assert operation("SUP-14",snap)["state"] == "unknown"
    op["release_approval_sha256"] = release.canonical_sha256(receipt)
    store.append({"operation":op})
    release.load(state,snap)
    assert operation("SUP-14",snap)["state"] == "monitoring"
    control["succeeded"] = False
    release.load(state, snap)
    assert operation("SUP-14", snap)["state"] == "unknown"
    control["succeeded"] = True
    release.load(state, snap)
    snap["release"]["operation"]["approvals"][0]["self_approval"]=True
    assert operation("SUP-14",snap)["state"] == "issue"
    receipt["bundle_sha256"]="e"*64
    path.write_text(json.dumps(receipt))
    release.load(state,snap)
    assert operation("SUP-14",snap)["state"] == "mismatch"


def test_receipt_sealed_only_after_archive_check(ops, monkeypatch):
    import base64
    from fastapi import Response
    from byul_platform.routes import bundle_export, operations

    state = ops.app.state.byul
    required = ("REQ-03",)
    monkeypatch.setattr(state, "settings", replace(state.settings, login_enabled=True, deployment_required_checks=required))
    report = dict(kind="RPT", id="RPT-test", revision=1, sha256="e"*64)
    metadata = dict(bundle_id="previous", bundle_sha256="b"*64, approved_update_report=report)
    encoded = base64.urlsafe_b64encode(json.dumps(metadata).encode()).decode()
    monkeypatch.setattr(operations, "build_bundle_archive", lambda *args, **kwargs: Response(
        b"approved archive", headers={"X-Byul-Bundle-Metadata": encoded}))
    document = dict(approval=dict(approved_by="reviewer"))
    policy = SimpleNamespace(doc_id="p", revision=1, document=document, sha256=release.canonical_sha256(document))
    monkeypatch.setattr(state.policies, "get", lambda *args: policy)
    before = dict(run="previous-run", session="previous-session")
    monkeypatch.setattr(bundle_export, "check_deployment", lambda *args: ({}, before))
    approval = dict(bundle_id="previous", policy_sha256=policy.sha256, approved_by="reviewer",
                    report_ref=report, required_checks=list(required), identity_sha256=release.canonical_sha256(before))
    receipt = dict(requested_by_role="approver", policy=dict(id="p", revision=1),
                   bundle_sha256="b"*64, deployment_approval=approval)
    root = state.policies.dir.parent
    path = root / "bundle_exports" / ("approval-" + sha256(b"previous").hexdigest() + ".json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(receipt))
    item = create_operation(ops, kind="bundle.apply", policy_id="p", policy_revision=1,
                            environment_id="env", environment_revision=1).json()
    url = BASE + "/" + item["id"]
    assert ops.post(url+"/approve", json={}, headers=auth("approver-01")).status_code == 200
    agent = auth("agent-01")
    assert ops.post(url+"/claim", json={}, headers=agent).status_code == 200
    before["session"] = "replaced"
    assert ops.get(url+"/bundle", headers=agent).status_code == 409
    before["session"] = "previous-session"
    store = OperationStore(root)
    archive = store.root / (item["id"] + ".tar.gz")
    archive.write_bytes(b"not approved")
    assert ops.get(url+"/bundle", headers=agent).status_code == 409
    with store.transaction() as (records, _):
        assert "release_approval_sha256" not in records[item["id"]]
    archive.write_bytes(b"approved archive")
    assert ops.get(url+"/bundle", headers=agent).content == b"approved archive"
    with store.transaction() as (records, _):
        assert records[item["id"]]["release_approval_sha256"] == release.canonical_sha256(receipt)

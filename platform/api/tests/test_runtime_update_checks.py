"""Real Guard select/run/judge/report + exact SQLite/artifact replay; HTTP boundary only is synthetic."""
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from byul_platform.accounts import AccountStore
from byul_platform.config import REPO_ROOT, Settings
from byul_platform.main import create_app
from byul_platform.sources import check_update_evidence as product
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.runtime import RuntimeClient, RuntimeNotFound, EventBatch
from byul_platform.sources.update import ReportDirUpdateSource
from guard.models import load_pack
from guard.core.report import build_report
from guard.core.select import select
from guard.core.run import RunConfig, run_plan
from guard.core.judge import judge_plan
from guard.models import Environment, Policy, new_id
from guard.store import Store
T0=datetime(2026,10,19,tzinfo=UTC)
def pipeline(folder,include,pack,scenario="pass"):
    env=Environment(id=new_id('ENV'),created_at=T0,data_origin='EXAMPLE',engine=dict(name='test-engine',version='1'),facts={'gateway':dict(value=True,origin='EXAMPLE',source='local-test')}).seal()
    pol=Policy(id=new_id('POL'),created_at=T0,data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-01':{'allowed_callers':['allowed']}},scope=dict(include=include,exclude=[])).seal()
    store=Store(folder/'.guard');store.put(env);store.put(pol)
    plan=select(pack,[env],pol);store.put(plan)
    run_plan(store,pack,plan,RunConfig(executors={'direct_route':'fake'},adapter='fake',raw={'fake':{'scenario':scenario}}))
    judge_plan(store,pack,plan,as_of=T0)
    return store,pack,plan

CHECK = next(c for c in CHECKS if c['update']['id']=='REQ-01')

def build_archive(tmp_path,scenario="pass"):
    tmp_path.mkdir(parents=True,exist_ok=True)
    # Existing Guard fake executor is explicitly EXAMPLE. Do not relabel it MEASURED.
    pack = load_pack(REPO_ROOT/'update/packs/PACK-BASELINE')
    store, pack, plan = pipeline(tmp_path/'guard-run', include=['REQ-01'], pack=pack,scenario=scenario)
    from guard.store.packs import put_pack
    put_pack(store, REPO_ROOT/'update/packs/PACK-BASELINE')
    report = build_report(store, pack, plan, as_of=T0)
    store.put(report)
    reports=tmp_path/'reports';reports.mkdir()
    path=reports/'report.json';path.write_text(json.dumps(report.to_dict()))
    entry, = ReportDirUpdateSource(reports,store.db_path).reports()
    return entry,store

@pytest.fixture
def archive(tmp_path):
    return build_archive(tmp_path)

@pytest.fixture
def api(tmp_path, archive):
    entry,store=archive
    app=create_app(Settings(platform_data_dir=tmp_path/'data',login_enabled=True,web_dist=tmp_path/'no-web'))
    with TestClient(app) as client:
        state=app.state.byul;state.update.snapshot=lambda:([entry],dict(name='update',mode='live',detail=None))
        saved_events=state.runtime.events;calls=[]
        raw=dict(run_id='preserved-run',observation_session_id='preserved-session',policy_bundle=dict(update_verification=dict(state='report_found',report_ref=entry.candidate['report_ref'])))
        def transport(request):
            calls.append(request.url.path)
            return httpx.Response(200,json=raw if request.url.path=='/api/status' else {})
        runtime_client=RuntimeClient('http://existing-runtime',None,transport=httpx.MockTransport(transport))
        state.runtime=SimpleNamespace(mode='live',detail='fixed-source',client=runtime_client,events=saved_events)
        account=AccountStore(tmp_path/'data/accounts/accounts.json');password=account.create('test-exporter','evidence_exporter')
        assert client.post('/api/auth/login',json=dict(username='test-exporter',password=password)).status_code==200
        yield client,entry,store,raw,calls
        runtime_client.close()


def row(document):return next(r for r in document['items'] if r['framework_id']==CHECK['framework_id'])['update_execution']
def url(entry):
    ref=entry.candidate['report_ref']
    return '/api/runtime/checks/'+CHECK['framework_id']+'/update-evidence',dict(report_id=ref['id'],revision=ref['revision'],sha256=ref['sha256'])


def test_real_guard_archive_resolves_exact_evd_and_result(api):
    client,entry,store,_,_=api
    resolved=product.resolve(client.app.state.byul,entry,CHECK,{},historical=True)
    assert resolved['result']['evidence']==resolved['evidence_ref']
    assert resolved['evidence']['content_sha256']==resolved['evidence_ref']['sha256']
    assert resolved['report']['content_sha256']==entry.candidate['report_ref']['sha256']
    assert resolved['evidence']['data_origin']=='EXAMPLE'


def test_archived_nonmeasurement_is_visible_but_never_current_pass(api):
    client,entry,store,_,calls=api
    response=client.get('/api/runtime/checks');assert response.status_code==200,response.text
    linked=row(response.json());assert linked['state']=='blocked' and linked['basis']=='historical'
    assert linked['reason_codes']==['REPORT_NOT_OFFICIAL_MEASUREMENT']
    assert linked['links']['evidence'] and linked['recorded_verdict'] is not None
    assert calls.count('/api/status')==1 and calls.count('/api/target')==1
    link,params=url(entry);response=client.get(link,params=params)
    assert response.status_code==200,response.text
    assert response.json()['binding_state']=='blocked'
    assert response.json()['evidence']['data_origin']=='EXAMPLE'


def test_click_rechecks_report_file_and_current_approval(api):
    client,entry,store,raw,_=api
    link,params=url(entry);assert client.get(link,params=params).status_code==200
    raw['policy_bundle']['update_verification']['report_ref']={**entry.candidate['report_ref'],'revision':999}
    assert client.get(link,params=params).status_code==409
    raw['policy_bundle']['update_verification']['report_ref']=entry.candidate['report_ref']
    Path(entry.path).write_text('{}')
    assert client.get(link,params=params).status_code==409


def test_tampered_object_never_produces_evidence_link(api):
    import sqlite3
    client,entry,store,_,_=api
    ref=entry.candidate['checks'][0]['sides'].get('single',{}).get('result_ref')
    # Find selected exact RES instead of relying on report sort order.
    ref=next(r['sides']['single']['result_ref'] for r in entry.candidate['checks'] if r['check_id']=='REQ-01')
    with sqlite3.connect(store.db_path) as conn:
        # Deliberate isolated-fixture corruption; production append-only protection is unchanged.
        conn.execute('DROP TRIGGER objects_no_update')
        conn.execute('UPDATE objects SET body=? WHERE id=?',('{}',ref['id']))
    linked=row(client.get('/api/runtime/checks').json());assert linked['state']=='blocked'
    assert linked['links']['evidence'] is None


def test_viewer_cannot_read_refs_or_evidence(api):
    client,entry,_,_,_=api
    # Replace session using the real account/login path.
    account=client.app.state.auth.accounts
    password=account.create('test-viewer','viewer')
    assert client.post('/api/auth/login',json=dict(username='test-viewer',password=password)).status_code==200
    linked=row(client.get('/api/runtime/checks').json())
    assert linked['report_ref'] is None and linked['result_ref'] is None and linked['evidence_ref'] is None
    assert linked['finished_at'] is None
    from byul_platform.sources.runtime import RuntimeUnauthorized
    state = client.app.state.byul
    def denied(path):
        raise RuntimeUnauthorized("private-token-canary")
    state.runtime.client.get = denied
    response = client.get('/api/runtime/checks')
    assert response.status_code == 200 and 'private-token-canary' not in response.text
    items = response.json()['items']
    assert len(items) == 37 and all(item['operation']['state'] == 'restricted' for item in items)
    assert all(item['update_execution']['basis'] is None for item in items)
    assert linked['links']=={'report':None,'evidence':None}
    link,params=url(entry);assert client.get(link,params=params).status_code==403


def test_old_gateway_without_target_does_not_break_checklist(api):
    client,entry,_,_,_=api
    client.app.state.byul.runtime.client.get=lambda _: (_ for _ in ()).throw(RuntimeNotFound('old-gateway'))
    response=client.get('/api/runtime/checks');assert response.status_code==200
    assert len(response.json()['items'])==37
    assert row(response.json())['state']=='blocked'


def test_supporting_evidence_exporter_only_details(api):
    client,entry,_,_,_=api;calls=[]
    def support(*,include_route_details=False):
        calls.append(include_route_details);return [dict(kind='availability',check_id='REQ-02',source='route_rejections',state='unavailable')]
    client.app.state.byul.runtime.checklist_evidence=support
    assert client.get('/api/runtime/checks').json()['supporting_evidence'][0]['state']=='unavailable'
    assert calls==[True]


def test_missing_or_malformed_exact_ref_is_rejected(api):
    client,entry,_,_,_=api;link,params=url(entry)
    assert client.get(link).status_code==422
    assert client.get(link,params={**params,'sha256':'bad'}).status_code==422
    assert client.get(link,params={**params,'report_id':'../../elsewhere'}).status_code==422
    assert client.get(link,params=[*params.items(),('revision',params['revision'])]).status_code==400


def test_artifact_canonical_address_size_hash_symlink_guards(tmp_path):
    import hashlib
    folder=tmp_path/'artifacts';folder.mkdir();raw=b'original';sha=hashlib.sha256(raw).hexdigest();(folder/sha).write_bytes(raw)
    a=dict(path='artifacts/'+sha,sha256=sha,bytes=len(raw))
    assert product.artifact_bytes(tmp_path,a)==raw
    for change in (dict(path='../outside'),dict(bytes=len(raw)+1),dict(sha256='bad'),dict(bytes=product.MAX_ARTIFACT+1)):
        with pytest.raises(product.Unbound):product.artifact_bytes(tmp_path,{**a,**change})
    (folder/sha).unlink();(folder/sha).symlink_to(__file__)
    with pytest.raises(product.Unbound):product.artifact_bytes(tmp_path,a)


def test_actual_guard_failure_is_preserved_without_a_current_pass(api,tmp_path):
    client,_,_,raw,_=api
    entry,_=build_archive(tmp_path/'failure-run','direct_200')
    state=client.app.state.byul;state.update.snapshot=lambda:([entry],{})
    raw['policy_bundle']['update_verification']['report_ref']=entry.candidate['report_ref']
    linked=row(client.get('/api/runtime/checks').json())
    assert linked['state']=='blocked' and linked['recorded_verdict']=='FAIL'
    assert 'RECORDED_FAIL' in linked['reason_codes']
    link,params=url(entry);response=client.get(link,params=params)
    assert response.status_code==200 and response.json()['recorded_verdict']=='FAIL'


def test_retired_and_wrong_check_mapping_never_bind(api):
    client,entry,_,_,_=api
    document=client.get('/api/runtime/checks').json()
    assert all(r['update_execution']['state']=='retired' for r in document['items'] if r['update']['retired'])
    wrong={**CHECK,'framework_id':'CHK-PLT-007'}
    with pytest.raises(product.Unbound,match='CHECK_MAPPING_MISMATCH'):
        product.resolve(client.app.state.byul,entry,wrong,{},historical=True)


def test_malformed_old_gateway_and_report_metadata_stay_nonfatal(api):
    client,entry,_,_,_=api;state=client.app.state.byul
    for malformed in ([], {'policy_bundle': []}, {'policy_bundle': {'update_verification': []}}):
        state.runtime.client.get=lambda _, value=malformed: value
        response=client.get('/api/runtime/checks');assert response.status_code==200 and len(response.json()['items'])==37
    state.update.snapshot=lambda:([replace(entry,candidate={'checks':None})],{})
    assert client.get('/api/runtime/checks').status_code==200


def test_report_json_is_read_once_for_37_rows(api,monkeypatch):
    client,entry,_,_,_=api;read=Path.read_bytes;calls=[]
    def counted(path):
        if str(path)==entry.path:calls.append(str(path))
        return read(path)
    monkeypatch.setattr(Path,'read_bytes',counted)
    assert client.get('/api/runtime/checks').status_code==200
    assert len(calls)==1


def test_actual_artifact_download_and_replacement_are_revalidated(api):
    client,entry,store,_,_=api;link,params=url(entry)
    archived=client.get(link,params=params).json()
    artifact,=archived['artifacts']
    response=client.get(link,params={**params,'artifact_sha256':artifact['sha256']})
    assert response.status_code==200 and response.content==(store.root/artifact['path']).read_bytes()
    assert response.headers['cache-control']=='no-store'
    assert client.get(link,params={**params,'artifact_sha256':'0'*64}).status_code==409
    # Replacing bytes after the list/detail click must fail a subsequent click.
    (store.root/artifact['path']).write_bytes(b'changed artifact')
    assert client.get(link,params=params).status_code==409
    assert client.get(link,params={**params,'artifact_sha256':artifact['sha256']}).status_code==409


def test_supporting_evidence_viewer_gets_no_route_details(api):
    client,_,_,_,_=api;flags=[]
    account=client.app.state.auth.accounts;password=account.create('route-viewer','viewer')
    assert client.post('/api/auth/login',json=dict(username='route-viewer',password=password)).status_code==200
    client.app.state.byul.runtime.checklist_evidence=lambda *,include_route_details=False: flags.append(include_route_details) or []
    assert client.get('/api/runtime/checks').status_code==200
    assert flags==[False]


@pytest.mark.parametrize("case,reason", [
    ("null", "CURRENT_VERIFICATION_MISSING"),
    ("optional", "CURRENT_REPORT_UNVERIFIED_ALLOWED"),
    ("other", "CURRENT_REPORT_NOT_FOUND"),
    ("duplicate", "CURRENT_REPORT_AMBIGUOUS"),
    ("omitted", "CURRENT_REPORT_CHECK_MISSING"),
])
def test_current_report_diagnostics(api, case, reason):
    client, entry, _, raw, _ = api
    bundle = raw["policy_bundle"]
    if case == "null":
        bundle["update_verification"] = None
    elif case == "optional":
        bundle["update_verification"] = dict(state="unverified_allowed", report_ref=None)
    elif case == "other":
        bundle["update_verification"]["report_ref"] = dict(entry.candidate["report_ref"], revision=999)
    elif case == "duplicate":
        client.app.state.byul.update.snapshot = lambda: ([entry, entry], {})
    elif case == "omitted":
        entry.candidate["checks"] = []
    linked = row(client.get("/api/runtime/checks").json())
    assert linked["state"] == "blocked"
    assert linked["reason_codes"] == [reason]
    assert not any(linked["links"].values())


@pytest.mark.parametrize("field", ["approval", "hold", "instance", "registration", "verification", "scope"])
def test_binding_identity_tracks_authorization_and_target_changes(field):
    from copy import deepcopy

    snapshot = {
        "status": {"policy": {"valid": True, "approval": {"state": "verified"}}},
        "target": {"instance": {"state": "ok"}, "registration": {"state": "ok"},
                   "verification": {"state": "ok"}},
    }
    changed = deepcopy(snapshot)
    if field == "approval":
        changed["status"]["policy"]["approval"]["state"] = "revoked"
    elif field == "scope":
        changed["target"]["instance"]["scope_started_at"] = "2026-12-16T00:00:00Z"
    elif field == "hold":
        changed["target"]["gateway_hold"] = "pending"
    else:
        changed["target"][field] = None
    assert product.identity(snapshot) != product.identity(changed)


def test_binding_identity_ignores_approval_poll_time():
    def snapshot(t):
        return {"target": {}, "status": {"policy": {"approval": {"state": "verified", "checked_at": t}}}}
    assert product.identity(snapshot(1)) == product.identity(snapshot(2))


@pytest.mark.parametrize("case, reason", [
    ("empty", "CURRENT_REPORT_NOT_FOUND"),
    ("null", "CURRENT_VERIFICATION_MISSING"),
    ("duplicate", "CURRENT_REPORT_AMBIGUOUS"),
    ("optional", "CURRENT_REPORT_UNVERIFIED_ALLOWED"),
])
def test_detail_rechecks_the_same_binding_as_check_list(api, case, reason):
    client, entry, _, raw, _ = api
    link, params = url(entry)
    if case in {"empty", "duplicate"}:
        entries = [] if case == "empty" else [entry, entry]
        client.app.state.byul.update.snapshot = lambda: (entries, {})
    else:
        raw["policy_bundle"]["update_verification"] = (
            None if case == "null" else dict(state="unverified_allowed", report_ref=entry.candidate["report_ref"])
        )
    detail = client.get(link, params=params)
    assert detail.status_code == 409
    assert reason in detail.text
    listed = row(client.get("/api/runtime/checks").json())
    assert listed["reason_codes"] == [reason]
    assert not any(listed["links"].values())


@pytest.mark.parametrize("change", [
    {"security_reason_tags": ["CONDITIONS_UNMET"]},
    {"security_reason_tags": ["INSUFFICIENT_EVIDENCE"]},
    {"security_failure_tags": ["CONFIRMED_VIOLATION"]},
    {"exception": {"reason": "approved exception"}},
    {"verification_level": "DECLARED"},
])
def test_binary_pass_requires_positive_proof_for_current_display(change):
    result = {"verdicts": {"security": "PASS"}, "verification_level": "MEASURED"}
    evidence = {
        "data_origin": "MEASURED", "execution": {"status": "COMPLETED"},
        "observations": {"route": {"collected": True}},
        "normal_control": {"attempted": True, "succeeded": True},
    }
    assert product.check_current_execution(result, evidence) == evidence["execution"]
    with pytest.raises(product.Unbound, match="SECURITY_PASS_UNPROVEN"):
        product.check_current_execution({**result, **change}, evidence)


@pytest.mark.parametrize("control", [None, {}, {"attempted": False, "succeeded": True},
                                     {"attempted": True, "succeeded": False}])
def test_missing_control_blocks_pass_but_preserves_observed_failure(control):
    result = {"verdicts": {"security": "PASS"}, "verification_level": "MEASURED"}
    evidence = {
        "data_origin": "MEASURED", "execution": {"status": "COMPLETED"},
        "observations": {"route": {"collected": True}}, "normal_control": control,
    }
    with pytest.raises(product.Unbound, match="NORMAL_CONTROL_UNVERIFIED"):
        product.check_current_execution(result, evidence)
    failure = {**result, "verdicts": {"security": "FAIL"}, "security_reason_tags": ["CONFIRMED_VIOLATION"]}
    assert product.check_current_execution(failure, evidence) == evidence["execution"]

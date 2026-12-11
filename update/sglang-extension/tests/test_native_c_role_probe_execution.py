"""Original role pipeline keeps missing source receipts insufficient.

Existing original four-Pod/role fixture only; no actual Kubernetes or engine.
"""
from pathlib import Path
from copy import deepcopy
import json
import pytest
from guard.models import Evidence,Plan,canonical_json,sha256_hex,DataOrigin
from guard.adapters.openai_engine import SGLangAdapter
from guard.store import Store
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from tests.builders import T0,baseline_pack
from test_native_c_role_execution import example
from guard_sglang.native_c.role_probe_execution import ObservedOwnedRoleRouteExecutor,PROFILE,observed_role_route_factory,observed_role_route_recipe_files
ATTEMPT='EXAMPLE-owned-role-attempt-v1'


@pytest.fixture
def owned_read_cleanup():
    data=Path('/guard-lifecycle/data')
    data.mkdir(mode=0o700,exist_ok=True)
    assert data.stat().st_mode&0o777==0o700
    callbacks=[]
    yield callbacks
    for close in reversed(callbacks):close()
    path=Path('/guard-lifecycle/gateway-read-effects-live-preparation.json')
    if path.exists():path.unlink() # exact synthetic receipt in private test namespace only


def config(env,pol,cfg,pack=None):
    plan=select(pack or baseline_pack(),[env],pol);path=Path(cfg['upstream']['target']).with_name('selected-plan.json')
    raw=canonical_json(plan.model_dump(mode='json'));path.write_bytes(raw)
    return {'profile':PROFILE,'upstream_role':cfg,'selected_plan':str(path),'selected_plan_raw_sha256':sha256_hex(raw),'observation_scope':{
        'schema':'guard-sglang-role-probe-scope/1','engine_version':env.engine.version,'environment_sha256':env.content_sha256,
        'policy_sha256':pol.content_sha256,'target_sha256':cfg['target_sha256'],'plan_sha256':plan.content_sha256,'attempt_sha256':sha256_hex(ATTEMPT.encode())}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_receipt_path_retains_original_observations_and_typed_EVD_RES_RPT_without_fake_source(version,tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,version);check=pack.checks['REQ-03']
    selected=config(env,pol,cfg);executor=ObservedOwnedRoleRouteExecutor(selected,runner=world.runner,environ=keys)
    executor.prepare(check,env,pol.values['REQ-03']);assert not world.calls
    draft=executor.run(check,env,pol.values['REQ-03'],SGLangAdapter(),tmp_path/'collected')
    assert draft.status.value=='ABORTED' and 'RESPONSE_RECEIPTS_INCOMPLETE' in draft.abort_reason
    assert draft.normal_control.succeeded and draft.observations['routes_registered'].collected
    assert draft.data_origin is DataOrigin.EXAMPLE and not draft.config['auth_response_receipts_complete']
    capture=next(a for a in draft.artifacts if a.name=='sglang-role-response-receipts.json')
    value=json.loads(capture.path.read_bytes());assert value['metadata_losses']>0 and value['receipts']==[]
    # Fixture's original response statuses cannot manufacture new source events.
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=Plan.model_validate_json(Path(selected['selected_plan']).read_bytes());store.put(plan)
    artifacts=[]
    for a in draft.artifacts:
        ar=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':ar.path,'sha256':ar.sha256,'bytes':ar.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-incomplete-response-receipts',created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason,'attempt_id':ATTEMPT},normal_control=draft.normal_control,
        challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=ATTEMPT);report=build_report(store,pack,plan,as_of=T0,attempt_id=ATTEMPT);store.put(report)
    assert result.evidence==evd.ref() and report.data_origin is DataOrigin.EXAMPLE
    assert result.verdicts.security.value!='PASS'
    refs={(r.kind,r.id,r.sha256) for r in report.inputs_manifest}
    assert ('EVD',evd.id,evd.ref().sha256) in refs and ('RES',result.id,result.ref().sha256) in refs
    from guard_sglang.native_c.role_report import review_role_report
    supplemental=review_role_report(store,report.ref())
    assert supplemental['rows'][0]['state']=='SOURCE_ORIGINALS_NOT_COLLECTED'
    assert supplemental['rows'][0]['original_security_verdict']==result.verdicts.security.value
    assert not supplemental['whole_check_verified'] and not supplemental['official_report']
    blob=b''.join(p.read_bytes() for p in (tmp_path/'store/artifacts').glob('*'))
    assert all(k.encode() not in blob for k in keys.values())
    assert all('create' not in args and 'delete' not in args and 'patch' not in args for args in world.calls)


def test_different_policy_target_or_scope_is_rejected_before_dispatch(tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,'0.5.23');check=pack.checks['REQ-03'];c=config(env,pol,cfg)
    c['observation_scope']['target_sha256']='f'*64
    with pytest.raises(ValueError,match='APPROVAL_SCOPE_CHANGED'):
        ObservedOwnedRoleRouteExecutor(c,runner=world.runner,environ=keys).prepare(check,env,pol.values['REQ-03'])
    assert not world.calls
    assert observed_role_route_factory({'role_route':config(env,pol,cfg)}).name=='role_route'
    assert all(p.is_file() for p in observed_role_route_recipe_files())


def test_sealed_PLAN_mismatch_fails_before_request_not_after_evidence_generation(tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,'0.5.23');check=pack.checks['REQ-03'];c=config(env,pol,cfg)
    c['observation_scope']['plan_sha256']='f'*64
    with pytest.raises(ValueError,match='APPROVAL_SCOPE_CHANGED'):
        ObservedOwnedRoleRouteExecutor(c,runner=world.runner,environ=keys).prepare(check,env,pol.values['REQ-03'])
    assert not world.calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('source_qualified',[False,True])
@pytest.mark.parametrize('with_read_controls',[False,True])
def test_selected_post_batch_reader_attaches_actual_owned_observer_originals_but_not_fixture_roles(version,source_qualified,with_read_controls,tmp_path,owned_read_cleanup):
    import subprocess,sys,uuid,os
    from test_native_c_gateway_auth import fixture
    from test_native_c_gateway_auth_monitor import post,KEY
    from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
    from guard_sglang.native_c.gateway_auth_monitor import open_recording
    env,pol,pack,world,keys,cfg=example(tmp_path,version)
    if source_qualified:
        from test_native_c_role_authorization import private_pack
        from tests.builders import policy
        pack=private_pack(pack,env,read_paths=['/api/collectors'] if with_read_controls else None)
        pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':pol.values['REQ-03']})
        body=canonical_json(pol.model_dump(mode='json'));Path(cfg['policy']).write_bytes(body);cfg['policy_sha256']=sha256_hex(body)
    check=pack.checks['REQ-03'];c=config(env,pol,cfg,pack)
    separate=tmp_path/'observer';separate.mkdir()
    state,base,_,_,previous=fixture(separate,version)
    s=c['observation_scope']
    assets,prepared=prepare_gateway_auth(env=env,policy=pol,session=uuid.uuid4().hex,
        plan_sha256=s['plan_sha256'],target_sha256=s['target_sha256'],attempt_sha256=s['attempt_sha256'],
        context=base._context(),approved_auth_config_sha256=state.sha256,subjects=previous['scope']['subjects'],window_ns=previous['scope']['window_ns'])
    Path(prepared['data_directory']).mkdir(parents=True,mode=0o700)
    for name,body in assets.items():Path('/guard-lifecycle',name).write_bytes(body)
    monitor,writer=open_recording(base,prepared['scope'],'/guard-lifecycle/gateway-auth-settings.json')
    owned_read_cleanup.append(lambda:writer.close('SEALED'))
    effect=None
    if with_read_controls:
        import runpy
        from types import SimpleNamespace
        from serving_runtime.gateway.app import GatewayApp
        from serving_runtime.gateway.http_handler import Handler
        from test_native_c_gateway_read_effects import handler
        from test_native_c_gateway_auth_monitor import VIEW
        from guard_sglang.native_c.gateway_read_effects import prepare_read_effects
        from guard_sglang.native_c.management_read_controls import PROFILE as READ_PROFILE
        assets,read_config=prepare_read_effects(parent_request_sha256='c'*64,session=uuid.uuid4().hex,paths=['/api/collectors'])
        for name,body in assets.items():
            fd=os.open(Path('/guard-lifecycle',name),os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(body)
        # Actual source/Writer on private filesystem; this declared library
        # parent is not an actual Gateway installation or issuer receipt.
        parent=SimpleNamespace(monitor=monitor,prepared=prepared,launch_request_sha256='c'*64)
        effect=runpy.run_path('/guard-lifecycle/gateway-read-effects-bootstrap.py')['install'](parent)
        owned_read_cleanup.append(effect.close)
        app=GatewayApp.__new__(GatewayApp);app._collectors=SimpleNamespace(snapshots=lambda:[])
        Handler.do_GET(handler(state,VIEW,'3'*32,app))
        rp=tmp_path/'read-effects-prepared.json';body=canonical_json(effect.prepared);rp.write_bytes(body)
        c['read_controls']={'profile':READ_PROFILE,'paths':['/api/collectors'],'prepared':str(rp),'prepared_sha256':sha256_hex(body)}
    try:assert post(state,KEY,'2'*32)[0] is not None
    finally:writer.close('SEALED')
    pp=tmp_path/'gateway-prepared.json';raw=canonical_json(prepared);pp.write_bytes(raw)
    c['gateway_observer']={'preparation':str(pp),'preparation_raw_sha256':sha256_hex(raw)}
    captures=[]
    def runner(argv,**kw):
        if 'exec' in argv and '-i' not in argv:
            # Existing Kubernetes World stays a fixture. Only the exact
            # protected-reader code is executed against this test's private FS.
            source=argv[argv.index('-c')+1]
            child=subprocess.run([sys.executable,'-c',source],capture_output=True,timeout=10)
            assert child.returncode==0,child.stderr.decode()
            packet=json.loads(child.stdout);captures.append(packet)
            return world.result(packet)
        return world.runner(argv,**kw)
    executor=ObservedOwnedRoleRouteExecutor(c,runner=runner,environ=keys)
    draft=executor.run(check,env,pol.values['REQ-03'],SGLangAdapter(),tmp_path/'collected')
    names={a.name for a in draft.artifacts}
    assert {'sglang-gateway-auth-capture.json','sglang-gateway-auth-original.jsonl','sglang-gateway-auth-preparation.json','sglang-role-gateway-auth-join.json'}<=names
    assert len(captures)==(2 if with_read_controls else 1) and all(p['sealed_marker_verified'] for p in captures)
    assert draft.status.value=='ABORTED' and not draft.config['gateway_auth_source_pairs_complete']
    assert not draft.config['actual_authorization_or_issuer_verified']
    store=Store(tmp_path/'store');store.put(env);store.put(pol)
    plan=Plan.model_validate_json(Path(c['selected_plan']).read_bytes());store.put(plan);artifacts=[]
    for a in draft.artifacts:
        ar=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':ar.path,'sha256':ar.sha256,'bytes':ar.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-source-recorded-client-uncollected',created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason,'attempt_id':ATTEMPT},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=ATTEMPT)
    report=build_report(store,pack,plan,as_of=T0,attempt_id=ATTEMPT);store.put(report)
    from guard_sglang.native_c.role_report import review_role_report
    reviewed=review_role_report(store,report.ref());row=reviewed['rows'][0]
    assert row['state']=='SOURCE_CHAIN_INCOMPLETE' and not row['source_chain_verified']
    assert row['original_security_verdict']==result.verdicts.security.value and result.verdicts.security.value!='PASS'
    assert len(row['originals_sha256'])==5 and not reviewed['whole_check_verified']
    assert row['independent_read_arrivals_recomputed']
    assert row['independent_read_arrivals']['selected_read_intervals_complete']
    assert not row['independent_read_arrivals']['whole_check_verified']
    if with_read_controls:
        assert 'sglang-gateway-read-effects-join.json' in names
        assert draft.config['selected_management_read_effects_complete'] is False
        assert row['management_read_effects_recomputed']
        assert len(row['management_read_effects']['rows'])==2
        assert not row['management_read_effects']['selected_read_controls_complete']
        assert all(not r['model_storage_or_device_effect_verified'] for r in row['management_read_effects']['rows'])
    if source_qualified:
        from guard_sglang.native_c.role_authorization import FIELDS,ARTIFACT
        assert ARTIFACT in names and row['authorization_observations_recomputed']
        assert all(draft.observations[k].collected and draft.observations[k].value is False for k in FIELDS)
        assert all(v['value'] is False for v in row['source_qualifiers'].values())
        if with_read_controls:
            from guard_sglang.native_c.management_read_verdict import FIELDS as READ_FIELDS
            assert draft.config['management_read_source_verdict_observations_consumed']
            assert row['management_read_verdict_observations_recomputed']
            assert all(not draft.observations[k].collected and draft.observations[k].value is None for k in READ_FIELDS)
    with pytest.raises(ValueError,match='RPT_REQUIRED'):review_role_report(store,plan.ref())

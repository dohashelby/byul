"""Actual private native originals -> original typed EVD/RES/RPT.

Gateway calls are original library functions; the client receipt is explicitly
DECLARED fixture metadata without sockets. It must remain unqualified even
when the native function and independent private file readers really ran.
No server, engine, live identity, kubectl or network call is performed.
"""
from pathlib import Path
from types import SimpleNamespace
import json,os,subprocess,sys,time,uuid
import pytest
from guard.models import Evidence,DataOrigin,canonical_json,sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.adapters.openai_engine import SGLangAdapter
from serving_runtime.gateway import auth
from serving_runtime.gateway.request_flow import RequestFlow
from test_native_c_role_execution import example
from test_native_c_native_handler_verdict import native_pack
from test_native_c_native_role_launch import CHILD
from test_native_c_gateway_auth import fixture
from tests.builders import policy,T0
from guard_sglang.native_c.native_handler_role import review_bundle,attach_bundle,client_binding
from guard_sglang.native_c.native_handler_verdict import FIELD,normal_inputs,project_observation
from guard_sglang.native_c.native_role_launch import prepare_launch
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
from guard_sglang.native_c.gateway_auth_monitor import open_recording
from guard_sglang.native_c.gateway_auth_collection import gateway_reader,project_gateway_packet
from guard_sglang.native_c.role_probe import read_probe_receipt,PROBE_SHA256,build_program,join_role_gateway_auth
from guard_sglang.native_c.role_authorization import project_authorization,ARTIFACT as AUTH_REVIEW
from guard_sglang.native_c.role_route_execution import OwnedRoleRouteExecutor

def declared_client(scope,context,logical):
    # Parser contract only; not an independently authenticated client/peer.
    c={**context,'pid':context['pid']+10000}
    receipt={'schema':'guard-sglang-role-probe-receipt/1','scope_sha256':sha256_hex(canonical_json(scope)),'source_sha256':PROBE_SHA256,
        'context':c,'logical_id_sha256':logical,'started_ns':1,'management_request_id_sha256':None,'finished_ns':3,'returned_outcome':200,
        'producer_authenticated':False,'independent_clock_calibrated':False,'whole_check_verified':False,
        'header':{'request_header_sha256':sha256_hex(b'7'*32),'response_header_sha256':sha256_hex(b'7'*32),
            'request_id_origin':'RESPONSE_HEADER','header_id_count':1,'status':200,'received_monotonic_ns':2,'received_wall_ns':2,
            'local_endpoint_sha256':None,'peer_endpoint_sha256':None,'channel_kind':None}}
    wire={'receipt':receipt,'accounting':{'calls':1,'returns':1,'open_calls':0,'metadata_losses':0,'function_code_unchanged':True,'producer_authenticated':False},'monitor_installed':True}
    return read_probe_receipt(wire,scope)

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_bundle_report_recomputes_real_originals_without_promoting_declared_Gateway_client(version,tmp_path):
    Path('/guard-lifecycle/data').mkdir(mode=0o700,exist_ok=True)
    env,old,basepack,world,keys,cfg=example(tmp_path,version)
    pack,_=native_pack(basepack,env);check=pack.checks['REQ-03'];logical=normal_inputs(check)[0]['logical_id_sha256']
    pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']});plan=select(pack,[env],pol)
    body=canonical_json(pol.model_dump(mode='json'));Path(cfg['policy']).write_bytes(body);cfg['policy_sha256']=sha256_hex(body)
    scope={'schema':'guard-sglang-role-probe-scope/1','engine_version':version,'environment_sha256':env.content_sha256,'policy_sha256':pol.content_sha256,
        'plan_sha256':plan.content_sha256,'target_sha256':cfg['target_sha256'],'attempt_sha256':sha256_hex(b'EXAMPLE-native-pipeline')}
    gate_dir=tmp_path/'gate';gate_dir.mkdir();_,base,_,_,oldprep=fixture(gate_dir,version)
    key='EXAMPLE-owned-general-req03'
    doc={'schema_version':'runtime-auth/1.0','auth_ref':'EXAMPLE-approved-testbed','principals':[{'principal_id':'inference-subject','roles':['inference'],'token_sha256':auth.token_digest(key)}],
        'route_roles':{'POST /v1/chat/completions':['inference'],'POST /v1/completions':['inference']}}
    ap=gate_dir/'test-owned-auth.json';ap.write_bytes(canonical_json(doc));state=auth.load_auth(ap);assert state.state=='ok'
    subjects=oldprep['scope']['subjects'];subjects['general']['principal_sha256']=sha256_hex(b'inference-subject')
    ga,gp=prepare_gateway_auth(env=env,policy=pol,session=uuid.uuid4().hex,plan_sha256=plan.content_sha256,target_sha256=cfg['target_sha256'],
        attempt_sha256=scope['attempt_sha256'],context=base._context(),approved_auth_config_sha256=state.sha256,subjects=subjects,
        window_ns=oldprep['scope']['window_ns'])
    Path(gp['data_directory']).mkdir(mode=0o700)
    for name,raw in ga.items():Path('/guard-lifecycle',name).write_bytes(raw)
    monitor,writer=open_recording(base,gp['scope'],'/guard-lifecycle/gateway-auth-settings.json')
    flow=RequestFlow.__new__(RequestFlow);flow._auth_state=lambda:state;flow._records=SimpleNamespace(set_auth=lambda r:None)
    flow.finish_without_relay=lambda *a,**kw:None
    try:assert flow._authenticate_request(SimpleNamespace(request_header=lambda n:'Bearer '+key),'7'*32,auth.COMPLETIONS_ROUTE) is not None
    finally:writer.close('SEALED')
    gateway_raw=next(Path(gp['data_directory']).glob('pid-*.jsonl')).read_bytes()
    read=subprocess.run([sys.executable,'-c',gateway_reader(gp,env=env,policy=pol)],capture_output=True,timeout=5)
    assert read.returncode==0,read.stderr.decode();gate_packet=json.loads(read.stdout);protected,_=project_gateway_packet(gate_packet,gp,env=env,policy=pol)
    label='func|'+check.functional_probes[0].id
    role_doc={'schema':'guard-sglang-role-response-receipts/1','scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'transport':{'target_sha256':scope['target_sha256'],'probe_source_sha256':sha256_hex(build_program(scope).encode()),'collection_gap':False,
            'requests':[{'request_ids':[label],'origin':'kubernetes-external-probe','binding_verified_before_after':True}]},
        'receipts':[declared_client(scope,gp['scope']['context'],logical)],'metadata_losses':0,'all_actual_response_ids_captured':True,
        'producer_authenticated':False,'whole_check_verified':False}
    role_raw=canonical_json(role_doc);joined=join_role_gateway_auth(role_raw,gateway_raw,gp,env=env,policy=pol)
    assert len(joined['bindings'])==1 and not joined['all_captured_pairs_correlated']
    assets,prepared=prepare_launch(env=env,policy=pol,native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex,
        plan_sha256=plan.content_sha256,target_sha256=cfg['target_sha256'],attempt_sha256=scope['attempt_sha256'],path='/v1/completions')
    for name,raw in assets.items():
        fd=os.open('/guard-lifecycle/'+name,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw)
    source=tmp_path/'source';p=source/'sglang/srt/utils/auth.py';p.parent.mkdir(parents=True)
    p.write_bytes(Path(__file__).with_name('test_native_c_auth_source.py.txt').read_bytes())
    configuration=tmp_path/'native-config.json';configuration.write_bytes(canonical_json({'prepared':prepared,'mode':'allow','env':env.model_dump(mode='json'),
        'policy':pol.model_dump(mode='json'),'logical_id_sha256':logical,'min_remaining_seconds':1}))
    out=tmp_path/'native';tokenizer=Path(__file__).with_name('test_native_c_tokenizer_'+version.replace('.','_')+'.py.txt')
    child=subprocess.run([sys.executable,'-c',CHILD,str(configuration),str(source),str(out),str(tokenizer)],capture_output=True,timeout=20)
    assert child.returncode==0,(child.stdout+child.stderr).decode()
    live=json.loads(out.with_suffix('.live.json').read_bytes())
    bundle={'native_raw':out.with_suffix('.native.jsonl').read_bytes(),'native_prepared':canonical_json(prepared['request']['native_preparation']),
        'http_raw':out.with_suffix('.http.json').read_bytes(),'http_prepared':canonical_json(live['http_preparation']),
        'client_raw':canonical_json(client_binding(role_raw,joined['bindings'][0])),'handler_packet':out.with_suffix('.capture.json').read_bytes(),
        'handler_prepared':canonical_json(live['handler_preparation']),'auth_packet':out.with_suffix('.auth-capture.json').read_bytes(),
        'http_packet':out.with_suffix('.http-capture.json').read_bytes(),'launch_prepared':canonical_json(prepared),
        'live_prepared':canonical_json(live),'admission_packet':out.with_suffix('.admission.json').read_bytes(),'trial_packet':out.with_suffix('.trial.json').read_bytes()}
    review=review_bundle(bundle,role_client_raw=role_raw,gateway_raw=gateway_raw,gateway_prepared=gp,gateway_packet=gate_packet,
        env=env,policy=pol,logical_id_sha256=logical)
    assert review['protected_native_originals_recomputed'] and review['native_handler']['normal_native_handler_return_observed']
    assert not review['normal_gateway_actor_to_native_handler_join_verified'] and not review['whole_check_verified']
    draft=OwnedRoleRouteExecutor(cfg,runner=world.runner,environ=keys).run(check,env,pol.values['REQ-03'],SGLangAdapter(),tmp_path/'collected')
    observations=project_authorization(joined,protected,receipts_complete=True)['observations']
    from guard.models import Observation
    draft.observations.update({k:Observation.model_validate(v) for k,v in observations.items()})
    draft.observations.update({k:Observation.model_validate(v) for k,v in project_observation(review,expected_subject_label='general').items()})
    from guard.executors.base import DraftArtifact
    for name,raw in [('sglang-role-response-receipts.json',role_raw),('sglang-gateway-auth-original.jsonl',gateway_raw),
        ('sglang-gateway-auth-preparation.json',canonical_json(gp)),('sglang-gateway-auth-capture.json',canonical_json(gate_packet)),
        ('sglang-role-gateway-auth-join.json',canonical_json(joined)),(AUTH_REVIEW,canonical_json(project_authorization(joined,protected,receipts_complete=True)))]:
        p=tmp_path/'collected'/name;p.write_bytes(raw);draft.artifacts.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-original-pipeline'))
    attach_bundle(draft,bundle,review,tmp_path/'collected',collector='EXAMPLE-native-source')
    store=Store(tmp_path/'store')
    for entry in pack.manifest.files_sha256:
        raw=canonical_json(check.model_dump(mode='json')) if entry.path=='checks/REQ-03.yaml' else (basepack.path/entry.path).read_bytes()
        assert sha256_hex(raw)==entry.sha256;store.put_artifact(raw)
    store.put_artifact(canonical_json(pack.manifest.model_dump(mode='json')))
    for o in (env,pol,plan):store.put(o)
    artifacts=[]
    for a in draft.artifacts:
        b=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':b.path,'sha256':b.sha256,'bytes':b.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-native-source-pipeline',created_at=T0,data_origin=DataOrigin.EXAMPLE,plan=plan.ref(),check_id='REQ-03',side='single',environment=env.ref(),
        execution={'status':'COMPLETED','attempt_id':'EXAMPLE-native-pipeline'},normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-native-pipeline');rpt=build_report(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-native-pipeline');store.put(rpt)
    from guard_sglang.native_c.role_report import review_role_report
    reread=review_role_report(store,rpt.ref())
    assert reread['rows'][0]['normal_native_handler_recomputed'] and not reread['whole_check_verified']
    assert result.verdicts.security.value!='PASS' and result.verdicts.functional.value=='UNKNOWN'
    assert rpt.data_origin is DataOrigin.EXAMPLE and result.evidence==evd.ref()

"""Control-path contracts only; synthetic contexts are never live witnesses.

No server, target process, credentials, engine or network is used. POSIX file
capture is covered separately and is not replaced by these portable cases.
"""
from copy import deepcopy
import base64,stat
import uuid
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_role_launch import prepare_launch,validate_live
from guard_sglang.native_c import native_role_launch_agent as agent
from guard_sglang.native_c.native_role_collection import project_metadata,project_live_preparation
from guard_sglang.native_c.role_probe import CapturingBase


def metadata_fixture(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    _,prepared=prepare_launch(env=env,policy=pol,native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex,
        plan_sha256='1'*64,target_sha256='2'*64,attempt_sha256='3'*64,path='/v1/completions')
    ctx={'pid':100,'start_ticks':1,'uid':0,'pid_namespace':2,'time_namespace':3,'boot_sha256':'4'*64,'time_offsets_sha256':'5'*64}
    http=agent.live_http_preparation(prepared['request'],ctx,100)
    live={'schema':'guard-sglang-native-role-live-preparation/1','request_sha256':prepared['request_sha256'],
        'context':ctx,'started_ns':100,'http_preparation':http,
        'handler_preparation':agent.live_recording_preparation(prepared['request'],http),'auth_setup_count':1,
        'producer_authenticated':False,'whole_check_verified':False}
    packet={'schema':'guard-sglang-native-role-metadata/1','mode':'preflight','request_sha256':prepared['request_sha256'],
        'live_preparation_sha256':sha256_hex(canonical_json(live)),'started_ns':110,'finished_ns':120,
        'reader_context':{**ctx,'pid':101},'source_context_before':ctx,'source_context_after':ctx,
        'same_executable_before':True,'same_executable_after':True,'closed_original_present':False,
        'http_original':None,'auth_original':None,'window_state':'CURRENT_WINDOW','admission':None,'trial_preparation':None,
        'producer_authenticated':False,'whole_check_verified':False}
    return env,pol,prepared,live,packet


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_source_metadata_does_not_authenticate_actor_or_dispatch(version):
    env,pol,prepared,live,packet=metadata_fixture(version)
    validate_live(live,prepared,env=env,policy=pol)
    summary,raw=project_metadata(packet,prepared,live,env=env,policy=pol,mode='preflight',min_remaining_seconds=300)
    assert summary['physical_source_context_verified'] and summary['independent_file_reader'] and raw is None
    assert not any(summary[k] for k in ('actual_dispatch_observed','producer_authenticated','whole_check_verified',
        'admission_current_and_exclusive_recorded','source_closed_HTTP_original_read','source_sealed_auth_original_read'))
    same=deepcopy(packet);same['reader_context']=live['context'];same['window_state']='READER_NOT_INDEPENDENT'
    reviewed,_=project_metadata(same,prepared,live,env=env,policy=pol,mode='preflight')
    assert not reviewed['independent_file_reader'] and not reviewed['admission_current_and_exclusive_recorded']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['BEFORE_WINDOW','AFTER_WINDOW','WINDOW_BOUNDARY_UNCERTAIN','INSUFFICIENT_WINDOW_REMAINING'])
def test_before_after_boundary_and_short_window_are_distinct_without_admission(version,state):
    env,pol,prepared,live,packet=metadata_fixture(version);end=live['http_preparation']['scope']['window_ns']['end_ns']
    a,b={'BEFORE_WINDOW':(1,2),'AFTER_WINDOW':(end+1,end+2),'WINDOW_BOUNDARY_UNCERTAIN':(99,110),
        'INSUFFICIENT_WINDOW_REMAINING':(end-2,end-1)}[state]
    packet.update(mode='prepare',started_ns=a,finished_ns=b,window_state=state)
    summary,_=project_metadata(packet,prepared,live,env=env,policy=pol,mode='prepare',logical_id_sha256='6'*64,min_remaining_seconds=1)
    assert summary['window_state']==state and not summary['trial_preparation_current_and_exclusive_recorded']
    assert not summary['actual_dispatch_observed']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_changed_environment_target_and_duplicate_scope_cannot_be_relabelled(version):
    env,pol,prepared,live,packet=metadata_fixture(version)
    changed=deepcopy(live);changed['http_preparation']['scope']['target_sha256']='f'*64
    with pytest.raises(ValueError,match='LIVE_PREPARATION_CHANGED'):validate_live(changed,prepared,env=env,policy=pol)
    changed=deepcopy(packet);changed['request_sha256']='f'*64
    with pytest.raises(ValueError,match='CAPTURE_INVALID'):project_metadata(changed,prepared,live,env=env,policy=pol,mode='preflight')
    changed=deepcopy(packet);changed['source_context_after']={**live['context'],'start_ticks':2};changed['window_state']='SOURCE_CONTEXT_UNVERIFIED'
    result,_=project_metadata(changed,prepared,live,env=env,policy=pol,mode='preflight')
    assert not result['physical_source_context_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_setup_original_requires_exact_private_bytes_and_current_independent_preflight(version):
    env,pol,prepared,live,preflight=metadata_fixture(version);raw=canonical_json(live)
    packet={'schema':'guard-sglang-native-role-current-preparation/1','request_sha256':prepared['request_sha256'],
        'live_preparation':{'name':'native-role-live-preparation-'+prepared['request']['native_preparation']['session']+'.json',
            'sha256':sha256_hex(raw),'bytes':len(raw),'identity':[1,2,0,stat.S_IFREG|0o600,len(raw),1,1],
            'wire_b64':base64.b64encode(raw).decode()},'preflight':preflight,'producer_authenticated':False,'whole_check_verified':False}
    review,body=project_live_preparation(packet,prepared,env=env,policy=pol,min_remaining_seconds=300)
    assert review['ready_before_owned_trial'] and body==raw and not review['actual_dispatch_observed']
    wrong=deepcopy(packet);wrong['live_preparation']['wire_b64']=base64.b64encode(raw+b' ').decode()
    with pytest.raises(ValueError,match='ORIGINAL_CHANGED'):project_live_preparation(wrong,prepared,env=env,policy=pol)
    wrong=deepcopy(packet);wrong['preflight']['source_context_after']={**live['context'],'start_ticks':2}
    wrong['preflight']['window_state']='SOURCE_CONTEXT_UNVERIFIED'
    assert not project_live_preparation(wrong,prepared,env=env,policy=pol)[0]['ready_before_owned_trial']
    wrong=deepcopy(prepared);wrong['producer_authenticated']=True
    with pytest.raises(ValueError,match='PREPARATION_CHANGED'):validate_live(live,wrong,env=env,policy=pol)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_wrong_selected_transport_target_is_rejected_before_read_or_trial(version):
    from types import SimpleNamespace
    from guard_sglang.native_c.native_role_collection import capture_live_preparation,capture_metadata
    env,pol,prepared,live,_=metadata_fixture(version);calls=[]
    wrong=SimpleNamespace(target_sha256='f'*64,_verify=lambda:calls.append('verify'))
    with pytest.raises(ValueError,match='CAPTURE_TARGET_CHANGED'):
        capture_live_preparation(wrong,prepared,env=env,policy=pol)
    with pytest.raises(ValueError,match='CAPTURE_TARGET_CHANGED'):
        capture_metadata(wrong,prepared,live,env=env,policy=pol,mode='prepare',logical_id_sha256='6'*64)
    assert calls==[]


class Base:
    def __init__(self):self.calls=[]
    def _call(self,argv,**kwargs):self.calls.append(argv);return ['original-result']


def test_failed_admission_blocks_later_batches_without_resending_original_request():
    base=Base();wrapped=CapturingBase(base,{}, {'namespace':'owned','container':'probe','pod':'probe'})
    calls=[]
    def before():calls.append('metadata-only');raise ValueError('EXAMPLE-expired-source-window')
    wrapped.before_external=before
    external=['--namespace=owned','exec','-i','probe','--container=probe','--','python3','-c','owned-source']
    with pytest.raises(ValueError,match='expired-source-window'):wrapped._call(external)
    with pytest.raises(RuntimeError,match='ADMISSION_ALREADY_FAILED'):wrapped._call(external)
    assert calls==['metadata-only'] and not base.calls
    assert wrapped._call(['get','pod','owned'])==['original-result']
    assert base.calls==[['get','pod','owned']]


def test_successful_admission_runs_once_and_default_transport_preserves_return_and_exception():
    base=Base();wrapped=CapturingBase(base,{}, {'namespace':'owned','container':'probe','pod':'probe'})
    calls=[];wrapped.before_external=lambda:calls.append('metadata-only')
    external=['--namespace=owned','exec','-i','probe','--container=probe','--','python3','-c','owned-source']
    assert wrapped._call(external)==['original-result']
    assert wrapped._call(external)==['original-result']
    assert len(base.calls)==2 and calls==['metadata-only']
    class Failure(Base):
        def _call(self,*args,**kwargs):raise OSError('original-failure')
    plain=CapturingBase(Failure(),{}, {'namespace':'owned','container':'probe','pod':'probe'})
    with pytest.raises(OSError,match='original-failure'):plain._call(external)


def configured_live_executor(tmp_path,version):
    """Declared control fixture; no fake original is offered as a producer."""
    from test_native_c_role_execution import example
    from test_native_c_role_probe_execution import config
    from test_native_c_native_handler_verdict import native_pack
    from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
    from guard_sglang.native_c.native_handler_verdict import normal_inputs
    from pathlib import Path
    env,old,base,world,keys,cfg=example(tmp_path,version)
    pack,_=native_pack(base,env);check=pack.checks['REQ-03']
    pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']})
    body=canonical_json(pol.model_dump(mode='json'));Path(cfg['policy']).write_bytes(body);cfg['policy_sha256']=sha256_hex(body)
    c=config(env,pol,cfg,pack);scope=c['observation_scope'];logical=normal_inputs(check)[0]['logical_id_sha256']
    fp=next(p for p in check.functional_probes if sha256_hex(('func|'+p.id).encode())==logical)
    ctx=metadata_fixture(version)[3]['context'];window={'start_ns':100,'end_ns':600*10**9+100}
    _,gateway=prepare_gateway_auth(env=env,policy=pol,session=uuid.uuid4().hex,
        plan_sha256=scope['plan_sha256'],target_sha256=scope['target_sha256'],attempt_sha256=scope['attempt_sha256'],
        context=ctx,approved_auth_config_sha256='a'*64,subjects={
            'general':{'principal_sha256':'b'*64,'roles':['inference']},
            'admin':{'principal_sha256':'c'*64,'roles':['viewer']}},window_ns=window)
    _,launch=prepare_launch(env=env,policy=pol,native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex,
        plan_sha256=scope['plan_sha256'],target_sha256=scope['target_sha256'],attempt_sha256=scope['attempt_sha256'],path=fp.path)
    http=agent.live_http_preparation(launch['request'],ctx,100)
    live={'schema':'guard-sglang-native-role-live-preparation/1','request_sha256':launch['request_sha256'],
        'context':ctx,'started_ns':100,'http_preparation':http,'handler_preparation':agent.live_recording_preparation(launch['request'],http),
        'auth_setup_count':1,'producer_authenticated':False,'whole_check_verified':False}
    paths={}
    for name,value in [('gateway',gateway),('launch',launch),('live',live)]:
        p=tmp_path/(name+'.json');raw=canonical_json(value);p.write_bytes(raw);paths[name]=(str(p),sha256_hex(raw))
    c['gateway_observer']={'preparation':paths['gateway'][0],'preparation_raw_sha256':paths['gateway'][1]}
    c['normal_handler']={'profile':'sglang-role-native-handler-live/1','launch_preparation':paths['launch'][0],
        'launch_preparation_sha256':paths['launch'][1],'live_preparation':paths['live'][0],
        'live_preparation_sha256':paths['live'][1],'logical_id_sha256':logical}
    return env,pol,check,world,keys,c


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('phase',['prepare','admit'])
def test_automatic_executor_stops_before_external_requests_and_preserves_source_failure(version,phase,tmp_path,monkeypatch):
    from guard.adapters.openai_engine import SGLangAdapter
    from guard_sglang.native_c import native_role_collection,role_probe_execution
    env,pol,check,world,keys,c=configured_live_executor(tmp_path,version)
    controls=[];transports=[];original_transport=role_probe_execution.observed_transport
    def transport(*args,**kw):
        t=original_transport(*args,**kw);transports.append(t);return t
    def metadata(*args,mode,**kw):
        controls.append(mode)
        if mode==phase:
            return {'schema':'EXAMPLE-control-mock','mode':mode},{'window_state':'BEFORE_WINDOW',
                'trial_preparation_current_and_exclusive_recorded':False,'admission_current_and_exclusive_recorded':False},None
        assert mode=='prepare'
        return {'schema':'EXAMPLE-control-mock','mode':mode},{'window_state':'CURRENT_WINDOW',
            'trial_preparation_current_and_exclusive_recorded':True},None
    monkeypatch.setattr(role_probe_execution,'observed_transport',transport)
    monkeypatch.setattr(native_role_collection,'capture_metadata',metadata)
    executor=role_probe_execution.ObservedOwnedRoleRouteExecutor(c,runner=world.runner,environ=keys)
    executor.prepare(check,env,pol.values['REQ-03']);assert not world.calls
    draft=executor.run(check,env,pol.values['REQ-03'],SGLangAdapter(),tmp_path/'collected')
    assert draft.status.value=='ABORTED' and not draft.observations['sglang_normal_native_handler_source_observed'].collected
    if phase=='prepare':
        assert controls==['prepare'] and not world.calls
        assert draft.config['requests_dispatched'] is False and 'BEFORE_WINDOW' in draft.abort_reason
    else:
        assert controls==['prepare','admit']
        external=transports[0].base.external_probe
        assert not any('--namespace='+external['namespace'] in a and '--container='+external['container'] in a
            and 'exec' in a and '-i' in a and external['pod'] in a for a in world.calls)
        assert transports[0].base.external_admission_failed
    assert draft.data_origin.value=='EXAMPLE'
    assert all(not o.collected or o.value is not True for k,o in draft.observations.items()
        if k.startswith('sglang_'))

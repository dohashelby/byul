"""Actual child-process bootstrap; fixed function projection, no live engine."""
import json,os,subprocess,sys,uuid
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_role_launch import prepare_launch,validate_live
from guard_sglang.native_c.native_handler import parse_recording,project_capture,join_native_handler

CHILD=r'''
import asyncio,hashlib,importlib,json,runpy,sys,time,types
from pathlib import Path
from types import SimpleNamespace
cfg=json.loads(Path(sys.argv[1]).read_bytes());sys.path.insert(0,sys.argv[2]);root=Path('/guard-lifecycle');out=Path(sys.argv[3])
namespace=runpy.run_path('/guard-lifecycle/native-role-launch-bootstrap.py');session=namespace['session'];base=session.base
assert session.http['scope']['context']['pid']==__import__('os').getpid()
try:namespace['agent'].begin(namespace['request'],expected_sha256=cfg['prepared']['request_sha256'])
except FileExistsError:pass
else:raise AssertionError('exclusive original session was replayed')
module=types.ModuleType('sglang.srt.managers.tokenizer_manager');source=Path(sys.argv[4]);module.__file__=str(source)
def find(code):
    if code.co_qualname=='TokenizerManager._init_req_state':return code
    for item in code.co_consts:
        if type(item) is types.CodeType:
            found=find(item)
            if found is not None:return found
class Stats:
    def __init__(self,**kwargs):pass
    def set_created_time(self,value):pass
module.__dict__.update(asyncio=asyncio,APIServerReqTimeStats=Stats,ReqState=lambda *args:SimpleNamespace())
module.TokenizerManager=type('TokenizerManager',(),{'_init_req_state':types.FunctionType(find(compile(source.read_bytes(),str(source),'exec',dont_inherit=True,optimize=0)),vars(module),argdefs=(None,))})
sys.modules[module.__name__]=module
owner=object.__new__(module.TokenizerManager);owner.enable_trace=False;owner.disaggregation_mode=None;owner.rid_to_state={}
auth=importlib.import_module('sglang.srt.utils.auth')
from fastapi import FastAPI,Request
app=FastAPI();entered=[];messages=[]
@app.post('/v1/completions')
@auth.auth_level(auth.AuthLevel.ADMIN_OPTIONAL if cfg['mode']=='deny' else auth.AuthLevel.NORMAL)
async def endpoint(request:Request):
    entered.append(True)
    owner._init_req_state(SimpleNamespace(received_time=0,rid='EXAMPLE-owned-'+str(len(entered)),is_single=True),request)
    return {'EXAMPLE-control':True}
auth.add_api_key_middleware(app,api_key='EXAMPLE-ONLY-API-KEY',admin_api_key='EXAMPLE-ONLY-ADMIN-KEY')
assert not session.setup_failed and session.handler is not None
async def invoke(rid):
    scope={'type':'http','http_version':'1.1','method':'POST','scheme':'http','path':'/v1/completions','raw_path':b'/v1/completions',
        'query_string':b'','root_path':'','headers':[(b'authorization',b'Bearer EXAMPLE-ONLY-API-KEY'),(b'x-request-id',rid.encode())],
        'server':('EXAMPLE.invalid',80),'client':('127.0.0.1',1)}
    async def receive():return {'type':'http.request','body':b'','more_body':False}
    async def send(m):messages.append(m)
    return await app(scope,receive,send)
def metadata(mode):
    from guard.models import Environment,Policy
    from guard_sglang.native_c.native_role_launch import metadata_reader
    source=metadata_reader(cfg['prepared'],session.live,env=Environment.model_validate(cfg['env']),policy=Policy.model_validate(cfg['policy']),
        mode=mode,logical_id_sha256=cfg.get('logical_id_sha256','9'*64),min_remaining_seconds=cfg.get('min_remaining_seconds',1) if mode in ('prepare','admit') else 0)
    import subprocess
    return subprocess.run([sys.executable,'-c',source],capture_output=True,timeout=5)
async def run():
    # An earlier normal operation is not assigned to this unopened trial.
    await invoke('6'*32)
    assert not session.witness.selected and not session.handler.monitor.stopped
    preflight=metadata('preflight');assert preflight.returncode==0,preflight.stderr.decode()
    out.with_suffix('.preflight.json').write_bytes(preflight.stdout)
    from guard.models import Environment,Policy
    from guard_sglang.native_c.native_role_launch import live_preparation_reader
    import subprocess
    current=subprocess.run([sys.executable,'-c',live_preparation_reader(cfg['prepared'],env=Environment.model_validate(cfg['env']),
        policy=Policy.model_validate(cfg['policy']),min_remaining_seconds=1)],capture_output=True,timeout=5)
    assert current.returncode==0,current.stderr.decode()
    out.with_suffix('.current-preparation.json').write_bytes(current.stdout)
    trial=metadata('prepare');assert trial.returncode==0,trial.stderr.decode()
    out.with_suffix('.trial.json').write_bytes(trial.stdout)
    admitted=metadata('admit');assert admitted.returncode==0,admitted.stderr.decode()
    out.with_suffix('.admission.json').write_bytes(admitted.stdout)
    repeated=metadata('admit');assert repeated.returncode!=0
    await invoke('7'*32)
    if cfg['mode']=='extra':await invoke('8'*32)
asyncio.run(run())
assert len(entered)==(0 if cfg['mode']=='deny' else 3 if cfg['mode']=='extra' else 2)
assert not session.handler.cleanup_failed and session.handler.http_raw is not None
http=session.handler.http_raw;session.close();deadline=time.monotonic()+2
while not base._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
assert base._OBSERVER.writer.closed
from guard_sglang.native_c.native_handler import recording_reader
capture=subprocess_result=None
import subprocess
capture=subprocess.run([sys.executable,'-c',recording_reader(session.live['handler_preparation'],session.http)],capture_output=True,timeout=5)
assert capture.returncode==0,capture.stderr.decode()
def write(suffix,body):out.with_suffix(suffix).write_bytes(body)
canonical=lambda v:json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
write('.live.json',canonical(session.live));write('.http.json',http);write('.capture.json',capture.stdout)
http_capture=metadata('http');assert http_capture.returncode==0,http_capture.stderr.decode()
write('.http-capture.json',http_capture.stdout)
closed=metadata('admit');assert closed.returncode==0,closed.stderr.decode()
write('.closed.json',closed.stdout)
write('.native.jsonl',next(Path(cfg['prepared']['request']['native_preparation']['data_directory']).glob('pid-*.jsonl')).read_bytes())
auth_capture=metadata('auth')
assert auth_capture.returncode==0,auth_capture.stderr.decode()
write('.auth-capture.json',auth_capture.stdout)
body=next(m['body'] for m in messages if m['type']=='http.response.body')
write('.client.json',canonical({'gateway_request_ids':['7'*32],'observed_at':'2026-12-05T00:00:00+00:00',
    'response_body_bytes':len(body),'response_body_sha256':hashlib.sha256(body).hexdigest(),'status':messages[0]['status']}))
assert not any(n=='torch' or n.startswith('torch.') for n in sys.modules)
'''

def inputs(tmp_path,version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    assets,prepared=prepare_launch(env=env,policy=pol,native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex,
        plan_sha256='a'*64,target_sha256='b'*64,attempt_sha256='c'*64,path='/v1/completions')
    root=Path('/guard-lifecycle');root.joinpath('data').mkdir(mode=0o700,exist_ok=True)
    for name,raw in assets.items():
        fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(raw)
    return env,pol,assets,prepared

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['allow','deny','extra'])
def test_guard_free_actual_process_scope_and_real_setup_first_request_closure(version,mode,tmp_path):
    env,pol,assets,prepared=inputs(tmp_path,version)
    source=tmp_path/'source';p=source/'sglang/srt/utils/auth.py';p.parent.mkdir(parents=True)
    p.write_bytes(Path(__file__).with_name('test_native_c_auth_source.py.txt').read_bytes())
    cfg=tmp_path/'config.json';cfg.write_bytes(canonical_json({'prepared':prepared,'mode':mode,'env':env.model_dump(mode='json'),'policy':pol.model_dump(mode='json')}))
    out=tmp_path/'original'
    tokenizer=Path(__file__).with_name('test_native_c_tokenizer_'+version.replace('.','_')+'.py.txt')
    child=subprocess.run([sys.executable,'-c',CHILD,str(cfg),str(source),str(out),str(tokenizer)],capture_output=True,timeout=15)
    assert child.returncode==0,(child.stdout+child.stderr).decode()
    live=json.loads(out.with_suffix('.live.json').read_bytes());validate_live(live,prepared,env=env,policy=pol)
    from guard_sglang.native_c.native_role_collection import project_live_preparation
    current,raw_live=project_live_preparation(json.loads(out.with_suffix('.current-preparation.json').read_bytes()),prepared,
        env=env,policy=pol,min_remaining_seconds=1)
    assert current['ready_before_owned_trial'] and raw_live==out.with_suffix('.live.json').read_bytes()
    assert live['context']['pid']!=os.getpid()
    http=out.with_suffix('.http.json').read_bytes();packet=json.loads(out.with_suffix('.capture.json').read_bytes())
    review,raws=project_capture(packet,live['handler_preparation'],http,live['http_preparation'])
    assert review['all_current_process_contexts_verified'] and review['all_source_recordings_complete']
    _,_,raw=parse_recording(next(iter(raws.values())),live['handler_preparation'],http,live['http_preparation'])
    joined=join_native_handler(out.with_suffix('.native.jsonl').read_bytes(),prepared['request']['native_preparation'],http,
        live['http_preparation'],raw,live['handler_preparation']['config']['handler'],out.with_suffix('.client.json').read_bytes(),env=env,policy=pol)
    assert joined['normal_native_handler_return_observed']==(mode!='deny')
    assert joined['denied_selected_handler_not_called']==(mode=='deny')
    assert not joined['actual_actor_role_verified'] and not joined['producer_authenticated'] and not joined['whole_check_verified']
    for raw in (http,raw,out.with_suffix('.native.jsonl').read_bytes()):
        assert b'EXAMPLE-ONLY-API-KEY' not in raw and b'EXAMPLE-owned' not in raw
    from guard_sglang.native_c.native_role_collection import project_metadata
    admission=json.loads(out.with_suffix('.admission.json').read_bytes())
    reviewed,_=project_metadata(admission,prepared,live,env=env,policy=pol,mode='admit',logical_id_sha256='9'*64,min_remaining_seconds=1)
    assert reviewed['admission_current_and_exclusive_recorded'] and reviewed['independent_file_reader']
    trial=json.loads(out.with_suffix('.trial.json').read_bytes())
    assert project_metadata(trial,prepared,live,env=env,policy=pol,mode='prepare',logical_id_sha256='9'*64,min_remaining_seconds=1)[0]['trial_preparation_current_and_exclusive_recorded']
    hp=json.loads(out.with_suffix('.http-capture.json').read_bytes())
    reviewed,read=project_metadata(hp,prepared,live,env=env,policy=pol,mode='http')
    assert reviewed['source_closed_HTTP_original_read'] and read==http
    closed=json.loads(out.with_suffix('.closed.json').read_bytes())
    assert not project_metadata(closed,prepared,live,env=env,policy=pol,mode='admit',logical_id_sha256='9'*64,min_remaining_seconds=1)[0]['admission_current_and_exclusive_recorded']
    assert closed['window_state']=='SELECTED_REQUEST_ALREADY_CLOSED'

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_generated_bootstrap_needs_stdlib_only_and_never_imports_or_dispatches_engine(version,tmp_path):
    env,pol,assets,prepared=inputs(tmp_path,version)
    source="""import runpy,sys,os
n=runpy.run_path('/guard-lifecycle/native-role-launch-bootstrap.py');s=n['session']
assert s.http['scope']['context']['pid']==os.getpid()
assert s.handler is None and not s.setup_failed
assert not any(k=='guard' or k.startswith('guard.') or k=='guard_sglang' or k.startswith('guard_sglang.') or k=='pydantic' or k=='sglang' or k.startswith('sglang.') or k=='torch' or k.startswith('torch.') for k in sys.modules)
s.close()
"""
    child=subprocess.run([sys.executable,'-S','-c',source],env={**os.environ,'PYTHONPATH':''},capture_output=True,timeout=10)
    assert child.returncode==0,child.stderr.decode()
    assert not any(Path('/guard-lifecycle').glob('native-role-live-preparation-'+prepared['request']['native_preparation']['session']+'.json'))

"""Exact source function projection, original auth, private writer and join.

No engine/server/network/GPU: native class is an explicitly unqualified AST
projection with EXAMPLE state dependencies. It cannot authenticate a producer.
"""
import json,subprocess,sys,uuid
from pathlib import Path
import pytest
from guard.models import canonical_json
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_auth import prepare_native_auth
from guard_sglang.native_c.native_handler import prepare_handler,parse_handler,join_native_handler,project_capture,parse_recording
from test_native_c_auth_http_observed import CHILD as AUTH_CHILD

PROJECTION=r'''
import asyncio
from types import SimpleNamespace
from guard_sglang.native_c.native_handler_monitor import NativeHandlerMonitor,MODULE
from guard_sglang.native_c.native_handler import prepare_handler
source=Path(sys.argv[4]);body=source.read_bytes()
def find(code):
    if code.co_qualname=='TokenizerManager._init_req_state':return code
    for item in code.co_consts:
        if type(item) is types.CodeType:
            found=find(item)
            if found is not None:return found
code=find(compile(body,str(source),'exec',dont_inherit=True,optimize=0))
module=types.ModuleType(MODULE);module.__file__=str(source)
class Stats:
    def __init__(self,**kwargs):pass
    def set_created_time(self,value):pass
module.__dict__.update(asyncio=asyncio,APIServerReqTimeStats=Stats,ReqState=lambda *args:SimpleNamespace())
module.TokenizerManager=type('TokenizerManager',(),{'_init_req_state':types.FunctionType(code,vars(module),argdefs=(None,))})
sys.modules[MODULE]=module
owner=object.__new__(module.TokenizerManager);owner.enable_trace=False;owner.disaggregation_mode=None;owner.rid_to_state={}
handler_prepared=prepare_handler(http)
if cfg.get('wire'):
    from guard_sglang.native_c.native_handler import prepare_recording,recording_reader
    import uuid
    handler_assets,wire_prepared=prepare_recording(http,uuid.uuid4().hex)
    Path(wire_prepared['data_directory']).mkdir(mode=0o700)
    for name,data in handler_assets.items():(root/name).write_bytes(data)
    handler_bootstrap=runpy.run_path('/guard-lifecycle/native-handler-bootstrap.py')
    handler_session=handler_bootstrap['install'](witness)
    handler=handler_session.monitor
else:
    handler=NativeHandlerMonitor(cfg['native']['version'],witness,code_digest=base.code_digest)
    assert handler.start()
'''

CHILD=AUTH_CHILD.replace("method='GET',path='/get_model_info'","method='POST',path='/v1/completions'")
CHILD=CHILD.replace("auth=importlib.import_module('sglang.srt.utils.auth')", "auth=importlib.import_module('sglang.srt.utils.auth')\n"+PROJECTION)
CHILD=CHILD.replace("@app.get('/get_model_info')","@app.post('/v1/completions')")
CHILD=CHILD.replace("async def owned_endpoint():entered.append(True);return {'EXAMPLE-control':True}",
    "async def owned_endpoint(request: __import__('fastapi').Request):\n    entered.append(True)\n    obj=SimpleNamespace(received_time=0,rid='EXAMPLE-owned-'+str(len(entered)),is_single=True)\n    owner._init_req_state(obj,request)\n    return {'EXAMPLE-control':True}")
CHILD=CHILD.replace("'method':'GET'","'method':'POST'").replace("'/get_model_info'","'/v1/completions'").replace("b'/get_model_info'","b'/v1/completions'")
CHILD=CHILD.replace("asyncio.run(run())", """if cfg.get('automatic'):
    handler_bootstrap['attach_first_request'](app,handler_session,witness,base,namespace['api'])
asyncio.run(run())""")
CHILD=CHILD.replace("ref=namespace['seal_http']();raw=(Path(native['data_directory'])/ref['name']).read_bytes()", """if cfg.get('automatic'):
    assert not handler_session.cleanup_failed
    raw=handler_session.http_raw
    assert raw is not None
else:
    ref=namespace['seal_http']();raw=(Path(native['data_directory'])/ref['name']).read_bytes()""")
CHILD=CHILD.replace("out=Path(sys.argv[3]);out.write_bytes(raw)","""out=Path(sys.argv[3]);out.write_bytes(raw)
if cfg.get('wire'):
    if cfg.get('automatic'):
        # Exact published snapshot, never reseal/re-run the selected request.
        wire_raw=next(Path(wire_prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
        snapshot=json.loads(wire_raw.splitlines()[1])['payload']
        out.with_suffix('.handler.json').write_bytes(canonical_json(snapshot))
    else:out.with_suffix('.handler.json').write_bytes(handler_session.finish(raw))
    out.with_suffix('.wire-prepared.json').write_bytes(canonical_json(wire_prepared))
    import subprocess
    capture=subprocess.run([sys.executable,'-c',recording_reader(wire_prepared,http)],capture_output=True,timeout=5)
    assert capture.returncode==0,capture.stderr.decode()
    out.with_suffix('.capture.json').write_bytes(capture.stdout)
else:out.with_suffix('.handler.json').write_bytes(handler.seal(raw))
out.with_suffix('.handler-prepared.json').write_bytes(canonical_json(handler_prepared))""")

def originals(tmp_path,version,mode,*,wire=False,automatic=False):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    assets,native=prepare_native_auth(version,uuid.uuid4().hex)
    Path('/guard-lifecycle/data').mkdir(mode=0o700,exist_ok=True)
    directory=Path(native['data_directory']);directory.mkdir(mode=0o700)
    for name,raw in assets.items():(Path('/guard-lifecycle')/name).write_bytes(raw)
    source=tmp_path/'source';p=source/'sglang/srt/utils/auth.py';p.parent.mkdir(parents=True)
    p.write_bytes(Path(__file__).with_name('test_native_c_auth_source.py.txt').read_bytes())
    config=tmp_path/'configuration.json';config.write_bytes(canonical_json({'env':env.model_dump(mode='json'),'policy':pol.model_dump(mode='json'),'native':native,'mode':mode,'wire':wire,'automatic':automatic}))
    out=tmp_path/'http.json'
    tokenizer=Path(__file__).with_name('test_native_c_tokenizer_'+version.replace('.','_')+'.py.txt')
    result=subprocess.run([sys.executable,'-X','utf8','-c',CHILD,str(config),str(source),str(out),str(tokenizer)],capture_output=True,timeout=15)
    assert result.returncode==0,(result.stdout+result.stderr).decode()
    return env,pol,next(directory.glob('pid-*.jsonl')).read_bytes(),native,out.read_bytes(),json.loads(out.with_suffix('.prepared.json').read_bytes()),out.with_suffix('.client.json').read_bytes(),out.with_suffix('.handler.json').read_bytes(),json.loads(out.with_suffix('.handler-prepared.json').read_bytes())

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['allow','deny','clone','missing','extra'])
def test_actual_same_scope_function_return_or_bounded_denial(version,mode,tmp_path):
    env,pol,native,np,http,hp,client,handler,prepared=originals(tmp_path,version,mode)
    result=join_native_handler(native,np,http,hp,handler,prepared,client,env=env,policy=pol)
    assert result['normal_native_handler_return_observed']==(mode=='allow')
    assert result['denied_selected_handler_not_called']==(mode=='deny')
    assert not result['actual_actor_role_verified'] and not result['worker_effect_verified']
    assert not result['independent_receipt_verified'] and not result['whole_check_verified']
    for secret in (b'EXAMPLE-ONLY-API-KEY',b'EXAMPLE-owned',b'7'*32,b'EXAMPLE-control'):
        assert secret not in handler
    if mode=='clone':assert json.loads(handler)['accounting']['unmatched_selected_calls']==1

def test_original_hash_scope_and_false_authority_are_not_self_asserted(tmp_path):
    env,pol,native,np,http,hp,client,raw,prepared=originals(tmp_path,'0.5.23','allow')
    changed=json.loads(raw);changed['worker_effect_verified']=True
    with pytest.raises(ValueError,match='ORIGINAL_INVALID'):parse_handler(canonical_json(changed),prepared,http,hp)
    changed=json.loads(http);changed['observed_request_header_sha256']='f'*64
    with pytest.raises(ValueError,match='ORIGINAL_INVALID'):parse_handler(raw,prepared,canonical_json(changed),hp)
    changed=json.loads(raw);changed['accounting']['unmatched_selected_calls']=1
    assert not parse_handler(canonical_json(changed),prepared,http,hp)['same_scope_handler_return_observed']
    changed=json.loads(raw);changed['events'][0]['monotonic_ns']=0
    assert not parse_handler(canonical_json(changed),prepared,http,hp)['same_scope_handler_return_observed']
    changed=json.loads(raw);changed['started_ns']=changed['events'][0]['monotonic_ns']
    assert not parse_handler(canonical_json(changed),prepared,http,hp)['same_scope_handler_return_observed']
    hp['scope']['attempt_sha256']='f'*64
    with pytest.raises(ValueError,match='HTTP_PREPARATION_REQUIRED'):prepare_handler(hp)

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['allow','deny'])
def test_original_writer_bootstrap_and_actual_separate_protected_reader(version,mode,tmp_path):
    env,pol,native,np,http,hp,client,raw,prepared=originals(tmp_path,version,mode,wire=True)
    wire_prepared=json.loads((tmp_path/'http.wire-prepared.json').read_bytes())
    packet=json.loads((tmp_path/'http.capture.json').read_bytes())
    projection,originals_by_name=project_capture(packet,wire_prepared,http,hp)
    assert projection['all_current_process_contexts_verified'] and projection['all_source_recordings_complete']
    assert packet['reader_context']['pid']!=hp['scope']['context']['pid']
    assert len(originals_by_name)==1
    _,summary,handler_raw=parse_recording(next(iter(originals_by_name.values())),wire_prepared,http,hp)
    assert handler_raw==raw and summary['same_scope_handler_return_observed']==(mode=='allow')
    packet['reader_context']['boot_sha256']='f'*64
    assert not project_capture(packet,wire_prepared,http,hp)[0]['all_current_process_contexts_verified']

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exclusive_post_collection_inbox_hashes_scope_and_no_resend(version,tmp_path):
    from guard.models import sha256_hex
    from guard_sglang.native_c.native_handler_role import stage_bundle,read_bundle,prepare_inputs,NAMES
    env,pol,native,np,http,hp,client,raw,prepared=originals(tmp_path,version,'allow',wire=True)
    directory=tmp_path/'inbox';directory.mkdir(mode=0o700)
    http_path=tmp_path/'http-prepared.json';http_path.write_bytes(canonical_json(hp))
    scope={'plan_sha256':'a'*64,'target_sha256':'b'*64,'attempt_sha256':'c'*64}
    cfg={'profile':'sglang-role-native-handler-inbox/1','index':str(directory/'index.json'),
        'http_preparation':str(http_path),'http_preparation_sha256':sha256_hex(http_path.read_bytes()),'logical_id_sha256':'9'*64}
    bundle={'native_raw':native,'native_prepared':canonical_json(np),'http_raw':http,'http_prepared':http_path.read_bytes(),
        'client_raw':client,'handler_packet':(tmp_path/'http.capture.json').read_bytes(),'handler_prepared':(tmp_path/'http.wire-prepared.json').read_bytes()}
    assert prepare_inputs(cfg,scope=scope,env=env,policy=pol)==hp
    staged=stage_bundle(cfg,bundle,scope=scope,env=env,policy=pol)
    assert staged['staged'] and not staged['collection_verified'] and not staged['dispatch_performed']
    assert read_bundle(cfg,hp,scope=scope)==bundle
    with pytest.raises(FileExistsError):stage_bundle(cfg,bundle,scope=scope,env=env,policy=pol)
    changed={**scope,'attempt_sha256':'f'*64}
    with pytest.raises(ValueError,match='ATTEMPT_SCOPE_CHANGED'):prepare_inputs(cfg,scope=changed,env=env,policy=pol)
    with pytest.raises(ValueError,match='INBOX_SCOPE_CHANGED'):read_bundle(cfg,hp,scope=changed)
    (directory/NAMES['native_raw']).write_bytes(b'EXAMPLE-changed-original')
    with pytest.raises(ValueError):read_bundle(cfg,hp,scope=scope)

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_first_request_closes_its_original_without_changing_later_normal_requests(version,tmp_path):
    env,pol,native,np,http,hp,client,raw,prepared=originals(tmp_path,version,'extra',wire=True,automatic=True)
    result=join_native_handler(native,np,http,hp,raw,prepared,client,env=env,policy=pol)
    assert result['normal_native_handler_return_observed']
    assert json.loads(http)['matching_request_candidates']==1
    assert json.loads(raw)['accounting']['calls']==1
    assert not result['actual_actor_role_verified'] and not result['whole_check_verified']

def test_native_observer_never_executes_foreign_dictionary_property():
    from guard_sglang.native_c.native_handler_monitor import fields
    called=[]
    class Foreign:
        @property
        def __dict__(self):called.append(True);return {'scope':{'EXAMPLE':True}}
    assert fields(Foreign())=={} and called==[]

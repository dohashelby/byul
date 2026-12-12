"""Actual local setup/handler code events, EXAMPLE dependencies only.

No engine/module insertion, server, network or deployment. In-memory original
transport is not POSIX/actor/source authority; original Guard graph is real.
"""
from copy import deepcopy
from pathlib import Path
import json,sys,time,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c import response_native as native,response_native_mailbox as mailbox,response_native_hook as hook
from guard_sglang.native_c import response_startup as startup,response_startup_agent as agent
from guard_sglang.native_c.response_startup_execution import StartupNativeResponseContentExecutor,review_startup_native_response_report,native_response_executor
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor
from guard_sglang.native_b import source_provenance,renderer_provenance
from guard_sglang.native_c import native_handler_monitor
from guard.adapters import vllm_lifecycle_sensor as base
from test_native_c_response_mailbox import setup
from test_native_c_response_native import fixture,dispatch
from test_native_c_response_execution import example,produce


def startup_trace(tmp_path,version,p,env,old,c,table,boot):
    assets,request=startup.prepare_native_response_startup(env,endpoint=p['endpoint'],output_directory=boot['output_directory'],
        startup_output_directory='/guard-lifecycle/data/'+'e'*32)
    assert len(assets)==13 and request['native_bootstrap']['input_kind']=='FIELD_CANDIDATE'
    request['native_bootstrap']=deepcopy(boot)
    request['native_bootstrap_sha256']=sha256_hex(canonical_json(boot))
    agent.validate_request(request)
    module=table['sglang.srt.entrypoints.http_server'];root=compile(Path(module.__file__).read_bytes(),module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    code=next(x for x in root.co_consts if type(x) is types.CodeType and x.co_qualname==hook.POINT)
    fn=types.FunctionType(code,vars(module));setattr(module,hook.POINT,fn)
    module.app=types.SimpleNamespace(middleware_stack=None,user_middleware=[])
    module._GlobalState=types.SimpleNamespace;module.set_global_state=lambda state:None
    module.get_serving=lambda:types.SimpleNamespace(tokenizer_worker_num=1,api_key=None,admin_api_key=None)
    module.get_observability=lambda:types.SimpleNamespace(enable_metrics=False)
    module.app_has_admin_force_endpoints=lambda app:False
    original_error=RuntimeError('EXAMPLE-original-after-selected-setup-line')
    def stop(server_args):raise original_error
    module.set_uvicorn_logging_configs=stop;received=[];failed=[];holder={}
    def capture(app):
        observed=time.monotonic_ns()
        # Unit composition: this existing EXAMPLE controller is returned. The
        # production agent calls original install_deferred on actual app here.
        received.append(canonical_json(agent.recording(request,holder['hook'],c,
            observed_ns=observed,attached_ns=time.monotonic_ns())))
        return c
    h=hook.SetupHook(boot,api=native._API,base=base,provenance=source_provenance,renderer=renderer_provenance,
        field_helper=native_handler_monitor,on_ready=capture,on_error=lambda:failed.append(True),
        module_table=table,context_reader=old.context_reader,file_reader=old.reader)
    holder['hook']=h;h.start()
    try:
        with pytest.raises(RuntimeError) as caught:fn(types.SimpleNamespace(),types.SimpleNamespace(),None,None,[{}],None,None,None)
    finally:h.abort()
    assert caught.value is original_error and not failed and len(received)==1 and h.seen==1
    assert sys.monitoring.get_tool(5) is None
    return request,received[0]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_setup_trace_precedes_same_process_native_handler_and_option_events_without_private_values(tmp_path,version):
    p,boot,c,app,files,read,write,table,old=setup(tmp_path,version);env,*_=example(tmp_path,version)
    request,raw=startup_trace(tmp_path,version,p,env,old,c,table,boot)
    with startup.open_native_startup_session(p,request=request,read_startup=lambda *a,**k:raw,read=read,write=write) as collect:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-startup','max_tokens':1,'return_token_ids':True})
        native_raw=collect(p)
    review=startup.correlate_startup_native(raw,native_raw,request=request,armed_raw=collect.armed_original,prepared=p)
    assert review['same_process_startup_before_native_observation'] and not review['server_ready_verified']
    assert not review['actual_actor_authority_verified'] and not review['whole_check_verified']
    assert b'EXAMPLE-private-startup' not in raw+native_raw
    for field in ['bootstrap_sha256','arm_sha256']:
        damaged=json.loads(collect.armed_original);damaged[field]='0'*64
        with pytest.raises(ValueError,match='ARMED_OR_CASE_CHANGED'):
            startup.correlate_startup_native(raw,native_raw,request=request,armed_raw=canonical_json(damaged),prepared=p)
    damaged=json.loads(native_raw);damaged['sources_before']['http']['source_file_identity'][1]+=1
    with pytest.raises(ValueError,match='SOURCE_INSTANCE_CHANGED'):
        startup.correlate_startup_native(raw,canonical_json(damaged),request=request,armed_raw=collect.armed_original,prepared=p)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','context','line','order'])
def test_missing_or_other_process_startup_original_cannot_arm_or_dispatch(tmp_path,version,damage):
    p,boot,c,app,files,read,write,table,old=setup(tmp_path,version);env,*_=example(tmp_path,version)
    request,raw=startup_trace(tmp_path,version,p,env,old,c,table,boot)
    if damage!='missing':
        value=json.loads(raw)
        if damage=='context':value['context']['start_ticks']+=1
        elif damage=='line':value['setup_line']+=1
        else:value['setup_callback_ns']=value['attachment_return_ns']+1
        raw=canonical_json(value)
    with pytest.raises(ValueError):
        with startup.open_native_startup_session(p,request=request,read_startup=lambda *a,**k:None if damage=='missing' else raw,
                read=read,write=write,timeout=.01):raise AssertionError('must not enter request context')
    assert mailbox.ARM not in files and c.monitor is None


def test_startup_wait_does_not_silently_shorten_existing_native_close_budget(tmp_path,monkeypatch):
    p,boot,c,app,files,read,write,table,old=setup(tmp_path,'0.5.23');env,*_=example(tmp_path,'0.5.23')
    request,raw=startup_trace(tmp_path,'0.5.23',p,env,old,c,table,boot);observed=[];original=native.open_native_session
    def open_native(*args,**kwargs):observed.append(kwargs['timeout']);return original(*args,**kwargs)
    proxy=types.SimpleNamespace(**vars(native));proxy.open_native_session=open_native
    ticks=iter([0.,5.,5.]);monotonic=lambda:next(ticks,5.)
    monkeypatch.setattr(startup,'native',proxy)
    monkeypatch.setattr(startup,'time',types.SimpleNamespace(monotonic=monotonic,sleep=time.sleep))
    with startup.open_native_startup_session(p,request=request,read_startup=lambda *a,**k:raw,read=read,write=write,timeout=30):pass
    assert observed==[30] and c.state=='ABORTED' and sys.monitoring.get_tool(5) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('missing_artifact',[None,startup.ARTIFACT,startup.ARMED_ARTIFACT])
def test_startup_and_same_request_native_originals_reach_unchanged_Guard_EVD_RES_RPT(tmp_path,version,missing_artifact):
    class Executor(ObservedResponseContentExecutor):
        def __init__(self,config,**kwargs):self.saved_config=config;super().__init__(config,**kwargs)
        def run(self,check,env,values,adapter,workdir):
            p=self.prepare(check,env,values)[3]
            # Reuse protocol fixture composition with exact selected preparation.
            old,wrapped,table=fixture(tmp_path,version,p)
            assets,boot=native.prepare_native_response_bootstrap(env,endpoint=p['endpoint'],output_directory='/guard-lifecycle/data/'+'b'*32)
            boot['input_kind']='EXAMPLE';files={}
            def read_local(name):return files.get(name)
            def put_local(name,raw):assert name not in files;files[name]=raw
            def publish(m):
                raw=m.seal();name='response-native-'+m.scope_sha256+'.json';put_local(name,raw)
                return {'name':name,'sha256':sha256_hex(raw),'bytes':len(raw),'producer_authenticated':False}
            c=mailbox.DeferredController(boot,api=native._API,base=base,bounded=native.bounded,
                context_reader=old.context_reader,make_monitor=lambda scope:native.ResponseNativeMonitor(scope,module_table=table,
                    context_reader=old.context_reader,file_reader=old.reader),publish=publish,read=read_local,write=put_local)
            app=mailbox.DeferredMiddleware(wrapped.app,controller=c)
            def read(name,limit,*,timeout):c.poll_once();return files.get(name)
            def write(name,raw,*,timeout):put_local(name,raw);c.poll_once()
            request,raw=startup_trace(tmp_path,version,p,env,old,c,table,boot)
            world=self.runner.__self__;previous=world.backend
            class Backend:
                def handle(self,origin,request):
                    _,messages=dispatch(app,p['endpoint'],request['body']);body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':messages[0]['status'],'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend()
            try:
                with startup.open_native_startup_session(p,request=request,read_startup=lambda *a,**k:raw,read=read,write=write) as collect:
                    selected=native_response_executor(self.saved_config,collect_native=collect,runner=self.runner,environ={})
                    assert type(selected) is StartupNativeResponseContentExecutor
                    return selected.run(check,env,values,adapter,workdir)
            finally:
                world.backend=previous
                if c.monitor and not c.monitor.closed:c.monitor.abort()
    store,evd,result,report,_,_=produce(tmp_path,version,endpoint='/v1/completions',executor_class=Executor,
        artifact_transform=lambda name,raw:None if name==missing_artifact else raw)
    if missing_artifact:
        with pytest.raises(ValueError):review_startup_native_response_report(store,report.ref(),evd.ref())
        return
    reviewed=review_startup_native_response_report(store,report.ref(),evd.ref())
    assert reviewed['startup_correlation']['same_process_startup_before_native_observation']
    options = reviewed["option_application_review"]
    assert options["schema"] == "guard-sglang-response-native-option-application-review/1"
    assert options["whole_check_verified"] is False
    case=next(c for c in reviewed['native_review']['cases'] if c['case']=='option:return_token_ids')
    assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not reviewed['actual_native_consumption_qualified'] and not reviewed['whole_check_verified']


def test_startup_agent_assets_are_stdlib_only_and_native_directory_cannot_be_reused(tmp_path):
    import ast,subprocess
    env,_,_,_,world,cfg=example(tmp_path,'0.5.23')
    from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
    assert type(native_response_executor(cfg,collect_native=lambda p:b'',runner=world.runner,environ={})) is NativeResponseContentExecutor
    with pytest.raises(ValueError):native_response_executor(cfg,collect_native={'startup':True},runner=world.runner,environ={})
    assert not world.calls
    args=dict(endpoint='/v1/completions',output_directory='/guard-lifecycle/data/'+'a'*32)
    with pytest.raises(ValueError):startup.prepare_native_response_startup(env,startup_output_directory=args['output_directory'],**args)
    assets,request=startup.prepare_native_response_startup(env,startup_output_directory='/guard-lifecycle/data/'+'b'*32,**args)
    assert len(assets)==13
    for node in ast.walk(ast.parse(assets[agent.NAME])):
        if isinstance(node,ast.Import):assert all(x.name.split('.')[0] in sys.stdlib_module_names for x in node.names)
        if isinstance(node,ast.ImportFrom):assert node.level==0 and node.module.split('.')[0] in sys.stdlib_module_names
    source=tmp_path/agent.NAME;source.write_bytes(assets[agent.NAME]);packet=tmp_path/'startup.json';packet.write_bytes(canonical_json(request))
    script="import sys,types,json; from pathlib import Path; m=types.ModuleType('_private'); m.__file__=sys.argv[1]; exec(compile(Path(sys.argv[1]).read_bytes(),sys.argv[1],'exec'),vars(m)); m.validate_request(json.loads(Path(sys.argv[2]).read_bytes())); assert not any(k.split('.')[0] in {'guard','guard_sglang','sglang','torch','pydantic'} for k in sys.modules); print('stdlib-only startup metadata')"
    result=subprocess.run([sys.executable,'-I','-S','-c',script,str(source),str(packet)],capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and result.stdout.strip()=='stdlib-only startup metadata'

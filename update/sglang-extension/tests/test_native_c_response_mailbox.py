"""Exact local source events and one-shot private protocol, all EXAMPLE.

Memory control callbacks do not prove POSIX permissions/independent arrival.
No sys.modules insertion, real server, source service restart or network.
"""
from copy import deepcopy
from pathlib import Path
import json,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as base
from guard.runtime import bounded
from guard_sglang.native_c import response_native as native,response_native_mailbox as mailbox,response_native_hook as hook
from guard_sglang.native_b import source_provenance,renderer_provenance
from guard_sglang.native_c import native_handler_monitor
from guard_sglang.native_c.response_native_review import review_native_response_recording
from test_native_c_response_native import prepared,fixture,dispatch,wire
from test_native_c_response_execution import example


def setup(tmp_path,version):
    env,*_=example(tmp_path,version);p=prepared(tmp_path,version);old,app,table=fixture(tmp_path,version,p)
    assets,boot=native.prepare_native_response_bootstrap(env,endpoint=p['endpoint'],output_directory='/guard-lifecycle/data/'+'b'*32)
    assert 'response-native-mailbox.py' in assets and 'response-native-hook.py' in assets and 'case_preparation' not in boot
    boot['input_kind']='EXAMPLE';files={}
    def read(name):return files.get(name)
    def write(name,raw):
        assert name not in files;files[name]=raw
    def make_monitor(scope):return native.ResponseNativeMonitor(scope,module_table=table,context_reader=old.context_reader,file_reader=old.reader)
    def publish(m):
        raw=m.seal();name='response-native-'+m.scope_sha256+'.json';write(name,raw)
        return {'name':name,'sha256':sha256_hex(raw),'bytes':len(raw),'producer_authenticated':False}
    c=mailbox.DeferredController(boot,api=native._API,base=base,bounded=bounded,context_reader=old.context_reader,
        make_monitor=make_monitor,publish=publish,read=read,write=write)
    app=mailbox.DeferredMiddleware(app.app,controller=c)
    def remote_read(name,limit,*,timeout):
        assert 0<timeout<=30;c.poll_once();raw=files.get(name)
        assert raw is None or len(raw)<=limit
        return raw
    def remote_write(name,raw,*,timeout):write(name,raw);c.poll_once()
    return p,boot,c,app,files,remote_read,remote_write,table,old


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preinstalled_observer_arms_after_setup_and_same_worker_closes_exact_original_for_open_native(tmp_path,version):
    p,boot,c,app,files,read,write,table,old=setup(tmp_path,version)
    assert c.monitor is None and sys.monitoring.get_tool(5) is None
    # Existing app can be called before arming; its semantics remain original.
    dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-unobserved','max_tokens':1})
    with native.open_native_session(p,bootstrap=boot,read=read,write=write) as collect:
        assert c.state=='ARMED' and c.monitor.prepared['case_preparation_sha256']==sha256_hex(canonical_json(p))
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-observed','max_tokens':1,'return_token_ids':True})
        raw=collect(p)
        with pytest.raises(ValueError,match='REPLAY'):collect(p)
    assert c.state=='DONE' and sys.monitoring.get_tool(5) is None
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    assert len(packet['rows'])==1 and review['input_kind']=='EXAMPLE'
    assert review['cases'][0]['native_handler_conversion_builder_complete']
    assert review['cases'][0]['scoped_internal_option_application_observed'] and not review['whole_check_verified']
    assert b'EXAMPLE-private-observed' not in b''.join(files.values()) and b'EXAMPLE-private-unobserved' not in b''.join(files.values())
    assert all(k not in sys.modules for k in table)


def test_changed_arm_stale_directory_and_original_caller_exception_are_not_hidden(tmp_path):
    p,boot,c,app,files,read,write,*_=setup(tmp_path,'0.5.23')
    error=RuntimeError('EXAMPLE-original-caller-error')
    with pytest.raises(RuntimeError) as caught:
        with native.open_native_session(p,bootstrap=boot,read=read,write=write):raise error
    assert caught.value is error and c.state=='ABORTED' and c.monitor.closed
    assert mailbox.DONE not in files
    with pytest.raises(ValueError,match='FRESH_CONTROL_DIRECTORY'):
        mailbox.DeferredController(boot,api=native._API,base=base,bounded=bounded,context_reader=lambda:json.loads(files[mailbox.READY])['context'],
            read=lambda name:files.get(name),write=lambda n,r:None)


def test_changed_control_cannot_close_or_replay_another_case(tmp_path):
    p,boot,c,app,files,read,write,*_=setup(tmp_path,'0.5.23')
    with native.open_native_session(p,bootstrap=boot,read=read,write=write) as collect:
        changed=json.loads(files[mailbox.ARM]);changed['context']['time_offsets_sha256']='0'*64
        files[mailbox.ARM]=canonical_json(changed);c.poll_once()
        assert c.state=='FAILED' and c.monitor.closed and mailbox.DONE not in files
        with pytest.raises(ValueError,match='SETUP_OR_CONTROL_FAILED'):collect(p)
    assert sys.monitoring.get_tool(5) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('seal_present',[False,True])
def test_existing_close_grace_bounds_an_inflight_example_even_after_seal_is_received(tmp_path,version,seal_present,monkeypatch):
    p,boot,c,app,files,read,write,*_=setup(tmp_path,version)
    with native.open_native_session(p,bootstrap=boot,read=read,write=write):
        # State-machine calibration only: no request/handler event is invented.
        c.monitor.active=1
        if seal_present:
            files[mailbox.SEAL]=canonical_json({'schema':'guard-sglang-response-native-control/1',
                'bootstrap_sha256':c.boot_sha,'context':c.context,'action':'seal',
                'arm_sha256':c.arm_sha,'scope_sha256':c.monitor.scope_sha256})
        try:
            c.poll_once();assert c.state=='ARMED' and mailbox.DONE not in files
            original=mailbox.time
            monkeypatch.setattr(mailbox,'time',types.SimpleNamespace(monotonic=original.monotonic,sleep=original.sleep,
                monotonic_ns=lambda:c.monitor.prepared['end_ns']+31*10**9))
            c.poll_once()
            assert c.state=='FAILED' and c.monitor.closed
            assert mailbox.ERROR in files and mailbox.DONE not in files and not c.monitor.rows
            assert sys.monitoring.get_tool(5) is None
        finally:c.monitor.active=0


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('field',['end_ns','max_requests'])
def test_armed_original_must_keep_exact_selected_bootstrap_window_and_request_budget_before_dispatch(tmp_path,version,field):
    p,boot,c,app,files,read,write,*_=setup(tmp_path,version)
    def changed_read(name,limit,*,timeout):
        raw=read(name,limit,timeout=timeout)
        if name==mailbox.ARMED and raw is not None:
            value=json.loads(raw);value['preparation'][field]-=1
            value['scope_sha256']=sha256_hex(canonical_json(value['preparation']))
            return canonical_json(value)
        return raw
    entered=False
    with pytest.raises(ValueError,match='CURRENT_WORKER_SCOPE_CHANGED'):
        with native.open_native_session(p,bootstrap=boot,read=changed_read,write=write):entered=True
    assert not entered and c.state=='ABORTED' and mailbox.DONE not in files
    assert c.monitor.closed and not c.monitor.rows and sys.monitoring.get_tool(5) is None


def test_deferred_assets_remain_stdlib_and_wrong_environment_never_arms(tmp_path):
    import ast
    env,*_=example(tmp_path,'0.5.23');assets,boot=native.prepare_native_response_bootstrap(env,endpoint='/v1/completions',output_directory='/guard-lifecycle/data/'+'c'*32)
    assert len(assets)==12 and boot['input_kind']=='FIELD_CANDIDATE'
    for name,raw in assets.items():
        if name.endswith('.py'):
            for node in ast.walk(ast.parse(raw)):
                if isinstance(node,ast.Import):assert all(a.name.split('.')[0] in sys.stdlib_module_names for a in node.names)
                if isinstance(node,ast.ImportFrom):assert node.level==0 and node.module.split('.')[0] in sys.stdlib_module_names
    p,cal,c,app,files,read,write,*_=setup(tmp_path,'0.5.23')
    other=deepcopy(p);other['environment_ref']['sha256']='0'*64
    with pytest.raises(ValueError,match='SELECTED_CASE_CHANGED'):
        with native.open_native_session(other,bootstrap=cal,read=read,write=write):pass
    assert mailbox.ARM not in files and c.monitor is None


@pytest.mark.parametrize('name,limit',[('../response-native-ready.json',1024),('unselected.json',1024),
    (mailbox.READY,128*1024+1),('response-native-'+'a'*64+'.json',512*1024+1)])
def test_public_private_reader_rejects_unselected_names_and_budgets_before_opening_any_directory(name,limit):
    class UnusedBase:
        def _open_directory(self,*args):raise AssertionError('must not open')
    with pytest.raises(ValueError,match='CONTROL_FILE_SCOPE_REQUIRED'):
        mailbox.read_metadata(UnusedBase(),'/guard-lifecycle/data/'+'b'*32,name,limit=limit)
    with pytest.raises(ValueError,match='CONTROL_FILE_SCOPE_REQUIRED'):
        mailbox.write_metadata(UnusedBase(),'/guard-lifecycle/data/'+'b'*32,name,
            b'x'*(128*1024+1) if name==mailbox.READY else b'{}')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_setup_line_hook_after_native_middleware_never_replaces_original_function_or_exception(tmp_path,version):
    p,boot,c,app,files,read,write,table,old=setup(tmp_path,version)
    module=table['sglang.srt.entrypoints.http_server'];raw=Path(module.__file__).read_bytes();root=compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    code=next(x for x in root.co_consts if type(x) is types.CodeType and x.co_qualname==hook.POINT)
    fn=types.FunctionType(code,vars(module));setattr(module,hook.POINT,fn)
    actual_app=types.SimpleNamespace(middleware_stack=None,user_middleware=[]);module.app=actual_app
    module._GlobalState=types.SimpleNamespace;module.set_global_state=lambda state:None
    module.get_serving=lambda:types.SimpleNamespace(tokenizer_worker_num=1,api_key=None,admin_api_key=None)
    module.get_observability=lambda:types.SimpleNamespace(enable_metrics=False)
    module.app_has_admin_force_endpoints=lambda app:False
    error=RuntimeError('EXAMPLE-original-logging-call')
    def stop(server_args):raise error
    module.set_uvicorn_logging_configs=stop;ready=[];failed=[]
    h=hook.SetupHook(boot,api=native._API,base=base,provenance=source_provenance,renderer=renderer_provenance,
        field_helper=native_handler_monitor,on_ready=lambda app:ready.append(app),on_error=lambda:failed.append(True),
        module_table=table,context_reader=old.context_reader,file_reader=old.reader).start()
    try:
        with pytest.raises(RuntimeError) as caught:fn(types.SimpleNamespace(),types.SimpleNamespace(),None,None,[{}],None,None,None)
    finally:h.abort()
    assert caught.value is error and ready==[actual_app] and not failed and h.seen==1
    assert actual_app.is_single_tokenizer_mode is True and vars(module)[hook.POINT] is fn
    assert sys.monitoring.get_tool(5) is None

"""Exact pure auth utility through the checked loader; no engine/torch/GPU."""
import ast
import asyncio
from copy import deepcopy
import hashlib
import importlib.machinery
import os
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_audit_auth_sensor as sensor
from guard.adapters import sglang_model_selection_sensor as model_sensor
from guard.adapters.sglang_audit_auth_preparation import candidate_session,release,validate_session
from guard.adapters.sglang_audit_auth_recording import parse_recording
from tests.builders import ROOT
from tests.test_sglang_graph_observation import wire,CONTEXT

PRIVATE='EXAMPLE-credential-never-persist'


def fixture(tmp_path,monkeypatch,version,slot,*,bundle=None):
    assets,private,prepared=candidate_session(version,slot) if bundle is None else bundle
    modules={}
    for name,file in (('base','vllm_lifecycle_sensor.py'),('helper','sglang_request_identity_sensor.py')):
        path=ROOT/'src/guard/adapters'/file;module=types.ModuleType('_EXAMPLE_audit_'+name+'_'+slot);module.__file__=str(path)
        exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(module));modules[name]=module
    def dependency(path,digest):
        raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw
    base,helper=modules['base'],modules['helper'];helper._dependency=dependency
    sensor.configure(base,release(version),private[sensor.paths(slot)[1]],helper,model_sensor,slot)
    context={**CONTEXT,'pid':os.getpid()}
    class Writer:
        fd=None;closed=False
        def __init__(self):self.events=[]
        def write(self,event,payload):self.events.append((event,deepcopy(payload)))
    observer=base.Observer({'session':prepared['session']},'a'*64);observer.writer=writer=Writer()
    base._OBSERVER,base.SESSION_SEALED=observer,False
    # Auth utility has only stdlib imports. Execute its complete official bytes
    # rather than an engine stub. The HTTP server is an explicit ASGI fixture;
    # its source bytes/AST are checked separately and no physical proof is made.
    path=ROOT/'tests/fixtures'/('sglang-'+version)/'auth.py'
    auth=types.ModuleType(sensor.AUTH);monkeypatch.setitem(sys.modules,sensor.AUTH,auth)
    base.CheckedLoader(sensor.AUTH,importlib.machinery.SourceFileLoader(sensor.AUTH,str(path)),observer).exec_module(auth)
    metadata=release(version)['sources'][sensor.HTTP.replace('.','/')+'.py']
    observer.modules[sensor.HTTP]={'source_sha256':metadata['sha256'],'code_sha256':'c'*64}
    observer.emit('MODULE',{'module':sensor.HTTP,'verified':True,**observer.modules[sensor.HTTP]})
    return assets,private,prepared,base,helper,observer,writer,auth,context


def recording(prepared,events,context):
    settings,keyfile,_=sensor.paths(prepared['slot'])
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':prepared['source_commit_claim'],
        'session':prepared['session'],'settings_sha256':prepared['assets'][settings]['sha256'],
        'sensor_sha256':prepared['assets']['guard_audit_auth_sensor.py']['sha256'],'context':context,
        'producer_authenticated':False,'key_sha256':prepared['private_files'][keyfile]['sha256'],
        'catalog_sha256':sensor.CATALOG_SHA256,'audit_slot':prepared['slot']}
    return wire([('START',header),*events,('END',{'reason':'SEALED'})])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_auth_and_http_bytes_and_native_auth_ast(version):
    row=release(version)
    for path,metadata in row['sources'].items():
        raw=(ROOT/'tests/fixtures'/('sglang-'+version)/Path(path).name).read_bytes()
        assert len(raw)==metadata['size'] and hashlib.sha256(raw).hexdigest()==metadata['sha256']
        if path.endswith('/auth.py'):
            for name in ('decide_request_auth','add_api_key_middleware'):
                node,=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name]
                assert not node.decorator_list
                assert hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest()==row['points']['auth.'+name]['ast_sha256']


@pytest.mark.parametrize('version,slot',[(v,s) for v in ('0.5.22','0.5.23') for s in sensor.SLOTS])
def test_native_allowed_denied_witnesses_preserve_result_and_read_no_credentials(tmp_path,monkeypatch,version,slot):
    assets,private,prepared,base,helper,observer,writer,auth,context=fixture(tmp_path,monkeypatch,version,slot)
    seen=[]
    async def app(scope,receive,send):
        for supplied in (PRIVATE,'EXAMPLE-invalid-credential'):
            result=auth.decide_request_auth(method='POST',path='/v1/completions',authorization_header='Bearer '+supplied,
                api_key=PRIVATE,admin_api_key=None,auth_level=auth.AuthLevel.NORMAL)
            seen.append(result.allowed)
        await send({'type':'http.response.body','body':b'EXAMPLE-output','more_body':False})
    async def receive():return {'type':'http.request','body':b'EXAMPLE-body'}
    async def send(message):pass
    rid=sensor.paths(slot)[2]+'a'*32+'-before'
    asyncio.run(helper.Middleware(app)({'type':'http','method':'POST','path':'/v1/completions',
        'headers':[(b'x-request-id',rid.encode()),(b'authorization',('Bearer '+PRIVATE).encode())]},receive,send))
    assert seen==[True,False]
    raw=recording(prepared,writer.events,context);rows,summary=parse_recording(raw,prepared)
    assert not summary['gaps'] and len(summary['auth_calls'])==2
    assert all(c['source_pair_verified'] for c in summary['auth_calls'])
    assert [c['auth_allowed'] for c in summary['auth_calls']]==seen
    assert all(not summary[k] for k in ('physical_process_binding_verified','producer_authenticated','principal_identity_verified',
        'audit_record_delivery_verified','copy_treatment_verified','whole_scope_complete'))
    assert all(s.encode() not in raw for s in (PRIVATE,'EXAMPLE-invalid-credential',rid,'EXAMPLE-output','EXAMPLE-body',private[sensor.paths(slot)[1]].decode()))
    assert validate_session(prepared)==assets


def test_foreign_context_and_native_exception_are_not_promoted(tmp_path,monkeypatch):
    assets,private,prepared,base,helper,observer,writer,auth,context=fixture(tmp_path,monkeypatch,'0.5.23','obs01')
    auth.decide_request_auth(method='POST',path='/v1/completions',authorization_header=None,
        api_key=None,admin_api_key=None,auth_level=auth.AuthLevel.NORMAL)
    assert not any(e=='SG_AUDIT_AUTH' for e,p in writer.events)
    error=ValueError('EXAMPLE-native-error');result=object()
    def native_return():return result
    def native_raise():raise error
    token=helper._REQUEST.set({'pid':os.getpid(),'closed':False,'request':'a'*64,'invocation':'b'*64,'scope_id':1})
    try:
        assert observer.wrap(sensor.AUTH,'auth.decide_request_auth',native_return)() is result
        with pytest.raises(ValueError) as caught:observer.wrap(sensor.AUTH,'auth.decide_request_auth',native_raise)()
        assert caught.value is error
    finally:helper._REQUEST.reset(token)
    assert [p['phase'] for e,p in writer.events if e=='SG_AUDIT_AUTH']==['CALL','RETURN','CALL','RAISE']


@pytest.mark.parametrize('fault',['key','slot','authority','chain','source'])
def test_closed_wire_rejects_changes_and_source_gap_is_not_success(tmp_path,monkeypatch,fault):
    assets,private,prepared,base,helper,observer,writer,auth,context=fixture(tmp_path,monkeypatch,'0.5.23','obs01')
    async def app(scope,receive,send):
        auth.decide_request_auth(method='POST',path='/v1/completions',authorization_header=None,api_key=PRIVATE,
            admin_api_key=None,auth_level=auth.AuthLevel.NORMAL)
    async def unused(*args):pass
    asyncio.run(helper.Middleware(app)({'type':'http','method':'POST','path':'/v1/completions',
        'headers':[(b'x-request-id',b'byul-obs01-auth-'+b'a'*32)]},unused,unused))
    events=deepcopy(writer.events)
    if fault=='authority':next(p for e,p in events if e=='SG_AUDIT_AUTH')['copy_treatment_verified']=True
    elif fault=='source':events=[(e,{'module':p['module'],'verified':False}) if e=='MODULE' else (e,p) for e,p in events]
    raw=recording(prepared,events,context)
    if fault=='key':raw=raw.replace(prepared['private_files'][sensor.paths('obs01')[1]]['sha256'].encode(),b'0'*64,1)
    elif fault=='slot':raw=raw.replace(b'"audit_slot":"obs01"',b'"audit_slot":"plt12"',1)
    elif fault=='chain':raw=raw.replace(b'"seq":1',b'"seq":9',1)
    if fault=='source':
        _,summary=parse_recording(raw,prepared);assert not any(c['source_pair_verified'] for c in summary['auth_calls'])
        assert 'audit_auth_call_source_unverified' in summary['gaps']
    else:
        with pytest.raises(ValueError):parse_recording(raw,prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_combined_slots_are_independent_and_cannot_be_swapped(version):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined,validate_session as validate_combined
    assets,private,prepared=combined(version,include_audit_auth=True,include_model_selection=True)
    assert prepared['schema'].endswith('/12') and validate_combined(prepared)==assets
    assert len(private)==6
    assert len({r['session'] for r in prepared['audit_auth'].values()}|{prepared['model_selection']['session']})==3
    changed=deepcopy(prepared);changed['audit_auth']['obs01']=deepcopy(changed['audit_auth']['plt12'])
    with pytest.raises(ValueError):validate_combined(changed)
    changed=deepcopy(prepared);changed['audit_auth']['obs01']['copy_treatment_verified']=True
    with pytest.raises(ValueError):validate_combined(changed)


@pytest.mark.parametrize('closed',[False,True])
def test_shared_bootstrap_keeps_audit_seals_and_middleware_separate(monkeypatch,tmp_path,closed):
    from tests.test_sglang_combined_bootstrap import fixture as combined,loaded,HTTP_SOURCE
    module,assets,private,prepared,bases,writers,core=combined(monkeypatch,'0.5.23',include_audit_auth=True,
        closed=('obs01',) if closed else ())
    module.install();assert len(bases)==6 and len(private)==5
    http=loaded(monkeypatch,module,tmp_path,module.HTTP_MODULE,HTTP_SOURCE,bases)
    assert len(http.app.user_middleware)==(4 if closed else 5)
    assert ('obs01' in writers) is (not closed) and 'plt12' in writers
    assert module._AUDIT_AUTH_OBSERVERS['obs01']._BASE.SESSION_SEALED is closed
    assert module._AUDIT_AUTH_OBSERVERS['plt12']._BASE.SESSION_SEALED is False


def late_auth_app(monkeypatch,helper):
    """Small explicit ASGI framework fixture; native auth module is unmodified."""
    class Request:
        def __init__(self,scope,receive=None):
            self.url=types.SimpleNamespace(path=scope['path']);self.method=scope['method']
            self.headers={k.decode().lower():v.decode() for k,v in scope['headers']}
            self.headers['Authorization']=self.headers.get('authorization')
    class Response:
        def __init__(self,content,status_code):self.status=status_code
        async def __call__(self,scope,receive,send):
            await send({'type':'http.response.start','status':self.status})
            await send({'type':'http.response.body','body':b'{}','more_body':False})
    for name in ('fastapi','starlette','fastapi.responses','starlette.requests','starlette.routing'):
        module=types.ModuleType(name);module.__path__=[];monkeypatch.setitem(sys.modules,name,module)
    sys.modules['fastapi.responses'].ORJSONResponse=Response
    sys.modules['starlette.requests'].Request=Request
    sys.modules['starlette.routing'].Match=types.SimpleNamespace(FULL=object())
    class App:
        def __init__(self):self.middleware_stack=None;self.user_middleware=[];self.routes=[]
        def add_middleware(self,cls,**kwargs):self.user_middleware.insert(0,types.SimpleNamespace(cls=cls,kwargs=kwargs))
        def stack(self,leaf):
            for entry in reversed(self.user_middleware):leaf=entry.cls(leaf,**entry.kwargs)
            return leaf
    app=App();app.add_middleware(helper.Middleware)
    http=types.ModuleType(sensor.HTTP);http.app=app;monkeypatch.setitem(sys.modules,sensor.HTTP,http)
    return app


@pytest.mark.parametrize('version,slot',[(v,s) for v in ('0.5.22','0.5.23') for s in sensor.SLOTS])
def test_late_native_auth_keeps_one_outer_observer_for_allowed_and_denied_requests(tmp_path,monkeypatch,version,slot):
    assets,private,prepared,base,helper,observer,writer,auth,context=fixture(tmp_path,monkeypatch,version,slot)
    app=late_auth_app(monkeypatch,helper);auth.add_api_key_middleware(app,api_key=PRIVATE,admin_api_key=None)
    assert len(app.user_middleware)==2 and app.user_middleware[0].cls is helper.Middleware
    native=app.user_middleware[1];assert native.cls.__name__=='_ApiKeyASGIMiddleware'
    assert native.kwargs=={'api_key':PRIVATE,'admin_api_key':None,'fastapi_app':app}
    reached=[];statuses=[]
    async def leaf(scope,receive,send):
        reached.append(True);await send({'type':'http.response.start','status':200})
        await send({'type':'http.response.body','body':b'{}','more_body':False})
    async def receive():return {'type':'http.request','body':b''}
    async def send(message):
        if message['type']=='http.response.start':statuses.append(message['status'])
    for phase,key in (('before',PRIVATE),('challenge','EXAMPLE-wrong'),('after',PRIVATE)):
        rid=sensor.paths(slot)[2]+'a'*32+'-'+phase
        asyncio.run(app.stack(leaf)({'type':'http','method':'POST','path':'/v1/chat/completions',
            'headers':[(b'x-request-id',rid.encode()),(b'authorization',('Bearer '+key).encode())]},receive,send))
    assert statuses==[200,401,200] and len(reached)==2
    raw=recording(prepared,writer.events,context);_,summary=parse_recording(raw,prepared)
    assert not summary['gaps'] and [c['auth_allowed'] for c in summary['auth_calls']]==[True,False,True]
    assert len([r for r in summary['asgi'] if r['phase']=='APP_ENTER'])==3
    assert PRIVATE.encode() not in raw and b'EXAMPLE-wrong' not in raw


def test_observer_move_restores_native_order_on_failure_and_does_not_target_foreign_app(tmp_path,monkeypatch):
    assets,private,prepared,base,helper,observer,writer,auth,context=fixture(tmp_path,monkeypatch,'0.5.23','obs01')
    app=late_auth_app(monkeypatch,helper);original=app.user_middleware[:]
    def fail(*args,**kwargs):raise ValueError('EXAMPLE-observer-install-failure')
    app.add_middleware=fail
    model_sensor._move_owned_auth_observer(app,helper,base,observer)
    assert app.user_middleware==original
    foreign=types.SimpleNamespace(user_middleware=[],middleware_stack=None)
    model_sensor._move_owned_auth_observer(foreign,helper,base,observer)
    assert foreign.user_middleware==[]

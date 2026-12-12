"""SGLang private context injection on the immutable upstream observer helper."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import types
import pytest
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as identity
from guard_sglang.native_a import sglang_reuse_a_exact_asgi as admission
from test_native_a_exact_asgi import fixture,context


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_exact_asgi_invocation_binds_existing_tokenizer_assignment_once(monkeypatch,version):
    import guard.adapters
    path=Path(guard.adapters.__file__).parent/'vllm_lifecycle_sensor.py'
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==identity.BASE_SHA256
    base=types.ModuleType('_OWNED_EXAMPLE_SOURCE_BOUND_BASE');base.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    session='a'*32;key=b'\x12'*32
    private=json.dumps({'schema':'guard-lifecycle-request-key/1','session':session,'key_hex':key.hex()},separators=(',',':')).encode()
    old,_,scope=fixture(version);spec=old.scope;spec['identity_session_sha256']=hashlib.sha256(private).hexdigest()
    registry=admission.ExactInvocationRegistry(spec,
        fingerprint=lambda domain,raw:identity.fingerprint(key,domain,raw),context_provider=context)
    permit=admission.SglangReuseAExactPermit(registry.scope_sha256,hashlib.sha256(scope['headers'][0][1]).hexdigest(),
        'd'*64,spec['context_sha256'],spec['gateway_source_sha256'],'e'*64,None)
    registry.register_exact(permit)
    catalog=json.loads((Path(identity.__file__).parent/'assets/sglang_reuse_a_serving_sources.json').read_bytes())
    release,=[row for row in catalog['releases'] if row['version']==version]
    base=identity.configure(base,release,private,slot='lif10',request_context=registry.request_context)
    observer=base.Observer({'session':session},'f'*64);events=[]
    observer.emit=lambda event,payload:events.append((event,payload))
    # Normal owned request classes, not an engine image or qualified source.
    module=types.ModuleType(identity.IO_MODULE)
    class GenerateReqInput:pass
    module.GenerateReqInput=GenerateReqInput;monkeypatch.setitem(sys.modules,identity.IO_MODULE,module)
    observer.modules[identity.SOURCE_MODULE]={};observer.modules[identity.IO_MODULE]={}
    class TokenizerManager:
        def __init__(self):self.rid_to_state={};self.calls=0
        def _init_req_state(self,obj,request=None):
            self.calls+=1;self.rid_to_state[obj.rid]=object();return obj
    TokenizerManager._init_req_state=observer.wrap(identity.SOURCE_MODULE,identity.POINT,TokenizerManager._init_req_state)
    manager=TokenizerManager();obj=GenerateReqInput();obj.rid='OWNED-EXAMPLE-NATIVE'
    async def receive():return {'type':'http.disconnect'}
    async def send(message):return message
    async def app(actual,r,s):
        assert actual is scope
        assert manager._init_req_state(obj,types.SimpleNamespace(scope=actual)) is obj
        message={'type':'http.response.body'}
        assert await s(message) is message
        return obj
    middleware=admission.OwnedInvocationMiddleware(app,registry=registry,emit=observer.emit,observe_send_wait=True)
    assert asyncio.run(middleware(scope,receive,send)) is obj and manager.calls==1
    assignments=[payload for event,payload in events if event=='SG_ASSIGNMENT']
    assert [row['phase'] for row in assignments]==['CALL','RETURN']
    assert [row['requests'][0]['state_present'] for row in assignments]==[False,True]
    app_rows=[payload for event,payload in events if event=='SG_IDENTITY_ASGI']
    assert len({row['asgi_invocation_hmac_sha256'] for row in assignments+app_rows})==1
    assert all(row['asgi_request_hmac_sha256']==identity.fingerprint(key,'asgi-header',scope['headers'][0][1]) for row in assignments)
    assert all(row['scope_identity_matched'] is True and row['source_verified'] is True for row in assignments)
    assert all(row['worker_connection_verified'] is row['gpu_resource_release_verified'] is False for row in assignments)
    assert [p['phase'] for e,p in events if e=='SG_ASGI_SEND_WAIT']==['ENTER','RETURN']
    assert not any(e=='SG_ASGI_SEND_WAIT_GAP' for e,p in events)
    assert registry.request_context.get() is identity._REQUEST.get() is None
    assert base.request_header_prefix==b'byul-lif10-'  # Original selector not broadened.


def test_native_source_closure_imports_without_host_guard_or_engine():
    import subprocess
    root=Path(identity.__file__).parents[2]
    code="import sys,json;sys.path.insert(0,sys.argv[1]);from guard_sglang.native_a import sglang_reuse_a_identity_sensor,sglang_reuse_a_request_flow_sensor,sglang_reuse_a_scheduler_sensor;print(json.dumps([n for n in sys.modules if n=='guard' or n.startswith('guard.') or n in {'torch','sglang','vllm'}]))"
    result=subprocess.run([sys.executable,'-S','-c',code,str(root)],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]


def test_host_source_bundle_keeps_upstream_helper_bytes_and_native_dependency_pins():
    from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
    result=identity_source_bundle(include_sealed=False)
    assert result['installed'] is result['key_read'] is result['engine_imported'] is False
    assert result['sealed_helper_included'] is False
    assert result['asset_metadata']['guard_lifecycle_base.py']['sha256']==identity.BASE_SHA256
    assert result['asset_metadata']['owned_a/sglang_reuse_a_scheduler_sensor.py']['sha256']==identity.SCHEDULER_HELPER_SHA256
    assert result['asset_metadata']['owned_a/sglang_reuse_a_request_flow_sensor.py']['sha256']==identity.FLOW_HELPER_SHA256
    assert 'guard_sealed_session.py' not in result['assets']
    assert all('key.json' not in name and 'settings.json' not in name for name in result['assets'])


def test_sealed_source_bundle_reuses_existing_B_helper_without_rehash_override():
    from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
    result=identity_source_bundle(include_sealed=True)
    assert result['asset_metadata']['guard_sealed_session.py']['sha256']==identity.SEALED_HELPER_SHA256
    assert result['sealed_helper_included'] is True and result['installed'] is False

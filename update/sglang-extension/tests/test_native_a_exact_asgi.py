"""Owned one-shot ASGI selection examples; no real Gateway/auth/client requests."""
import asyncio
from dataclasses import replace
import hashlib
import hmac
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_exact_asgi as source
from guard_sglang.native_a.sglang_reuse_a_send_wait import SglangReuseASendWaitParser,SglangReuseASendBinding


def context():return dict(pid=os.getpid(),start_ticks=1,uid=2000,boot_sha256='1'*64,
    pid_namespace=2,time_namespace=3,time_offsets_sha256='4'*64)


def fingerprint(domain,raw):return hmac.new(b'OWNED-EXAMPLE-ONLY',domain.encode()+b':'+raw,'sha256').hexdigest()


def fixture(version):
    now=time.monotonic_ns();ctx=context();spec={
        'schema':'guard-sglang-exact-asgi-selection-scope/1','version':version,
        **{key:dict(kind=kind,id=kind+'-EXAMPLE',revision=1,sha256=d*64) for key,kind,d in
            [('plan_ref','PLAN','5'),('policy_ref','POL','6'),('environment_ref','ENV','7')]},
        'attempt_id':'EXAMPLE-one-request','target_sha256':'8'*64,'binding_sha256':'9'*64,
        'source_manifest_sha256':'a'*64,'gateway_source_sha256':'b'*64,'identity_session_sha256':'c'*64,
        'context_sha256':sha256_hex(canonical_json(ctx)),'path':'/v1/chat/completions',
        'window_ns':dict(start_ns=now-1_000_000_000,end_ns=now+120_000_000_000),'max_selections':1}
    registry=source.ExactInvocationRegistry(spec,fingerprint=fingerprint,context_provider=context)
    header=b'1234567890abcdef1234567890abcdef'
    permit=source.SglangReuseAExactPermit(registry.scope_sha256,hashlib.sha256(header).hexdigest(),
        'd'*64,spec['context_sha256'],spec['gateway_source_sha256'],'e'*64,None)
    scope={'type':'http','method':'POST','path':spec['path'],'headers':[(b'x-request-id',header)]}
    return registry,permit,scope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_current_internal_permit_once_no_general_id_or_prefix_fallback(version):
    registry,permit,scope=fixture(version)
    assert registry.admit(scope) is None
    registry.register_exact(permit)
    unselected={**scope,'headers':[(b'x-request-id',b'0'*32)]}
    assert registry.admit(unselected) is None
    assert registry.admit({**scope,'headers':[(b'x-request-id',b'byul-lif10-owned-prefix')]}) is None
    selected=registry.admit(scope)
    assert selected['request']==fingerprint('asgi-header',scope['headers'][0][1])
    assert 'attempt' not in selected and selected['closed'] is False
    assert registry.admit(scope) is None
    with pytest.raises(ValueError,match='SGLANG_EXACT_ASGI_ALREADY_REGISTERED'):registry.register_exact(permit)


def test_concurrent_exact_observation_selection_is_single_use():
    registry,permit,scope=fixture('0.5.23');registry.register_exact(permit)
    with ThreadPoolExecutor(max_workers=4) as executor:results=list(executor.map(lambda _:registry.admit(scope),range(8)))
    assert sum(result is not None for result in results)==1


@pytest.mark.parametrize('field,value',[('scope_sha256','0'*64),('context_sha256','0'*64),('gateway_source_sha256','0'*64)])
def test_source_or_scope_mismatch_cannot_arm_observation(field,value):
    registry,permit,scope=fixture('0.5.23')
    with pytest.raises(ValueError,match='SGLANG_EXACT_ASGI_PERMIT_UNVERIFIED'):
        registry.register_exact(replace(permit,**{field:value}))
    assert registry.admit(scope) is None


def test_duplicate_header_wrong_route_and_expired_window_do_not_consume_permit(monkeypatch):
    registry,permit,scope=fixture('0.5.23');registry.register_exact(permit)
    assert registry.admit({**scope,'headers':scope['headers']*2}) is None
    assert registry.admit({**scope,'path':'/v1/completions'}) is None
    monkeypatch.setattr(source.time,'monotonic_ns',lambda:registry.scope['window_ns']['end_ns']+1)
    assert registry.admit(scope) is None and registry.consumed is False


class UnreadBody:
    def __len__(self):raise AssertionError('body length read')
    def __bytes__(self):raise AssertionError('body read')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('observe',[False,True])
def test_actual_asgi_callbacks_context_and_native_return_preserved_for_selected_only(version,observe):
    registry,permit,scope=fixture(version);registry.register_exact(permit);events=[];calls=[];returns=[]
    def emit(event,payload):events.append((event,payload,time.monotonic_ns()))
    returned=object();message={'type':'http.response.body','body':UnreadBody()}
    async def receive():return {'type':'http.disconnect'}
    async def send(value):calls.append(value);return returned
    async def app(s,r,w):
        active=registry.request_context.get();assert active is not None and active['scope_id']==id(scope)
        assert await r()=={'type':'http.disconnect'}
        assert await w(message) is returned
        returns.append(active);return returned
    middleware=source.OwnedInvocationMiddleware(app,registry=registry,emit=emit,observe_send_wait=observe)
    assert asyncio.run(middleware(scope,receive,send)) is returned
    assert calls==[message] and calls[0] is message and returns[0]['closed'] is True
    assert registry.request_context.get() is None
    phases=[payload['phase'] for event,payload,_ in events if event=='SG_IDENTITY_ASGI']
    assert phases==['APP_ENTER','DISCONNECT_RECEIVED','BODY_SEND_RETURN','APP_RETURN']
    if observe:
        active=returns[0];binding=SglangReuseASendBinding(registry.scope_sha256,active['request'],
            active['invocation'],None,registry.scope['context_sha256'])
        parser=SglangReuseASendWaitParser(binding,context=context(),window_ns=registry.scope['window_ns'])
        for seq,(event,payload,stamp) in enumerate(events):
            if event=='SG_ASGI_SEND_WAIT':parser.consume(event,payload,stamp,seq)
        result=parser.finish();assert len(result['pairs'])==1
        assert result['output_delivery_verified'] is result['resource_return_verified'] is False
    else:assert not any(event=='SG_ASGI_SEND_WAIT' for event,_,_ in events)


def test_unregistered_request_gets_exact_original_callbacks_and_zero_events():
    registry,_,scope=fixture('0.5.23');calls=[];events=[];returned=object()
    async def receive():return object()
    async def send(message):return object()
    async def app(s,r,w):calls.append((s,r,w));return returned
    middleware=source.OwnedInvocationMiddleware(app,registry=registry,emit=lambda *args:events.append(args))
    assert asyncio.run(middleware(scope,receive,send)) is returned
    assert calls==[(scope,receive,send)] and events==[]


def test_native_application_exception_and_closed_context_are_preserved():
    registry,permit,scope=fixture('0.5.23');registry.register_exact(permit);events=[];contexts=[]
    class NativeFailure(BaseException):pass
    error=NativeFailure()
    async def app(*args):contexts.append(registry.request_context.get());raise error
    async def callback(*args):return None
    middleware=source.OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:events.append((e,p)))
    with pytest.raises(NativeFailure) as caught:asyncio.run(middleware(scope,callback,callback))
    assert caught.value is error and contexts[0]['closed'] is True
    assert events[-1][1]['phase']=='APP_RAISE' and registry.request_context.get() is None


def test_source_installation_needs_only_stdlib_and_keeps_registration_metadata_content_free():
    import subprocess,sys,json
    from pathlib import Path
    root=Path(source.__file__).parents[2]
    code="import sys,json; sys.path.insert(0,sys.argv[1]); from guard_sglang.native_a import sglang_reuse_a_exact_asgi; print(json.dumps([n for n in sys.modules if n=='guard' or n.startswith('guard.') or n in {'torch','sglang','vllm'}]))"
    result=subprocess.run([sys.executable,'-S','-c',code,str(root)],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]
    registry,permit,scope=fixture('0.5.23')
    assert registry.registration_receipt() is None
    registry.register_exact(permit);receipt=registry.registration_receipt()
    assert receipt['header_sha256']==hashlib.sha256(scope['headers'][0][1]).hexdigest()
    assert scope['headers'][0][1].decode() not in json.dumps(receipt)
    assert receipt['consumed'] is receipt['request_authorization_verified'] is False
    assert registry.admit(scope) is not None and registry.registration_receipt()['consumed'] is True


def test_mutated_configuration_cannot_rebind_an_existing_permit():
    registry,permit,scope=fixture('0.5.23');registry.register_exact(permit)
    registry.scope['binding_sha256']='0'*64
    assert registry.admit(scope) is None

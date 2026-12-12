"""Actual private HMAC ABI + exact ASGI -> native DTO/send metadata, EXAMPLE."""
import asyncio
from copy import deepcopy
import json
import os
import time
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import ExactInvocationRegistry,SglangReuseAExactPermit,OwnedInvocationMiddleware
from test_native_a_exact_asgi import fixture as selection_fixture
from test_native_a_input_path import fixture,recording,sensor,Secret


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['req08','sup08'])
@pytest.mark.parametrize('attempt',[False,True])
def test_actual_selected_scope_tokenizes_and_sends_its_distinct_native_id_without_general_worker_selection(
        version,slot,attempt,tmp_path,monkeypatch):
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot=slot)
    scope=deepcopy(selection_fixture(version)[0].scope)
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
                 pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    filename=sensor.session_paths(slot)[1]
    scope['identity_session_sha256']=prepared['private_files'][filename]['sha256']
    scope['context_sha256']=sha256_hex(canonical_json(context))
    prepared=evidence_contract('sglang_owned_input_exact_selection_bind',prepared,scope)
    _,key,_=decode_key(private[filename]);holder={}
    registry=ExactInvocationRegistry(scope,fingerprint=lambda domain,raw:fingerprint(key,domain,raw),
                                     context_provider=lambda:context)
    header=b'1234567890abcdef1234567890abcdef'
    attempt_hmac=fingerprint(key,'asgi-attempt',b'owned-attempt') if attempt else None
    registry.register_exact(SglangReuseAExactPermit(registry.scope_sha256,sha256_hex(header),'d'*64,
        scope['context_sha256'],scope['gateway_source_sha256'],'e'*64,attempt_hmac))
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,
            emit=lambda event,payload:holder['writer'].write(event,payload))
    _,_,_,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version,slot,
        bundle=(assets,private,prepared),configure_kwargs=dict(request_context=registry.request_context,
                                                            asgi_middleware=middleware))
    holder['writer']=writer
    native_id='chatcmpl-owned-distinct-native-id'
    async def app(scope,receive,send):
        obj=modules[sensor.IO].GenerateReqInput()
        obj.rid=native_id;obj.input_ids=[Secret(),Secret()];obj.mm_processor_kwargs={}
        obj,_=modules[sensor.CHAT].OpenAIServingChat()._convert_to_internal_request(obj,types.SimpleNamespace(scope=scope))
        manager=modules[sensor.TOKENIZER].TokenizerManager()
        tokenized=await manager._tokenize_one_request(obj)
        await manager._send_one_request(tokenized)
        # An unregistered worker ID must remain unselected outside exact ASGI.
        modules[sensor.SCHEDULER].Scheduler().handle_generate_request(tokenized)
        await send({'type':'http.response.start','status':200,'headers':[]})
        await send({'type':'http.response.body','body':b'owned opaque','more_body':False})
        return obj
    async def receive():return {'type':'http.request','body':b'owned opaque'}
    async def send(message):return None
    wrapped=base.INPUT_PATH_MIDDLEWARE(app)
    other={'type':'http','method':'POST','path':scope['path'],'headers':[(b'x-request-id',b'0'*32)]}
    asyncio.run(wrapped(other,receive,send));assert not registry.consumed
    asyncio.run(wrapped({**other,'headers':[(b'x-request-id',header)]},receive,send))
    asyncio.run(wrapped({**other,'headers':[(b'x-request-id',header)]},receive,send))
    assert registry.consumed and registry.request_context.get() is None and helper._REQUEST.get() is None
    raw=recording(prepared,writer.events,writer.context,start_ns=time.monotonic_ns())
    _,summary=evidence_contract('sglang_owned_input_parse',raw,prepared)
    sends=[p for p in summary['calls'] if p['point']==sensor.SEND and p['phase']=='RETURN']
    assert len(sends)==1
    assert sends[0]['asgi_request_hmac_sha256']==fingerprint(key,'asgi-header',header)
    assert sends[0]['state']['native_request_hmac_sha256']==[sensor.fingerprint(key,'native-request',native_id)]
    assert sends[0]['state']['native_request_hmac_sha256'][0]!=sends[0]['asgi_request_hmac_sha256']
    assert not [p for p in summary['calls'] if p['point'] in sensor.SCHEDULER_POINTS]
    enter,=[p for p in summary['asgi'] if p['phase']=='APP_ENTER']
    assert enter.get('asgi_attempt_hmac_sha256')==attempt_hmac
    status,=[p for p in summary['asgi'] if p['phase']=='RESPONSE_START_SEND_RETURN']
    assert status['http_status']==200 and status['output_delivery_verified'] is False
    assert native_id.encode() not in raw and header not in raw and b'owned opaque' not in raw
    other_scope=deepcopy(scope);other_scope['context_sha256']='0'*64
    changed=evidence_contract('sglang_owned_input_exact_selection_bind',prepared,other_scope)
    with pytest.raises(ValueError,match='EXACT_CONTEXT_UNMATCHED'):
        evidence_contract('sglang_owned_input_parse',raw,changed)
    other_scope=deepcopy(scope);other_scope['window_ns']={'start_ns':0,'end_ns':1}
    changed=evidence_contract('sglang_owned_input_exact_selection_bind',prepared,other_scope)
    with pytest.raises(ValueError,match='EXACT_WINDOW_UNMATCHED'):
        evidence_contract('sglang_owned_input_parse',raw,changed)


def test_input_scope_binding_cannot_borrow_a_model_key_or_incomplete_context(tmp_path,monkeypatch):
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    scope=selection_fixture('0.5.23')[0].scope
    with pytest.raises(ValueError,match='EXACT_SCOPE_UNMATCHED'):
        evidence_contract('sglang_owned_input_exact_selection_bind',prepared,scope)
    with pytest.raises(ValueError,match='EXACT_CONTEXT_INVALID'):
        fixture(tmp_path,monkeypatch,bundle=(assets,private,prepared),
                configure_kwargs={'request_context':ExactInvocationRegistry(scope,fingerprint=lambda *args:None,
                    context_provider=lambda:None).request_context})

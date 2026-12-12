"""Exact one-shot ordinary header selection, using the actual model key ABI."""
import asyncio
from copy import deepcopy
import os
import types
import json
import time

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import ExactInvocationRegistry,SglangReuseAExactPermit,OwnedInvocationMiddleware
from test_native_a_exact_asgi import fixture as selection_fixture
from test_native_a_model_selection import fixture,recording,sensor


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('attempt',[False,True])
def test_exact_context_reaches_model_assignment_without_opening_all_ordinary_ids(version,attempt,tmp_path,monkeypatch):
    assets,private,prepared=evidence_contract('sglang_owned_model_session',version)
    scope=deepcopy(selection_fixture(version)[0].scope)
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
                 pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    scope['identity_session_sha256']=prepared['private_files'][sensor.KEY_FILE]['sha256']
    scope['context_sha256']=sha256_hex(canonical_json(context))
    prepared=evidence_contract('sglang_owned_model_exact_selection_bind',prepared,scope)
    _,key,_=decode_key(private[sensor.KEY_FILE]);holder={}
    registry=ExactInvocationRegistry(scope,fingerprint=lambda domain,raw:fingerprint(key,domain,raw),
                                     context_provider=lambda:context)
    header=b'1234567890abcdef1234567890abcdef'
    attempt_hmac=fingerprint(key,'asgi-attempt',b'owned-attempt') if attempt else None
    permit=SglangReuseAExactPermit(registry.scope_sha256,sha256_hex(header),'d'*64,
        scope['context_sha256'],scope['gateway_source_sha256'],'e'*64,attempt_hmac)
    registry.register_exact(permit)
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,
            emit=lambda event,payload:holder['writer'].write(event,payload))
    _,_,_,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version,
        bundle=(assets,private,prepared),configure_kwargs=dict(request_context=registry.request_context,
                                                            asgi_middleware=middleware))
    holder['writer']=writer
    async def app(scope,receive,send):
        obj=modules[sensor.IO].GenerateReqInput();obj.rid='owned-native-only';obj.is_single=True
        modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj,types.SimpleNamespace(scope=scope))
        await send({'type':'http.response.start','status':200,'headers':[]})
        await send({'type':'http.response.body','body':b'owned-opaque','more_body':False})
        return obj
    async def receive():return {'type':'http.request','body':b'owned-opaque'}
    async def send(message):return None
    wrapped=helper.Middleware(app)
    bad={'type':'http','method':'POST','path':scope['path'],'headers':[(b'x-request-id',b'0'*32)]}
    asyncio.run(wrapped(bad,receive,send))
    assert not registry.consumed
    selected={**bad,'headers':[(b'x-request-id',header)]}
    assert asyncio.run(wrapped(selected,receive,send)).rid=='owned-native-only'
    assert registry.consumed and registry.request_context.get() is None and helper._REQUEST.get() is None
    rows=[json.loads(line) for line in recording(prepared,writer.events,writer.context).splitlines()]
    previous='0'*64;raw=[];now=time.monotonic_ns()
    for seq,row in enumerate(rows):
        row.update(monotonic_ns=now+seq,previous_sha256=previous)
        line=canonical_json(row)+b'\n';previous=sha256_hex(line);raw.append(line)
    _,summary=evidence_contract('sglang_owned_model_parse',b''.join(raw),prepared)
    assignments=[p for p in summary['calls'] if p['source_module']==sensor.TOKENIZER and p['assignment_scope_matched']]
    assert len(assignments)==1
    assert assignments[0]['asgi_request_hmac_sha256']==fingerprint(key,'asgi-header',header)
    assert len([p for p in summary['asgi'] if p['phase']=='APP_ENTER'])==1
    assert next(p for p in summary['asgi'] if p['phase']=='APP_ENTER').get('asgi_attempt_hmac_sha256')==attempt_hmac
    status,=[p for p in summary['asgi'] if p['phase']=='RESPONSE_START_SEND_RETURN']
    assert status['http_status']==200 and status['output_delivery_verified'] is False
    assert summary['principal_identity_verified'] is summary['whole_check_complete'] is False
    wrong=deepcopy(scope);wrong['context_sha256']='0'*64
    changed=evidence_contract('sglang_owned_model_exact_selection_bind',prepared,wrong)
    with pytest.raises(ValueError,match='SGLANG_MODEL_EXACT_CONTEXT_UNMATCHED'):
        evidence_contract('sglang_owned_model_parse',b''.join(raw),changed)
    wrong=deepcopy(scope);wrong['window_ns']={'start_ns':scope['window_ns']['end_ns']+1,
                                           'end_ns':scope['window_ns']['end_ns']+2}
    changed=evidence_contract('sglang_owned_model_exact_selection_bind',prepared,wrong)
    with pytest.raises(ValueError,match='SGLANG_MODEL_EXACT_WINDOW_UNMATCHED'):
        evidence_contract('sglang_owned_model_parse',b''.join(raw),changed)


def test_exact_model_selection_cannot_bind_a_different_private_session():
    _,_,prepared=evidence_contract('sglang_owned_model_session','0.5.23')
    scope=deepcopy(selection_fixture('0.5.23')[0].scope)
    with pytest.raises(ValueError,match='SGLANG_MODEL_EXACT_SCOPE_UNMATCHED'):
        evidence_contract('sglang_owned_model_exact_selection_bind',prepared,scope)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_other_worker_file_without_selected_asgi_is_not_required_to_have_frontend_pid(version,tmp_path,monkeypatch):
    assets,private,prepared=evidence_contract('sglang_owned_model_session',version)
    scope=deepcopy(selection_fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files'][sensor.KEY_FILE]['sha256']
    prepared=evidence_contract('sglang_owned_model_exact_selection_bind',prepared,scope)
    _,_,_,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version,bundle=(assets,private,prepared))
    marker=object();assert modules[sensor.RUNNER].ModelRunner().forward(marker) is marker
    context={**writer.context,'pid':writer.context['pid']+100}
    raw=recording(prepared,writer.events,context)
    _,summary=evidence_contract('sglang_owned_model_parse',raw,prepared)
    assert summary['context']==context and summary['asgi']==[]
    assert len(summary['calls'])==1
    assert summary['principal_identity_verified'] is summary['physical_process_binding_verified'] is False

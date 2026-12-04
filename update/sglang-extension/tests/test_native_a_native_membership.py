"""Selected real Python fixture calls and private local witness ABI; no engine."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import time
import uuid
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import ExactInvocationRegistry,SglangReuseAExactPermit,OwnedInvocationMiddleware
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_exact_asgi import fixture as selected_fixture
import test_native_a_input_path as inputs


def private_bridge(tmp_path,version='0.5.23'):
    from guard.adapters import vllm_lifecycle_sensor as immutable
    context=immutable._context()
    scope=deepcopy(selected_fixture(version)[0].scope)
    scope['context_sha256']=sha256_hex(canonical_json(context))
    raw=canonical_json({'schema':'guard-lifecycle-request-key/1','session':uuid.uuid4().hex,'key_hex':'d'*64})
    session,key,key_sha=decode_key(raw);scope['identity_session_sha256']=key_sha
    directory=tmp_path/session;directory.mkdir(mode=0o700)
    bridge=SglangReuseANativeMembership(directory,scope);bridge.bind(session,key,key_sha)
    asgi=dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64)
    return bridge,context,asgi,key


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_cross_process_read_has_same_session_witness_but_no_device_or_authority_claim(tmp_path,version):
    bridge,context,asgi,key=private_bridge(tmp_path,version)
    rid='chatcmpl-own-private-native-id'
    assert not bridge.allows(rid,context)
    assert bridge.publish(rid,context,asgi)
    source=(bridge.directory/bridge.filename).read_bytes()
    assert rid.encode() not in source and key.hex().encode() not in source
    read_fd,write_fd=os.pipe()
    child=os.fork()
    if child==0:
        try:
            os.close(read_fd)
            from guard.adapters import vllm_lifecycle_sensor as immutable
            current=immutable._context()
            cap=bridge.capture(current)
            result=dict(other_pid=current['pid']!=context['pid'],allowed=bridge.allows(rid,current),
                wrong_id=bridge.allows('chatcmpl-other',current),record_sha256=cap['record_sha256'],
                producer_authenticated=cap['producer_authenticated'])
            os.write(write_fd,canonical_json(result))
        finally:
            os.close(write_fd);os._exit(0)
    os.close(write_fd);result=json.loads(os.read(read_fd,4096));os.close(read_fd)
    _,status=os.waitpid(child,0);assert status==0
    assert result['other_pid'] is result['allowed'] is True
    assert result['wrong_id'] is result['producer_authenticated'] is False
    assert result['record_sha256']==sha256_hex(source)
    assert bridge.capture(context)['local_session_hmac_verified'] is True


def test_one_publish_cannot_rearm_replace_or_widen_native_worker_selection(tmp_path,monkeypatch):
    bridge,context,asgi,key=private_bridge(tmp_path)
    assert not bridge.publish('native-id',context,{**asgi,'closed':True})
    assert bridge.publish('native-id',context,asgi)
    raw=(bridge.directory/bridge.filename).read_bytes()
    assert not bridge.publish('native-other',context,asgi)
    assert (bridge.directory/bridge.filename).read_bytes()==raw
    assert bridge.allows('native-id',context)
    assert not bridge.allows('byul-req08-'+('a'*32)+'-0-before',context)
    other={**context,'time_namespace':context['time_namespace']+1}
    assert not bridge.allows('native-id',other)
    monkeypatch.setattr(time,'monotonic_ns',lambda:bridge.scope['window_ns']['end_ns']+1)
    assert not bridge.allows('native-id',context)
    # Retrospective source collection remains possible without extending admission.
    assert bridge.capture(context)['record_sha256']==sha256_hex(raw)


@pytest.mark.parametrize('damage',['sender','receiver','mixed-legacy'])
def test_transfer_consumer_requires_the_same_source_membership_on_both_boundaries(damage):
    from guard_sglang.native_a.sglang_reuse_a_input_consumer import _normal_input_transfer
    from test_native_a_exact_asgi import context as get_context
    parent=get_context();child={**parent,'pid':parent['pid']+100}
    native='1'*64;binding={'scope_sha256':'2'*64,'record_sha256':'3'*64,'producer_authenticated':False}
    inp={'kind':'list','length':2,'object_hmac_sha256':'4'*64}
    state={'native_request_hmac_sha256':[native],'object_hmac_sha256':'5'*64,'input':inp,
           'native_membership_binding':binding}
    sender=dict(point=inputs.sensor.SEND,phase='RETURN',state_before=deepcopy(state),state=deepcopy(state),
        candidate_process_context=parent,started_ns=10,finished_ns=20,owner_hmac_sha256='6'*64,
        asgi_invocation_hmac_sha256='7'*64,operation=2)
    creates=[dict(candidate_process_context=parent,asgi_invocation_hmac_sha256='7'*64,
        owner_hmac_sha256='6'*64,finished_ns=9,state=deepcopy(state),operation=1)]
    receiver=dict(point=inputs.sensor.RECEIVE,phase='RETURN',state_before=deepcopy(state),state=deepcopy(state),
        candidate_process_context=child,started_ns=11,finished_ns=15,operation=3)
    result,gap=_normal_input_transfer(native,[sender],creates,[receiver],[])
    assert gap is None and result['native_membership_binding']==binding
    assert result['actual_worker_consumption_verified'] is False
    if damage=='sender':sender['state']['native_membership_binding']['record_sha256']='0'*64
    if damage=='receiver':receiver['state_before']['native_membership_binding']['record_sha256']='0'*64
    if damage=='mixed-legacy':
        sender['state'].pop('native_membership_binding');sender['state_before'].pop('native_membership_binding')
    result,gap=_normal_input_transfer(native,[sender],creates,[receiver],[])
    assert result is None and gap in {'native_membership_sender_receipt_changed','native_membership_receiver_receipt_unmatched'}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['req08','sup08'])
def test_source_wrapped_native_send_publishes_before_original_and_exact_worker_reads_same_receipt(
        tmp_path,monkeypatch,version,slot):
    sensor=inputs.sensor
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot=slot)
    scope=deepcopy(selected_fixture(version)[0].scope)
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
                 pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    filename=sensor.session_paths(slot)[1];scope['identity_session_sha256']=prepared['private_files'][filename]['sha256']
    scope['context_sha256']=sha256_hex(canonical_json(context))
    prepared=evidence_contract('sglang_owned_input_exact_selection_bind',prepared,scope)
    recipe=evidence_contract('sglang_owned_input_native_membership',prepared)
    assert recipe['separate_from_pid_recording_directory'] is True
    directory=tmp_path/prepared['session'];directory.mkdir(mode=0o700)
    bridge=SglangReuseANativeMembership(directory,scope)
    _,key,_=decode_key(private[filename]);holder={}
    registry=ExactInvocationRegistry(scope,fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=lambda:context)
    header=b'1234567890abcdef1234567890abcdef'
    registry.register_exact(SglangReuseAExactPermit(registry.scope_sha256,sha256_hex(header),'d'*64,
        scope['context_sha256'],scope['gateway_source_sha256'],'e'*64,None))
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:holder['writer'].write(e,p))
    original_source=inputs.TM_SOURCE.replace(b'async def _send_one_request(self, tokenized_obj): return None',
        b'async def _send_one_request(self, tokenized_obj):\n'
        b'        return self.on_original_send(tokenized_obj)')
    monkeypatch.setattr(inputs,'TM_SOURCE',original_source)
    _,_,_,base,helper,observer,writer,modules=inputs.fixture(tmp_path,monkeypatch,version,slot,
        bundle=(assets,private,prepared),configure_kwargs=dict(request_context=registry.request_context,
            asgi_middleware=middleware,native_membership=bridge))
    holder['writer']=writer
    native_id='chatcmpl-owned-actual-native'
    async def app(scope,receive,send):
        obj=inputs.input_obj(modules);obj.rid=native_id
        manager=modules[sensor.TOKENIZER].TokenizerManager()
        def original_send(tokenized):
            assert bridge.allows(native_id,writer.context)
            return modules[sensor.SCHEDULER].Scheduler().handle_generate_request(tokenized)
        manager.on_original_send=original_send
        tokenized=await manager._tokenize_one_request(obj)
        received=await manager._send_one_request(tokenized)
        assert received.rid==native_id
        modules[sensor.TP_WORKER].TpModelWorker().forward_batch_generation(
            modules[sensor.SCHEDULE_BATCH].ScheduleBatch([received]))
        await send({'type':'http.response.start','status':200,'headers':[]})
        return received
    async def receive():return {'type':'http.request','body':b'private'}
    async def send(message):return None
    asyncio.run(base.INPUT_PATH_MIDDLEWARE(app)({'type':'http','method':'POST','path':scope['path'],
        'headers':[(b'x-request-id',header)]},receive,send))
    # Unrelated standard and legacy IDs remain unselected in exact membership mode.
    prior=len([1 for e,p in writer.events if e=='SG_INPUT_CALL'])
    wrong=modules[sensor.IO].TokenizedGenerateReqInput();wrong.rid='chatcmpl-other';wrong.input_ids=[]
    modules[sensor.SCHEDULER].Scheduler().handle_generate_request(wrong)
    assert len([1 for e,p in writer.events if e=='SG_INPUT_CALL'])==prior
    raw=inputs.recording(prepared,writer.events,writer.context,start_ns=time.monotonic_ns())
    _,summary=evidence_contract('sglang_owned_input_parse',raw,prepared)
    sends=[p for p in summary['calls'] if p['point']==sensor.SEND and p['phase']=='RETURN']
    receiver=[p for p in summary['calls'] if p['point']==sensor.RECEIVE and p['phase']=='RETURN']
    worker=[p for p in summary['calls'] if p['point']==sensor.WORKER_FORWARD and p['phase']=='RETURN']
    assert len(sends)==len(receiver)==len(worker)==1
    assert sends[0]['asgi_active_through_call'] is True
    binding=sends[0]['state']['native_membership_binding']
    assert binding==receiver[0]['state']['native_membership_binding']==worker[0]['state']['native_membership_binding']
    assert binding['record_sha256']==bridge.capture(writer.context)['record_sha256']
    assert all(p['state']['native_request_hmac_sha256']==[sensor.fingerprint(key,'native-request',native_id)]
               for p in [*sends,*receiver,*worker])
    assert summary['actual_worker_consumption_verified'] is summary['whole_check_complete'] is False
    assert native_id.encode() not in raw


def test_bootstrap_requires_exact_selected_source_and_matching_private_session(tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    with pytest.raises(ValueError,match='SELECTION_REQUIRED'):
        evidence_contract('sglang_owned_input_native_membership',prepared)
    bridge,context,asgi,key=private_bridge(tmp_path)
    with pytest.raises(ValueError,match='SESSION_INVALID'):
        bridge.bind(bridge.session,key,bridge.scope['identity_session_sha256'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_standalone_source_checked_capture_needs_no_guard_or_engine_import_and_preserves_raw_provenance(tmp_path,version):
    import subprocess,sys
    from guard.adapters import vllm_lifecycle_sensor as immutable
    sensor=inputs.sensor
    context=immutable._context()
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(selected_fixture(version)[0].scope)
    filename=sensor.session_paths('req08')[1]
    scope.update(identity_session_sha256=prepared['private_files'][filename]['sha256'],
                 context_sha256=sha256_hex(canonical_json(context)))
    prepared=evidence_contract('sglang_owned_input_exact_selection_bind',prepared,scope)
    target=tmp_path/'private-target';target.mkdir(mode=0o700)
    for name,raw in assets.items():
        path=target/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o444)
    for name,raw in private.items():
        path=target/name;path.write_bytes(raw);path.chmod(0o600)
    directory=target/'owned_a_membership'/prepared['session'];directory.mkdir(parents=True,mode=0o700)
    _,key,key_sha=decode_key(private[filename]);bridge=SglangReuseANativeMembership(directory,scope)
    bridge.bind(prepared['session'],key,key_sha)
    assert bridge.publish('native-owned-only',context,dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64))
    contract=evidence_contract('sglang_owned_input_membership_capture',prepared)
    source=contract['reader_source'].replace("ROOT=Path('/guard-lifecycle')",'ROOT=Path('+repr(str(target))+')')
    # The root relocation is only this owned EXAMPLE test script. Production
    # reader uses the fixed target root and its separately checked source SHA.
    source+='\nassert not any(n=="guard" or n.startswith(("guard.","torch.","sglang.","vllm.")) for n in __import__("sys").modules)\n'
    result=subprocess.run([sys.executable,'-I','-c',source],check=True,capture_output=True)
    projection=contract['project'](result.stdout)
    assert projection['capture']['record_sha256']==sha256_hex((directory/bridge.filename).read_bytes())
    assert projection['capture']['local_session_hmac_verified'] is True
    assert projection['current_target_and_assets_verified'] is projection['actual_worker_consumption_verified'] is False
    assert b'native-owned-only' not in result.stdout and private[filename] not in result.stdout
    changed=json.loads(result.stdout);changed['capture']['scope_sha256']='0'*64
    with pytest.raises(ValueError,match='CAPTURE_INVALID'):contract['project'](canonical_json(changed))

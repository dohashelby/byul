"""Fixed code compile-only and own opaque CPU call fixtures, never GPU proof."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import dis,os,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_token_forward import (
    prepare_forward_site,forward_source_release,forward_site_from_descriptor,review_forward_events,
    SglangReuseATokenForwardSite,SglangReuseATokenForwardObserver,staged_forward_model_candidates,MODULE,POINT)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingCallMonitor
from test_native_a_sampling_binding import fixture as binding_fixture
from test_native_a_sampling_processing import find


def descriptor(site):return dict(version=site.version,point=site.point,module=site.module,
    source_sha256=site.source_sha256,code_sha256=site.code_sha256,offsets=list(site.offsets),returns=list(site.returns),producer_authenticated=False)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_fixed_deferred_to_source_code_verified_without_calling_or_importing_engine(version):
    pin=forward_source_release(version);path=Path(os.environ['BYUL_A_TOKEN_FORWARD_SOURCE_ROOT'])/version/'python'/pin['path']
    code=find(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),POINT);assert code is not None
    fn=types.FunctionType(code,{'__name__':MODULE})
    site=prepare_forward_site(fn,version=version,source_path=path,code_digest=code_digest)
    assert len(site.offsets)==1 and site.returns
    parsed=forward_site_from_descriptor(descriptor(site),version=version);assert parsed.code is None
    with pytest.raises(ValueError):review_forward_events([],replace(site,source_sha256='0'*64),scopes={})


def unit(tmp_path,monkeypatch,version='0.5.23'):
    member,table,provider,batch,modules,namespace,minimum=binding_fixture(tmp_path,monkeypatch,version)
    calls=[];failure=ValueError('OWNED-EXCEPTION')
    class OwnTensorMeta(type):pass
    class Opaque(metaclass=OwnTensorMeta):
        def __iter__(self):pytest.fail('observer iterated tensor')
        def __str__(self):pytest.fail('observer rendered tensor')
        def tolist(self):pytest.fail('observer copied tensor')
        def to(self,device,non_blocking):calls.append('actual-own-to');return device_value
    cpu=Opaque();device_value=Opaque();batch.prefill_input_ids_cpu=cpu;batch.device='OWNED-DEVICE'
    def resolve(batch,future_map,fail=False,mixed=False):
        prefill_gpu=batch.prefill_input_ids_cpu.to(batch.device,non_blocking=True)
        if fail:raise failure
        batch.input_ids=Opaque() if mixed else prefill_gpu
        batch.prefill_input_ids_cpu=None
    code=resolve.__code__;offset=next(i.offset for i in dis.get_instructions(code) if i.opname=='CALL' and i.positions.lineno==code.co_firstlineno+1)
    pin=forward_source_release(version)
    site=SglangReuseATokenForwardSite(version,POINT,MODULE,pin['sha256'],code_digest(code),(offset,),
        tuple(i.offset for i in dis.get_instructions(code) if i.opname in {'RETURN_VALUE','RETURN_CONST'}),code)
    events=[];object_id=lambda obj:sha256_hex(('unit:'+str(id(obj))).encode())
    observer=SglangReuseATokenForwardObserver(site,batch_class=type(batch),tensor_class=Opaque,tensor_to=Opaque.to,
        binding_provider=provider,fields=lambda obj:vars(obj),object_fingerprint=object_id,context_provider=provider.context,
        emit=lambda e,p:events.append(p))
    def host():return None
    torch=types.ModuleType('torch');torch.tensor=dict;monkeypatch.setitem(sys.modules,'torch',torch)
    hostsite=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch','own-unit','a'*64,
        code_digest(host.__code__),((0,'temperature'),),host.__code__)
    monitor=SglangReuseASamplingCallMonitor((hostsite,),tool_id=3,tensor_callable=dict,binding_provider=lambda *a:(),
        context_provider=provider.context,emit=lambda *a:None)
    monitor.add_call_observer(code,observer.call,return_callback=observer.returned)
    return resolve,batch,cpu,device_value,member,provider,observer,monitor,site,events,calls,failure,object_id


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_to_runs_once_return_assignment_observed_and_no_completion_inferred(version,tmp_path,monkeypatch):
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch,version)
    try:
        assert resolve(batch,None) is None and calls==['actual-own-to'] and batch.input_ids is device
        review=review_forward_events(events,site,scopes={'0-before':member.scope});assert len(review['pairs'])==1
        pair=review['pairs'][0];assert pair['same_native_prefill_result_assigned']
        assert pair['call']['staging_object_hmac_sha256']==object_id(cpu)
        assert pair['returned']['forward_input_object_hmac_sha256']==object_id(device)
        assert not pair['h2d_completion_verified'] and not events[-1]['device_completion_verified']
        assert sys.monitoring.get_events(3)==0
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('mode',['raise','mixed','unselected','sink-error'])
def test_unknown_or_partial_paths_keep_native_behavior_and_cannot_borrow_plain_prefill_identity(mode,tmp_path,monkeypatch):
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch)
    if mode=='unselected':batch.reqs[0].rid='unselected'
    if mode=='sink-error':
        def unavailable(*args):raise RuntimeError('OWNED-SINK')
        observer.emit=unavailable
    try:
        if mode=='raise':
            with pytest.raises(ValueError) as error:resolve(batch,None,fail=True)
            assert error.value is failure
        else:resolve(batch,None,mixed=mode=='mixed')
        assert calls==['actual-own-to']
        result=review_forward_events(events,site,scopes={'0-before':member.scope})
        if mode in {'unselected','sink-error'}:assert result['pairs']==[]
        elif mode=='raise':assert result['pairs']==[] and result['incomplete_native_returns']==1
        else:assert not result['pairs'][0]['same_native_prefill_result_assigned']
    finally:monitor.close()


@pytest.mark.parametrize('damage',['source','raw','context','pair','stage','fake-complete'])
def test_closed_forward_originals_and_source_guards(damage,tmp_path,monkeypatch):
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch)
    try:resolve(batch,None)
    finally:monitor.close()
    rows=deepcopy(events)
    if damage=='source':rows[0]['source_sha256']='0'*64
    elif damage=='raw':rows[0]['tensor_values']=[1,2]
    elif damage=='context':rows[-1]['context']={**rows[-1]['context'],'pid':rows[-1]['context']['pid']+1}
    elif damage=='pair':rows[-1]['membership_record_sha256']='0'*64
    elif damage=='stage':rows[-1]['instruction_offset']+=1
    else:rows[-1]['h2d_completion_verified']=True
    with pytest.raises(ValueError):review_forward_events(rows,site,scopes={'0-before':member.scope})


@pytest.mark.parametrize('damage',[None,'model-arg','different-process','partial-model-return','duplicate-transfer','foreign-rid'])
def test_source_value_path_joins_existing_model_python_argument_without_tensor_value_or_device_claim(damage,tmp_path,monkeypatch):
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch)
    try:resolve(batch,None)
    finally:monitor.close()
    call,returned=events;value=dict(schema='guard-sglang-owned-token-sequence-witness/1',tokens=3,sequence_hmac_sha256='f'*64,token_values_retained=False)
    dto={k:call[k] for k in ('scope_sha256','native_request_hmac_sha256','source_receipt_sha256')};dto['tokens']=value
    front=dict(pairs=[dict(unique_renderer=True,same_keyed_token_values=True,dto=dto)])
    origin=dict(**{k:call[k] for k in ('context','scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256')},
        staging_object_hmac_sha256=object_id(cpu),monotonic_ns=call['monotonic_ns']-1,origin=value,operation_sha256='a'*64)
    transfer=dict(pairs=[dict(call=origin,returned=origin,full_uncached_origin_staged=True)])
    forward=review_forward_events(events,site,scopes={'0-before':member.scope})
    stamp=returned['monotonic_ns']+1
    model=dict(point='ModelRunner.forward',phase='RETURN',source_pair_verified=True,started_ns=stamp,finished_ns=stamp+3,
        state=dict(native_request_hmac_sha256=[call['native_request_hmac_sha256']],selected_model_code=dict(status='python_forward_observed',
            loaded_source_code_match=True,profile_hook_restored=True,captured_calls_truncated=False,source_sha256='b'*64,code_sha256='c'*64,
            python_calls=[dict(entered_ns=stamp+1,return_event_ns=stamp+2,input_object_hmac_sha256=object_id(device))])))
    record=dict(summary=dict(context=call['context'],calls=[model]))
    if damage=='model-arg':model['state']['selected_model_code']['python_calls'][0]['input_object_hmac_sha256']='0'*64
    elif damage=='different-process':record['summary']['context']={**call['context'],'pid':call['context']['pid']+1}
    elif damage=='partial-model-return':model['state']['selected_model_code']['python_calls'][0]['return_event_ns']=None
    elif damage=='duplicate-transfer':transfer['pairs'].append(deepcopy(transfer['pairs'][0]))
    elif damage=='foreign-rid':model['state']['native_request_hmac_sha256']=['0'*64]
    result=staged_forward_model_candidates([front],[transfer],[forward],[record]);case=result['cases'][0]
    assert case['unique_source_value_path'] is (damage is None)
    assert result['actual_source_target_qualified'] is result['h2d_completion_verified'] is result['device_completion_verified'] is False


def test_three_explicit_owned_local_callbacks_share_one_tool_and_fourth_cannot_expand_it(tmp_path,monkeypatch):
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch)
    def first():return 1
    def second():return 2
    def fourth():return 4
    try:
        monitor.add_call_observer(first.__code__,lambda *args:None)
        monitor.add_call_observer(second.__code__,lambda *args:None)
        assert len(monitor.call_observers)==3 and sys.monitoring.get_events(3)==0
        with pytest.raises(ValueError,match='ADDITIONAL_OBSERVER_INVALID'):
            monitor.add_call_observer(fourth.__code__,lambda *args:None)
        resolve(batch,None);assert calls==['actual-own-to']
    finally:monitor.close()
    assert sys.monitoring.get_local_events(3,first.__code__)==sys.monitoring.get_local_events(3,second.__code__)==0


def test_source_forward_events_use_existing_sealed_parser_and_do_not_claim_h2d_done(tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import _assets,_receipt
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    resolve,batch,cpu,device,member,provider,observer,monitor,site,events,calls,failure,object_id=unit(tmp_path,monkeypatch)
    try:resolve(batch,None)
    finally:monitor.close()
    keyraw=canonical_json(dict(schema='guard-lifecycle-request-key/1',session=member.session,key_hex=member.key.hex()))
    private={'input-path-req08-key.json':dict(bytes=len(keyraw),sha256=sha256_hex(keyraw))}
    prepared=_receipt('0.5.23','req08',member.session,_assets('0.5.23','req08',member.session),private,
        cohort_scopes={'0-before':member.scope})
    assets,receipt=prepare_sampling_session(prepared,tool_id=3);context=provider.context()
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release('0.5.23')['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    values=[('START',start),('TOKEN_FORWARD_SITE',descriptor(site)),*[('TOKEN_FORWARD',p) for p in events],('END',dict(reason='SEALED'))]
    previous='0'*64;wire=[];stamp=events[0]['monotonic_ns']-3
    for seq,(event,payload) in enumerate(values):
        stamp=max(stamp+1,payload.get('monotonic_ns',stamp))
        raw=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        previous=sha256_hex(raw);wire.append(raw)
    _,summary=parse_sampling_recording(b''.join(wire),receipt=receipt,prepared=prepared)
    assert summary['forward_review']['pairs'][0]['same_native_prefill_result_assigned']
    assert not summary['forward_review']['h2d_completion_verified'] and not summary['whole_scope_complete']

"""Exact native code compiled uncalled; own monitored CPU fixture is EXAMPLE.

No engine, CUDA, tensor conversion/contents or actual field qualification.
"""
from copy import deepcopy
from dataclasses import replace
from array import array
from pathlib import Path
import dis,os,sys,types
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_token_transfer import (
    prepare_transfer_site,transfer_source_release,transfer_site_from_descriptor,review_transfer_events,
    SglangReuseATokenTransferSite,SglangReuseATokenTransferObserver,frontend_transfer_candidates,BATCH,COMMON,POINT,HELPER)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingCallMonitor
from test_native_a_sampling_binding import fixture as binding_fixture
from test_native_a_sampling_processing import find


def descriptor(site):
    return dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,helper_sha256=site.helper_sha256,helper_code_sha256=site.helper_code_sha256,
        offsets=list(site.offsets),returns=list(site.returns),producer_authenticated=False)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_fixed_call_and_helper_source_abi_compiled_without_engine_import_or_execution(version):
    pins=transfer_source_release(version)['modules'];functions={};paths={}
    for module,point in [(BATCH,POINT),(COMMON,HELPER)]:
        path=Path(os.environ['BYUL_A_TOKEN_TRANSFER_SOURCE_ROOT'])/version/'python'/pins[module]['path']
        assert sha256_hex(path.read_bytes())==pins[module]['sha256'];paths[module]=path
        code=find(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),point);assert code is not None
        functions[module]=types.FunctionType(code,{'__name__':module})
    site=prepare_transfer_site(functions[BATCH],functions[COMMON],version=version,source_path=paths[BATCH],
        helper_path=paths[COMMON],code_digest=code_digest)
    assert len(site.offsets)==1 and site.returns
    parsed=transfer_site_from_descriptor(descriptor(site),version=version)
    assert parsed.code is parsed.helper is None
    with pytest.raises(ValueError,match='SITE_INVALID'):
        review_transfer_events([],replace(site,source_sha256='0'*64),scopes={})
    with pytest.raises(ValueError):
        prepare_transfer_site(functions[COMMON],functions[COMMON],version=version,source_path=paths[BATCH],
            helper_path=paths[COMMON],code_digest=code_digest)


def unit(tmp_path,monkeypatch,version='0.5.23'):
    member,table,provider,batch,modules,namespace,minimum=binding_fixture(tmp_path,monkeypatch,version)
    calls=[];failure=ValueError('OWNED-EXCEPTION')
    class OwnTensorMeta(type):pass
    class Opaque(metaclass=OwnTensorMeta):
        def __iter__(self):pytest.fail('observer read tensor')
        def __str__(self):pytest.fail('observer rendered tensor')
        def tolist(self):pytest.fail('observer copied tensor')
    opaque=Opaque()
    def helper(parts,pin):calls.append('original-helper');return opaque
    def prepare(self,fail=False,replace_staging=False):
        input_ids=self.parts;prefix_lens=self.prefixes;extend_lens=[len(v) for v in input_ids];_pin=False
        pinned_input_ids=helper(input_ids,_pin)
        if fail:raise failure
        self.prefill_input_ids_cpu=Opaque() if replace_staging else pinned_input_ids
        return None
    modules[BATCH].ScheduleBatch.prepare_for_extend=prepare
    batch.parts=[array('q',[12,345,6789])];batch.prefixes=[0];batch.reqs[0].origin_input_ids=array('q',[12,345,6789])
    code=prepare.__code__;instructions=list(dis.get_instructions(code))
    call=next(i for i in instructions if i.opname=='CALL' and i.positions.lineno==prepare.__code__.co_firstlineno+2)
    pin=transfer_source_release(version)['modules']
    site=SglangReuseATokenTransferSite(version,POINT,BATCH,pin[BATCH]['sha256'],code_digest(code),
        pin[COMMON]['sha256'],code_digest(helper.__code__),(call.offset,),
        tuple(i.offset for i in instructions if i.opname in {'RETURN_VALUE','RETURN_CONST'}),code,helper)
    events=[]
    observer=SglangReuseATokenTransferObserver(site,batch_class=type(batch),tensor_class=Opaque,
        binding_provider=provider,membership=member,fields=lambda v:vars(v),object_fingerprint=lambda v:sha256_hex(('unit:'+str(id(v))).encode()),
        context_provider=provider.context,emit=lambda e,p:events.append(p))
    def host():return None
    torch=types.ModuleType('torch');torch.tensor=dict;monkeypatch.setitem(sys.modules,'torch',torch)
    hostsite=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch','owned-unit','a'*64,
        code_digest(host.__code__),((0,'temperature'),),host.__code__)
    monitor=SglangReuseASamplingCallMonitor((hostsite,),tool_id=3,tensor_callable=dict,binding_provider=lambda *a:(),
        context_provider=provider.context,emit=lambda *a:None)
    monitor.add_call_observer(site.code,observer.call,return_callback=observer.returned)
    return batch,member,provider,events,observer,monitor,site,calls,failure,opaque


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_local_monitoring_preserves_original_call_and_cpu_staging_identity_without_tensor_read(version,tmp_path,monkeypatch):
    batch,member,provider,events,observer,monitor,site,calls,failure,opaque=unit(tmp_path,monkeypatch,version)
    try:
        assert batch.prepare_for_extend() is None and batch.prefill_input_ids_cpu is opaque
        assert calls==['original-helper'] and len(events)==2
        result=review_transfer_events(events,site,scopes={'0-before':member.scope});pair=result['pairs'][0]
        assert pair['cpu_staging_assignment_observed'] and pair['full_uncached_origin_staged']
        assert not pair['worker_device_consumption_verified'] and not events[-1]['device_completion_verified']
        assert b'[12,345,6789]' not in canonical_json(result)
        assert sys.monitoring.get_events(3)==0
        assert sys.monitoring.get_local_events(3,site.code)==sys.monitoring.events.CALL|sys.monitoring.events.PY_RETURN
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('mode',['changed-values','prefix','exception','staging-replaced','unknown-native','float-array'])
def test_original_exception_prefix_changed_values_and_unqualified_rows_remain_distinct_gaps(mode,tmp_path,monkeypatch):
    batch,member,provider,events,observer,monitor,site,calls,failure,opaque=unit(tmp_path,monkeypatch)
    if mode=='changed-values':batch.parts[0][1]+=1
    elif mode=='prefix':batch.prefixes=[1];batch.parts=[array('q',[345,6789])]
    elif mode=='unknown-native':batch.reqs[0].rid='unselected'
    elif mode=='float-array':batch.parts=[array('f',[12.0,345.0,6789.0])]
    try:
        if mode=='exception':
            with pytest.raises(ValueError) as error:batch.prepare_for_extend(fail=True)
            assert error.value is failure
        else:batch.prepare_for_extend(replace_staging=mode=='staging-replaced')
        assert calls==['original-helper']
        review=review_transfer_events(events,site,scopes={'0-before':member.scope})
        if mode in {'unknown-native','float-array'}:assert not events and review['pairs']==[]
        elif mode=='exception':assert review['pairs']==[] and review['incomplete_native_returns']==1
        else:assert not review['pairs'][0]['full_uncached_origin_staged']
    finally:monitor.close()


@pytest.mark.parametrize('damage',['source','scope','membership','stage','raw','pair-context'])
def test_closed_transfer_source_pair_and_native_frontend_match_do_not_grant_device_authority(damage,tmp_path,monkeypatch):
    batch,member,provider,events,observer,monitor,site,calls,failure,opaque=unit(tmp_path,monkeypatch)
    try:batch.prepare_for_extend()
    finally:monitor.close()
    valid=review_transfer_events(events,site,scopes={'0-before':member.scope})
    call=events[0]
    front=dict(pairs=[dict(unique_renderer=True,same_keyed_token_values=True,dto=dict(
        scope_sha256=call['scope_sha256'],native_request_hmac_sha256=call['native_request_hmac_sha256'],
        source_receipt_sha256=call['source_receipt_sha256'],tokens=call['origin']))])
    joined=frontend_transfer_candidates([front],[valid]);one=joined['cases'][0]
    assert one['unique_transfer'] and one['candidates'][0]['full_uncached_staging_values_match']
    assert not joined['worker_device_consumption_verified']
    rows=deepcopy(events)
    if damage=='source':rows[0]['source_sha256']='0'*64
    elif damage=='scope':rows[0]['scope_sha256']='0'*64
    elif damage=='membership':rows[-1]['membership_record_sha256']='0'*64
    elif damage=='stage':rows[-1]['instruction_offset']+=1
    elif damage=='raw':rows[0]['token_values']=[12,345,6789]
    else:rows[-1]['context']={**rows[-1]['context'],'pid':rows[-1]['context']['pid']+1}
    with pytest.raises(ValueError):review_transfer_events(rows,site,scopes={'0-before':member.scope})


def test_source_site_and_actual_cpu_fixture_events_pass_existing_sealed_parser_without_device_promotion(tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import _assets,_receipt
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    batch,member,provider,events,observer,monitor,site,calls,failure,opaque=unit(tmp_path,monkeypatch)
    try:batch.prepare_for_extend()
    finally:monitor.close()
    keyraw=canonical_json(dict(schema='guard-lifecycle-request-key/1',session=member.session,key_hex=member.key.hex()))
    private={'input-path-req08-key.json':dict(bytes=len(keyraw),sha256=sha256_hex(keyraw))}
    assert private['input-path-req08-key.json']['sha256']==member.scope['identity_session_sha256']
    prepared=_receipt('0.5.23','req08',member.session,_assets('0.5.23','req08',member.session),private,
        cohort_scopes={'0-before':member.scope})
    assets,receipt=prepare_sampling_session(prepared,tool_id=3);context=provider.context()
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release('0.5.23')['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    values=[('START',start),('TOKEN_TRANSFER_SITE',descriptor(site)),*[('TOKEN_TRANSFER',p) for p in events],('END',dict(reason='SEALED'))]
    previous='0'*64;wire=[];stamp=events[0]['monotonic_ns']-3
    for seq,(event,payload) in enumerate(values):
        stamp=max(stamp+1,payload.get('monotonic_ns',stamp))
        raw=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        previous=sha256_hex(raw);wire.append(raw)
    _,summary=parse_sampling_recording(b''.join(wire),receipt=receipt,prepared=prepared)
    assert summary['transfer_review']['pairs'][0]['full_uncached_origin_staged']
    assert not summary['transfer_review']['worker_device_consumption_verified']
    assert not summary['whole_scope_complete']

"""Inert CPython source-boundary tests, never engine/device effects.

Own list/slice constructors merely expose CALL/C_RETURN; no tensor or engine
is simulated or imported. Declared fixture sites grant no target qualification.
"""
from copy import deepcopy
import dis,os,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context,code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingRowBinding,SglangReuseASamplingCallMonitor,sampling_source_release
from guard_sglang.native_a.sglang_reuse_a_sampling_minimum_apply import (
    SglangReuseAMinimumApplySite,SglangReuseAMinimumApplyObserver,prepare_minimum_apply_site,
    review_minimum_apply_events,minimum_apply_candidates,apply_site_descriptor,apply_site_from_descriptor,POINT,PREPARE)
from test_native_a_exact_asgi import fixture


def unit(tmp_path,monkeypatch,version='0.5.23',scope_override=None):
    class Opaque(list):add_=list.append
    torch=types.ModuleType('torch');torch.tensor=dict;torch.Tensor=Opaque;torch.where=slice
    monkeypatch.setitem(sys.modules,'torch',torch)
    raw=b'''class BatchedMinNewTokensPenalizer:
 def _apply(self,logits):
  mask=self.mask
  logits.add_(torch.where(mask,self.stop_token_penalties,0.0))
'''
    ns={'__name__':'owned_unit_apply','torch':torch};path=tmp_path/'own-apply.py'
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['BatchedMinNewTokensPenalizer'];code=vars(cls)['_apply'].__code__
    offsets=[i.offset for i in dis.get_instructions(code) if i.opname=='CALL'];assert len(offsets)==2
    pin=sampling_source_release(version)['points'][PREPARE]
    site=SglangReuseAMinimumApplySite(version,pin['module'],pin['sha256'],code_digest(code),offsets[0],offsets[1],
        tuple(i.offset for i in dis.get_instructions(code) if i.opname in {'RETURN_CONST','RETURN_VALUE'}),code)
    ctx=_context();scope=deepcopy(scope_override or fixture(version)[0].scope);scope['context_sha256']=sha256_hex(canonical_json(ctx))
    row=SglangReuseASamplingRowBinding(sha256_hex(canonical_json(scope)),'2'*64,'3'*64,'4'*64,scope['context_sha256'],0)
    def inert():return None
    source=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch','own-unused',sha256_hex(b'own'),code_digest(inert.__code__),(),inert.__code__)
    objid=lambda obj:sha256_hex(('own-apply-object:'+str(id(obj))).encode());events=[]
    observer=SglangReuseAMinimumApplyObserver(site,penalizer_class=cls,tensor_class=Opaque,where_callable=torch.where,
        binding_provider=lambda s,f:(row,),fields=lambda v:vars(v),object_fingerprint=objid,context_provider=lambda:ctx,
        emit=lambda e,p:events.append(p))
    monitor=SglangReuseASamplingCallMonitor((source,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda s,f:(row,),context_provider=lambda:ctx,emit=lambda *args:None)
    monitor.add_minimum_apply_observer(site,observer.call,observer.c_return,observer.returned)
    owner=cls();owner.mask=Opaque();owner.min_new_tokens=Opaque();owner.stop_token_penalties=Opaque();owner.len_output_tokens=Opaque()
    return site,scope,row,events,monitor,owner,Opaque(),observer


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_existing_call_and_python_return_sequence_is_observed_once_without_mask_or_gpu_qualification(version,tmp_path,monkeypatch):
    site,scope,row,events,monitor,owner,logits,observer=unit(tmp_path,monkeypatch,version)
    try:
        assert owner._apply(logits) is None and len(logits)==1
        assert [e['phase'] for e in events]==['WHERE_CALL','WHERE_RETURN','ADD_CALL','ADD_RETURN','PY_RETURN']
        review=review_minimum_apply_events(events,site,scopes={'0-before':scope})
        assert len(review['pairs'])==1 and review['pairs'][0]['source_program_call_return_complete']
        assert review['pairs'][0]['tensor_references_stable']
        assert all(not e['mask_values_verified'] and not e['device_completion_verified'] for e in events)
        assert sys.monitoring.get_events(3)==0
        with pytest.raises(ValueError,match='MONITOR_DEPENDENCY_INVALID'):
            monitor.add_minimum_apply_observer(site,observer.call,observer.c_return,observer.returned)
        def first():return 1
        def second():return 2
        def third():return 3
        def fourth():return 4
        for f in (first,second,third):monitor.add_call_observer(f.__code__,lambda *args:None)
        with pytest.raises(ValueError,match='ADDITIONAL_OBSERVER_INVALID'):monitor.add_call_observer(fourth.__code__,lambda *args:None)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('damage',['source','clock','row','claim','phase','offset','replay','refs'])
def test_strict_original_phase_and_source_guards_preserve_missing_or_changed_references(damage,tmp_path,monkeypatch):
    site,scope,row,events,monitor,owner,logits,observer=unit(tmp_path,monkeypatch)
    try:owner._apply(logits)
    finally:monitor.close()
    if damage=='refs':
        events[2]['tensor_fields_hmac_sha256']['min_new_tokens']='0'*64
        assert not review_minimum_apply_events(events,site,scopes={'0-before':scope})['pairs'][0]['tensor_references_stable'];return
    if damage=='source':events[1]['source_sha256']='0'*64
    elif damage=='clock':events[1]['monotonic_ns']=scope['window_ns']['end_ns']+1
    elif damage=='row':events[1]['row_index']=64
    elif damage=='claim':events[1]['mask_values_verified']=True
    elif damage=='phase':events.pop(1)
    elif damage=='offset':events[1]['instruction_offset']+=1
    else:events+=deepcopy(events)
    with pytest.raises(ValueError):review_minimum_apply_events(events,site,scopes={'0-before':scope})


@pytest.mark.parametrize('damage',[None,'different-owner','later-prepare','storage-changed','duplicate-generation','no-positive-scalar'])
def test_prepare_to_apply_join_requires_exact_unique_owner_row_context_and_reference_generation(damage,tmp_path,monkeypatch):
    site,scope,row,events,monitor,owner,logits,observer=unit(tmp_path,monkeypatch)
    try:owner._apply(logits)
    finally:monitor.close()
    review=review_minimum_apply_events(events,site,scopes={'0-before':scope});enter=events[0]
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index','context','penalizer_object_hmac_sha256','tensor_fields_hmac_sha256')
    prepared={k:deepcopy(enter[k]) for k in fixed};prepared.update(monotonic_ns=enter['monotonic_ns']-1,native_parent_operation_sha256='9'*64)
    candidates={k:deepcopy(prepared[k]) for k in fixed if k!='tensor_fields_hmac_sha256'}
    candidates.update(native_parent_operation_sha256='9'*64,positive_minimum_scalar_observed=True)
    returns={'records':[prepared]}
    if damage=='different-owner':prepared['penalizer_object_hmac_sha256']='0'*64
    elif damage=='later-prepare':prepared['monotonic_ns']=events[-1]['monotonic_ns']+1
    elif damage=='storage-changed':prepared['tensor_fields_hmac_sha256']['min_new_tokens']='0'*64
    elif damage=='duplicate-generation':returns['records'].append(deepcopy(prepared))
    elif damage=='no-positive-scalar':candidates['positive_minimum_scalar_observed']=False
    result=minimum_apply_candidates(returns,{'candidates':[candidates]},review)['candidates'][0]
    assert result['minimum_apply_program_bound_to_prepared_owner'] is (damage in {None,'no-positive-scalar'})
    assert result['positive_minimum_cpu_constructor_bound'] is (damage is None)
    assert not result['mask_values_verified'] and not result['device_completion_verified'] and not result['current_target_and_source_qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_fixed_source_apply_ast_loaded_code_and_descriptor_qualification_without_engine_execution(version,tmp_path):
    pin=sampling_source_release(version)['points'][PREPARE]
    raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes();path=tmp_path/'min-original.py';path.write_bytes(raw)
    found=[]
    def visit(code):
        if code.co_qualname==POINT:found.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0));assert len(found)==1
    function=types.FunctionType(found[0],{'__name__':pin['module']})
    site=prepare_minimum_apply_site(function,version=version,source_path=path,code_digest=code_digest)
    assert site.where_offset!=site.add_offset and apply_site_from_descriptor(apply_site_descriptor(site),version=version).code is None
    path.write_bytes(raw+b'\n')
    with pytest.raises(ValueError,match='SOURCE_BYTES_UNMATCHED'):prepare_minimum_apply_site(function,version=version,source_path=path,code_digest=code_digest)
    assert not any(name in sys.modules for name in ('torch','sglang','vllm'))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_sealed_source_parser_keeps_apply_program_metadata_distinct_from_preparation_and_device_evidence(version,tmp_path,monkeypatch):
    # Source-labeled EXAMPLE semantic packet, not a native engine event. Exact
    # original source qualification is tested separately above; no authority is
    # deserialized or claimed by this matching metadata.
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope);scope['context_sha256']=sha256_hex(canonical_json(_context()))
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    site,scope,row,events,monitor,owner,logits,observer=unit(tmp_path,monkeypatch,version,scope)
    try:owner._apply(logits)
    finally:monitor.close()
    pin=sampling_source_release(version)['points'][PREPARE]
    raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes();path=tmp_path/'fixed-uncalled.py';path.write_bytes(raw)
    found=[]
    def visit(code):
        if code.co_qualname==POINT:found.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    function=types.FunctionType(found[0],{'__name__':pin['module']})
    actual=prepare_minimum_apply_site(function,version=version,source_path=path,code_digest=code_digest)
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],settings_sha256=receipt['config_sha256'],
        sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],writer_helper_sha256=BASE_SHA256,context=_context(),producer_authenticated=False)
    values=[('START',start),('MINIMUM_APPLY_SITE',apply_site_descriptor(actual))]
    for event in events:
        e={**event,'module':actual.module,'source_sha256':actual.source_sha256,'code_sha256':actual.code_sha256}
        e['instruction_offset']=actual.returns[0] if e['phase']=='PY_RETURN' else actual.where_offset if e['phase'].startswith('WHERE') else actual.add_offset
        values.append(('MINIMUM_APPLY',e))
    values.append(('END',dict(reason='SEALED')))
    previous='0'*64;lines=[];stamp=0
    for seq,(event,payload) in enumerate(values):
        stamp=max(stamp+1,payload.get('monotonic_ns',0))
        line=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        previous=sha256_hex(line);lines.append(line)
    _,summary=parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
    assert len(summary['minimum_apply_review']['pairs'])==1
    candidate=summary['minimum_apply_source_review']['candidates'][0]
    assert candidate['matching_preparation_generations']==0 and not candidate['minimum_apply_program_bound_to_prepared_owner']
    assert not candidate['mask_values_verified'] and not candidate['device_completion_verified']

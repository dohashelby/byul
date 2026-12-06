"""Exact empty-guard program boundary on owned fixtures; no engine/device run."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import os,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_stop import (
    POINT,_comparison_offsets,_empty_return_offsets,prepare_stop_site,
    SglangReuseAStopComparisonSite,SglangReuseAStopComparisonObserver,
    stop_site_descriptor,stop_site_from_descriptor,review_stop_events,
    capture_requested_stop_literals)
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release,BATCH
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort
from test_native_a_sampling_seed_membership import specimen
from test_native_a_sampling_stop import unit
from test_native_a_sampling_stop_consumption import example


RAW=b'''class Req:
 def _check_str_based_finish(self):
  if len(self.sampling_params.stop_strs)>0 or len(self.sampling_params.stop_regex_strs)>0:
   stop_str="OWNED-STOP"
   tail_str="OWNED-STOP"
   stop_str_in_tail=stop_str in tail_str
   if stop_str_in_tail: return True
  return False
'''


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_local_hook_observes_empty_guard_without_return_delivery_or_device_claim(version,tmp_path,monkeypatch):
    old,scope,bound,events,seen,monitor,unused,observer=unit(tmp_path,monkeypatch,version)
    monitor.close()
    ns={};exec(compile(RAW,str(tmp_path/'owned-empty.py'),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['Req'];code=cls._check_str_based_finish.__code__
    site=replace(old,code=code,code_sha256=code_digest(code),offsets=_comparison_offsets(RAW,code),
        empty_offsets=_empty_return_offsets(RAW,code))
    payload={k:v for k,v in bound.items() if k not in {'stop_value_hmac_sha256','tail_comparison_result'}}
    payload.update(stop_count=0,regex_count=0);ctx=observer.context();got=[]
    observer=SglangReuseAStopComparisonObserver(site,binding_provider=lambda *a,**kw:payload,
        context_provider=lambda:ctx,emit=lambda event,data:got.append((event,data)))
    # Own inert Python function only. The real fixed source below is uncalled.
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingCallMonitor
    monitor=SglangReuseASamplingCallMonitor(tuple(monitor.sites.values()),tool_id=3,
        tensor_callable=sys.modules['torch'].tensor,binding_provider=lambda *a:(),
        context_provider=lambda:ctx,emit=lambda *a:None)
    monitor.add_stop_comparison_observer(observer)
    req=cls();req.sampling_params=types.SimpleNamespace(stop_strs=[],stop_regex_strs=[])
    try:
        assert req._check_str_based_finish() is False
        assert len(got)==1 and got[0][0]=='STOP_EMPTY'
        assert sys.monitoring.get_events(3)==0
        parsed=review_stop_events([got[0][1]],site,scopes={'owned':scope})
        assert parsed['records']==[] and len(parsed['empty_records'])==1
        assert not parsed['empty_records'][0]['full_stop_decision_verified']
        assert not parsed['empty_records'][0]['device_completion_verified']
        assert b'OWNED-STOP' not in canonical_json(parsed)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None
    descriptor=stop_site_descriptor(site)
    assert stop_site_from_descriptor(descriptor,version=version).empty_offsets==site.empty_offsets
    descriptor.pop('empty_offsets')
    assert stop_site_from_descriptor(descriptor,version=version).empty_offsets==()  # saved v1 remains readable


@pytest.mark.parametrize('damage',['scope','source','clock','offset','count','bool-count','raw','claim'])
def test_empty_event_closed_parser_rejects_mismatch_and_false_qualification(damage,tmp_path,monkeypatch):
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch)
    monitor.close();site=replace(site,empty_offsets=(999,))
    ctx=observer.context();payload={k:v for k,v in bound.items() if k not in {'stop_value_hmac_sha256','tail_comparison_result'}}
    payload.update(stop_count=0,regex_count=0);got=[]
    observer=SglangReuseAStopComparisonObserver(site,binding_provider=lambda *a,**kw:payload,
        context_provider=lambda:ctx,emit=lambda event,data:got.append(data))
    observer.instruction(site.code,999,types.SimpleNamespace(f_code=site.code))
    assert len(got)==1
    if damage=='scope':got[0]['scope_sha256']='0'*64
    elif damage=='source':got[0]['source_sha256']='0'*64
    elif damage=='clock':got[0]['monotonic_ns']=scope['window_ns']['end_ns']+1
    elif damage=='offset':got[0]['instruction_offset']=site.offsets[0]
    elif damage=='count':got[0]['stop_count']=1
    elif damage=='bool-count':got[0]['stop_count']=False
    elif damage=='raw':got[0]['tail_str']='unaccepted field'
    else:got[0]['full_stop_decision_verified']=True
    with pytest.raises(ValueError):review_stop_events(got,site,scopes={'owned':scope})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_witness_precedes_exact_empty_container_read_and_nonempty_is_not_qualified(version,monkeypatch):
    provider,prior,frame,row,batch,req,params,table,witness,calls,ctx=specimen(monkeypatch,version)
    site=types.SimpleNamespace(version=version,point=POINT,module=BATCH,code=frame.f_code,
        source_sha256=binding_source_release(version)['modules'][BATCH]['sha256'])
    frame.f_locals={'self':req};params.stop_strs=[];params.stop_regex_strs=[]
    result=provider.stop_comparison_binding(site,frame,empty=True)
    assert result['stop_count']==result['regex_count']==0 and calls==[('owned-request',ctx)]
    for name in ('stop_strs','stop_regex_strs'):
        setattr(params,name,['private ignored value'])
        assert provider.stop_comparison_binding(site,frame,empty=True) is None
        setattr(params,name,[])
    class Trap(list):
        def __len__(self):pytest.fail('untrusted container inspected')
    params.stop_strs=Trap()
    assert provider.stop_comparison_binding(site,frame,empty=True) is None
    req.rid='not-owned';params.stop_strs=Trap()
    assert provider.stop_comparison_binding(site,frame,empty=True) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_tag_actual_fd_code_and_empty_branch_qualification_compile_only(version,tmp_path):
    pin=binding_source_release(version)['modules'][BATCH]
    root=Path(os.environ['BYUL_A_PROCESSING_SOURCE_ROOT'])/version/'python'
    raw=(root/pin['path']).read_bytes();path=tmp_path/'schedule_batch.py';path.write_bytes(raw)
    codes=[]
    def visit(code):
        if code.co_qualname==POINT:codes.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    assert len(codes)==1
    fn=types.FunctionType(codes[0],{'__name__':BATCH})
    site=prepare_stop_site(fn,version=version,source_path=str(path),code_digest=code_digest)
    assert len(site.empty_offsets)==1 and set(site.empty_offsets).isdisjoint(site.offsets)
    path.write_bytes(raw+b'\n')
    with pytest.raises(ValueError,match='SOURCE_BYTES_UNMATCHED'):
        prepare_stop_site(fn,version=version,source_path=str(path),code_digest=code_digest)


def empty_example(tmp_path,version,*,present=True):
    plan,name,original,expected,native,capture,old,cohort,keyraw,mode=example(tmp_path,version)
    plan._bodies[name]['stop']=[];plan.cases[name]['body_sha256']=sha256_hex(canonical_json(plan.body(name)))
    original=replace(original,capture=replace(original.capture,case_binding_sha256=plan.binding(name,expected)),
        response_capture=replace(original.response_capture,case_binding_sha256=plan.binding(name,expected)))
    case=native['cases'][name];case['frontend_normalized_dto_candidates'][0]['dto']['state']['snapshot']['container_counts']['stop_strs']['count']=0
    case['stop_comparison_candidates']=[]
    case['empty_stop_branch_candidates']=[dict(schema='guard-sglang-empty-stop-branch-event/1',
        scope_sha256=case['scope_sha256'],native_request_hmac_sha256=case['native_request_hmac_sha256'],
        membership_record_sha256='3'*64,source_receipt_sha256='4'*64,stop_count=0,regex_count=0)] if present else []
    capture=replace(capture,case_binding_sha256=original.capture.case_binding_sha256,native_case_sha256=sha256_hex(canonical_json(case)))
    stop=capture_requested_stop_literals(plan,cohort,name,native,keyraw)
    return plan,name,original,expected,native,capture,stop,mode


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('present',[False,True])
def test_protected_consumer_distinguishes_actual_empty_guard_from_normalized_zero_only(version,present,tmp_path):
    plan,name,original,expected,native,capture,stop,mode=empty_example(tmp_path,version,present=present)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert result['source_argument_path_verified'] is present
    assert result['exposed_stop']['empty_stop_worker_branch_verified'] is present
    assert not result['exposed_stop']['actual_stop_consumer_verified']  # no invented literal comparison
    assert not result['exposed_stop']['full_stop_decision_verified'] and not result['device_completion_verified']
    assert not stop.review['all_requested_stops_compared'] and not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['scope','request','native-case','events','forged-empty'])
def test_other_request_or_mutated_empty_capture_cannot_close_existing_consumer(damage,tmp_path):
    plan,name,original,expected,native,capture,stop,mode=empty_example(tmp_path,'0.5.23')
    if damage=='scope':stop=replace(stop,scope_sha256='0'*64)
    elif damage=='request':native['cases'][name]['empty_stop_branch_candidates'][0]['native_request_hmac_sha256']='0'*64
    elif damage=='native-case':stop=replace(stop,native_case_sha256='0'*64)
    elif damage=='events':stop.review['empty_stop_branch_events_sha256']='0'*64
    else:
        changed=deepcopy(stop.review);changed['empty_stop_worker_branch_observed']=False
        stop=replace(stop,review=changed,review_sha256=sha256_hex(canonical_json(changed)))
    with pytest.raises(ValueError):review_sampling_normal_consumption(plan,name,original,expected=expected,
        native_review=native,capture=capture,stop_capture=stop,target_identity=mode)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('tag',['STOP_EMPTY','STOP_COMPARE'])
def test_sealed_collection_preserves_empty_branch_kind_and_does_not_issue_source_authority(version,tag,tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch,version)
    monitor.close();site=replace(site,empty_offsets=(999,));got=[];ctx=observer.context()
    payload={k:v for k,v in bound.items() if k not in {'stop_value_hmac_sha256','tail_comparison_result'}}
    payload.update(stop_count=0,regex_count=0)
    observer=SglangReuseAStopComparisonObserver(site,binding_provider=lambda *a,**kw:payload,
        context_provider=lambda:ctx,emit=lambda event,data:got.append(data))
    observer.instruction(site.code,999,types.SimpleNamespace(f_code=site.code));assert len(got)==1
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    got[0]['scope_sha256']=sha256_hex(canonical_json(scope))
    start=dict(schema=SCHEMA,profile=PROFILE,commit=binding_source_release(version)['source_commit'],
        session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=ctx,producer_authenticated=False)
    rows=[('START',start),('STOP_SITE',stop_site_descriptor(site)),(tag,got[0]),('END',{'reason':'SEALED'})]
    previous='0'*64;stamp=0;lines=[]
    for seq,(name,value) in enumerate(rows):
        stamp=max(stamp+1,value.get('monotonic_ns',0))
        line=canonical_json(dict(seq=seq,event=name,monotonic_ns=stamp,previous_sha256=previous,payload=value))+b'\n'
        lines.append(line);previous=sha256_hex(line)
    if tag=='STOP_COMPARE':
        with pytest.raises(ValueError,match='EVENT_KIND_INVALID'):
            parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
    else:
        _,summary=parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
        assert len(summary['stop_comparison_review']['empty_records'])==1
        assert summary['stop_comparison_review']['records']==[]
        assert not summary['physical_process_binding_verified'] and not summary['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exposed_phase_cannot_replace_empty_worker_event_with_normalization_or_path_boolean(version,tmp_path):
    from test_native_a_sampling_exposure_conditions import declared
    from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import review_sampling_exposed_conditions
    plan,expected,review,*_=declared(tmp_path,version)
    assert review_sampling_exposed_conditions(plan,review,expected=expected)['all_exposed_phase_conditions_satisfied']
    stop=review['normal_source_consumption']['stop-empty-boundary']['exposed_stop']
    stop.pop('empty_stop_worker_branch_verified')
    result=review_sampling_exposed_conditions(plan,review,expected=expected)
    assert result['conditions']['empty_stop_boundary_normalization_and_runner_path']['state']=='unobserved'
    assert not result['all_exposed_phase_conditions_satisfied'] and not result['runner_consumption_verified_collected']

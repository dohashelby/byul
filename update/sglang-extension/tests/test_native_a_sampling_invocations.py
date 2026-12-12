"""Real local inert Python calls + declared host metadata, never engine proof."""
from copy import deepcopy
from dataclasses import replace
import dis
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import (
    SglangReuseASamplingProcessingSite,SglangReuseASamplingProcessingObserver,review_processing_events)
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import review_seed_helper_events,seed_helper_candidates
from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import FIELDS
from guard_sglang.native_a.sglang_reuse_a_sampling_invocations import review_sampling_invocations,validate_sampling_invocation_accounting
from test_native_a_sampling_seed_helper import unit,constructor_row


def specimen(tmp_path,monkeypatch,version,*,none=False,failed=False):
    site,scope,row,info,seed_events,_,monitor,owner,seed_observer,marker,objid=unit(tmp_path,monkeypatch,version,none=none)
    context=seed_observer.context();info.is_all_greedy=False
    for name in FIELDS.values():setattr(info,name,type(info.sampling_seed)() if not none else object())
    def trace(stage):pass
    def forward(self,sampling_info):
        trace('forward_enter');trace('preprocess_enter');trace('preprocess_returned')
        result=self._sample_from_probs(None,sampling_info,None,True)
        trace('greedy_enter');trace('greedy_returned');trace('token_sync_enter');trace('token_sync_returned');trace('forward_returned')
        if failed:raise marker
        return result
    monkeypatch.setattr(type(owner),'forward',forward)
    calls=[i.offset for i in dis.get_instructions(forward) if i.opname=='CALL'];assert len(calls)==9
    labels=('forward_enter','preprocess_enter','preprocess_returned','greedy_enter','greedy_returned',
        'token_sync_enter','token_sync_returned','forward_returned')
    offsets=tuple(zip(calls[:3]+calls[4:],labels))
    processing_site=SglangReuseASamplingProcessingSite(version,'Sampler.forward',site.module,site.source_sha256,
        code_digest(forward.__code__),code_digest(trace.__code__),offsets,
        tuple(i.offset for i in dis.get_instructions(forward) if i.opname in {'RETURN_VALUE','RETURN_CONST'}),forward.__code__,trace)
    seed_observer.forward=processing_site;events=[]
    observer=SglangReuseASamplingProcessingObserver(processing_site,sampler_class=type(owner),
        binding_provider=lambda *a:(row,),fields=vars,object_fingerprint=objid,context_provider=lambda:context,
        emit=lambda e,p:events.append(p))
    monitor.add_call_observer(forward.__code__,observer.call,return_callback=observer.returned)
    try:
        for _ in range(2):
            if failed:
                with pytest.raises(type(marker)) as caught:owner.forward(info)
                assert caught.value is marker
            else:assert owner.forward(info) is info.sampling_seed
    finally:monitor.close()
    progress=review_processing_events(events,processing_site,scopes={'own':scope})
    seed_review=review_seed_helper_events(seed_events,(site,),scopes={'own':scope})
    ctor=constructor_row(seed_events[0],none=none);ctor['monotonic_ns']=events[0]['monotonic_ns']-1
    generation={k:ctor[k] for k in ('scope_sha256','native_request_hmac_sha256','membership_record_sha256',
        'source_receipt_sha256','row_index','context','sampling_info_object_hmac_sha256','native_parent_operation_sha256')}
    generation.update(constructor_returned_ns=ctor['monotonic_ns'],
        host_operation_sha256_by_field={k:f'{n+10:064x}' for n,k in enumerate(FIELDS)},
        four_scalar_host_calls_bound_to_native_parent_return=True,normalized_four_scalars_bound_to_this_native_parent_return=True,
        paths=[dict(sampler_operation_sha256=p['entered']['operation_sha256'],
            sampler_entered_ns=p['entered']['monotonic_ns'],sampler_returned_ns=p['returned']['monotonic_ns'],
            thread_id=p['entered']['thread_id'],same_constructor_and_sampler_tensor_references=True,
            sampler_program_progress_observed=True,sampler_native_python_return_observed=True) for p in progress['pairs']])
    case=dict(scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
        sampler_processing_candidates=progress['pairs'],sampler_incomplete_entries=progress['incomplete_entries'],
        sampler_recording_bounds_observed=progress['event_bound_reached'],
        seed_helper_candidates=seed_helper_candidates({'records':[ctor]},seed_review)['candidates'])
    return case,generation,seed_review,progress


def review(case,gen,version='0.5.23'):
    return review_sampling_invocations(case,[(gen,True)],version=version,case_id='own',capture_sha256='a'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('none',[False,True])
def test_two_actual_inert_calls_retain_per_operation_scalar_and_seed_reference_counts_without_total_or_values(version,none,tmp_path,monkeypatch):
    case,gen,_,_=specimen(tmp_path,monkeypatch,version,none=none);result=review(case,gen,version)
    validate_sampling_invocation_accounting(result,case_id='own',capture_sha256='a'*64)
    assert result['completed_sampler_observations']==result['constructor_bound_sampler_observations']==2
    assert result['unreturned_sampler_observations']==0 and len(result['invocations'])==2
    assert all(n==2 for n in result['scalar_argument_path_observations'].values())
    assert result['attributed_seed_helper_observations']==2
    assert result['constructor_bound_seed_helper_observations']==(0 if none else 2)
    assert result['none_seed_helper_observations']==(2 if none else 0) and result['gaps']==[]
    assert result['actual_invocation_total'] is None and not result['generation_coverage_complete']
    assert not result['sampler_values_verified'] and not result['device_effect_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_exception_keeps_selected_entries_without_fabricating_python_return_or_enclosing_helper(version,tmp_path,monkeypatch):
    case,gen,_,progress=specimen(tmp_path,monkeypatch,version,failed=True)
    assert progress['incomplete_native_returns']==2 and len(progress['incomplete_entries'])==2
    result=review(case,gen,version)
    assert result['completed_sampler_observations']==0 and result['unreturned_sampler_observations']==2
    assert result['attributed_seed_helper_observations']==0
    assert 'sampling_selected_native_return_unobserved' in result['gaps']
    assert 'sampling_seed_helper_sampler_enclosure_unmatched' in result['gaps']


@pytest.mark.parametrize('damage',['pair-missing','incomplete-missing','helpers-missing','duplicate-pair','duplicate-helper',
    'foreign-request','clock','generation','generation-replay','host-extra','thread','legacy-helper','legacy-constructor','bounded'])
def test_missing_legacy_duplicate_generation_or_other_request_cannot_inflate_attributed_counts(damage,tmp_path,monkeypatch):
    case,gen,_,_=specimen(tmp_path,monkeypatch,'0.5.23')
    if damage=='pair-missing':case.pop('sampler_processing_candidates')
    elif damage=='incomplete-missing':case.pop('sampler_incomplete_entries')
    elif damage=='helpers-missing':case.pop('seed_helper_candidates')
    elif damage=='duplicate-pair':case['sampler_processing_candidates']*=2
    elif damage=='duplicate-helper':case['seed_helper_candidates']*=2
    elif damage=='foreign-request':case['sampler_processing_candidates'][0]['entered']['native_request_hmac_sha256']='0'*64
    elif damage=='clock':case['seed_helper_candidates'][0]['helper_returned_ns']+=10**12
    elif damage=='generation':gen['native_parent_operation_sha256']='0'*64
    elif damage=='generation-replay':
        result=review_sampling_invocations(case,[(gen,True),(deepcopy(gen),True)],version='0.5.23',case_id='own',capture_sha256='a'*64)
        assert result['constructor_bound_sampler_observations']==0 and result['gaps'];return
    elif damage=='host-extra':gen['host_operation_sha256_by_field']['unselected']='OWNED extra not reportable'
    elif damage=='thread':case['seed_helper_candidates'][0]['thread_id']+=1
    elif damage=='legacy-helper':case['seed_helper_candidates'][0].pop('helper_entered_ns')
    elif damage=='legacy-constructor':gen.pop('constructor_returned_ns')
    else:case['sampler_recording_bounds_observed']=True
    result=review(case,gen)
    assert result['gaps'] and result['actual_invocation_total'] is None
    assert result['completed_sampler_observations'] is None if damage=='pair-missing' else result['completed_sampler_observations']<=2
    if damage=='helpers-missing':assert result['attributed_seed_helper_observations'] is None
    if damage=='incomplete-missing':assert result['unreturned_sampler_observations'] is None
    assert b'OWNED extra' not in canonical_json(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_protected_normal_consumer_and_required_phase_both_preserve_new_call_review(version,tmp_path,monkeypatch):
    from test_native_a_sampling_consumption import specimen as base
    from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
    from test_native_a_sampling_exposure_conditions import declared
    from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import review_sampling_exposed_conditions
    plan,name,original,expected,native,capture=base(tmp_path,version)
    case,gen,_,_=specimen(tmp_path,monkeypatch,version);gen['seed_constructor']={}
    old=native['cases'][name];old.update(case,sampling_info_to_processor_candidates=[gen])
    for dto in old['frontend_normalized_dto_candidates']:
        dto['dto'].update(scope_sha256=case['scope_sha256'],native_request_hmac_sha256=case['native_request_hmac_sha256'])
    old['candidates']=[dict(scope_sha256=case['scope_sha256'],native_request_hmac_sha256=case['native_request_hmac_sha256'],
        field=k,host_operation_sha256=gen['host_operation_sha256_by_field'][k],native_parent_operation_sha256=gen['native_parent_operation_sha256'],
        normalized_to_host_scalar_equal=True,frontend_to_input_dispatch_candidate_bound=True) for k in FIELDS]
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(old)))
    source=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,capture=capture)
    accounting=source['sampling_invocation_accounting'];assert accounting['completed_sampler_observations']==2
    assert accounting['protected_capture_sha256']==source['protected_capture_sha256']
    # Existing phase fixture explicitly declares other conditions. Only this
    # produced diagnostic shape is transferred; it is not actual field proof.
    exposed,required,phase,*_=declared(tmp_path,version);selected='seed-normal-boundary'
    copied=deepcopy(accounting);copied['case_id']=selected
    phase['normal_source_consumption'][selected].update(protected_capture_sha256=source['protected_capture_sha256'],sampling_invocation_accounting=copied)
    result=review_sampling_exposed_conditions(exposed,phase,expected=required)
    assert result['sampling_invocation_observations'][selected]==copied
    assert not result['runner_consumption_verified_collected'] and not result['whole_check_verified']
    copied['raw']='OWNED unselected data'
    assert review_sampling_exposed_conditions(exposed,phase,expected=required)['sampling_invocation_observations'][selected] is None


@pytest.mark.parametrize('damage',['raw','count-bool','count-total','bound','helper-count','helper-replay','context','clock',
    'row-replay','host-extra','extra-gap','claim','whole-total','capture'])
def test_report_receiver_rejects_changed_counts_extra_data_or_unqualified_total(damage,tmp_path,monkeypatch):
    case,gen,_,_=specimen(tmp_path,monkeypatch,'0.5.23');result=review(case,gen)
    if damage=='raw':result['body']='OWNED unselected'
    elif damage=='count-bool':result['completed_sampler_observations']=True
    elif damage=='count-total':result['completed_sampler_observations']=3
    elif damage=='bound':
        result['constructor_bound_sampler_observations']=1;result['scalar_argument_path_observations']={k:1 for k in FIELDS}
    elif damage=='helper-count':result['attributed_seed_helper_observations']=3
    elif damage=='helper-replay':result['invocations'][1]['seed_helper_operation_sha256']=list(result['invocations'][0]['seed_helper_operation_sha256'])
    elif damage=='context':result['invocations'][0]['context_sha256']=None
    elif damage=='clock':result['invocations'][0]['returned_ns']=result['invocations'][0]['entered_ns']-1
    elif damage=='row-replay':result['invocations'][1]=deepcopy(result['invocations'][0])
    elif damage=='host-extra':result['invocations'][0]['host_operation_sha256_by_field']['private']='OWNED'
    elif damage=='extra-gap':result['gaps'].append('sampling_OWNED_UNRECOGNIZED_TEXT')
    elif damage=='claim':result['generation_coverage_complete']=True
    elif damage=='whole-total':result['actual_invocation_total']=2
    else:result['protected_capture_sha256']='0'*64
    with pytest.raises(ValueError):validate_sampling_invocation_accounting(result,case_id='own',capture_sha256='a'*64)

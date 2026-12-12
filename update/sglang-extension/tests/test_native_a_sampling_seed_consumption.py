"""Own inert helper events -> declared protected consumer, never field proof."""
from dataclasses import replace
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import review_seed_helper_events,seed_helper_candidates
from guard_sglang.native_a.sglang_reuse_a_sampling_stop import capture_requested_stop_literals
from guard_sglang.native_a.sglang_reuse_a_sampling_auxiliary import auxiliary_snapshot
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from test_native_a_sampling_seed_helper import unit,constructor_row
from test_native_a_sampling_stop_consumption import example


def specimen(tmp_path,monkeypatch,version,*,none=False):
    plan,name,original,expected,native,capture,stop,cohort,keyraw,mode=example(tmp_path,version)
    plan._bodies[name]['seed']=7;plan.cases[name]['body_sha256']=sha256_hex(canonical_json(plan.body(name)))
    original=replace(original,capture=replace(original.capture,case_binding_sha256=plan.binding(name,expected)),
        response_capture=replace(original.response_capture,case_binding_sha256=plan.binding(name,expected)))
    site,scope,row,info,events,gaps,monitor,owner,*_=unit(tmp_path,monkeypatch,version,none=none)
    try:owner.forward(info)
    finally:monitor.close()
    case=native['cases'][name];parent=case['sampling_info_to_processor_candidates'][0]
    for event in events:
        event['scope_sha256']=case['scope_sha256'];event['native_request_hmac_sha256']=case['native_request_hmac_sha256']
    # Declared metadata pairing exercises the reducer; it is not the actual
    # current-worker source/receipt tested by Main's independent live verifier.
    scope=cohort['prepared']['cohort_selection_scopes'][cohort['logical_to_native_case'][name]]
    ctor=constructor_row(events[0],none=none);ctor['native_parent_operation_sha256']=parent['native_parent_operation_sha256']
    parent.update({k:ctor[k] for k in ('membership_record_sha256','source_receipt_sha256','row_index','context',
        'sampling_info_object_hmac_sha256','seed_constructor')})
    state=case['frontend_normalized_dto_candidates'][0]['dto']['state']
    state['auxiliary_sampling']=auxiliary_snapshot(types.SimpleNamespace(sampling_seed=7,stop_str_max_len=0,stop_regex_max_len=0),vars)
    helper=review_seed_helper_events(events,(site,),scopes={'owned':scope})
    case['seed_helper_candidates']=seed_helper_candidates({'records':[ctor]},helper)['candidates']
    capture=replace(capture,case_binding_sha256=original.capture.case_binding_sha256,
        current_worker_context_sha256=sha256_hex(canonical_json(parent['context'])),
        native_case_sha256=sha256_hex(canonical_json(case)))
    stop=capture_requested_stop_literals(plan,cohort,name,native,keyraw)
    return plan,name,original,expected,native,capture,stop,mode


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_helper_boundary_consumes_matching_seed_generation_without_numeric_device_or_whole_qualification(version,tmp_path,monkeypatch):
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,version)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert result['source_argument_path_verified'] and not result['gaps']
    seed=result['exposed_seed']
    assert seed['normalized_seed_corresponds'] and seed['selected_constructor_seed_corresponds']
    assert seed['sampler_seed_consumption_verified']
    assert seed['observed_boundary']=='original_seed_helper_argument_and_python_return'
    assert not seed['seed_tensor_values_verified'] and not result['materialized_device_values_verified']
    assert not result['device_completion_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_disabled_constructor_and_None_helper_argument_are_preserved_as_nonmaterialization(version,tmp_path,monkeypatch):
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,version,none=True)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    seed=result['exposed_seed']
    assert seed['seed_helper_none_argument_observed'] and not seed['sampler_seed_consumption_verified']
    assert seed['source_nonmaterialization'] and not result['source_argument_path_verified']
    assert 'sampling_actual_seed_consumer_unobserved' in result['gaps']
    assert not result['verified_boundary_violation_candidates']


@pytest.mark.parametrize('damage',['missing','generation','info','parent','row','source-receipt','helper-return','selected-seed','context'])
def test_other_request_generation_worker_or_missing_helper_cannot_close_seed_consumer(damage,tmp_path,monkeypatch):
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,'0.5.23')
    case=native['cases'][name];candidate=case['seed_helper_candidates'][0]
    if damage=='missing':case['seed_helper_candidates']=[]
    elif damage=='generation':candidate['matching_constructor_generations']=2
    elif damage=='info':candidate['sampling_info_object_hmac_sha256']='0'*64
    elif damage=='parent':candidate['native_parent_operation_sha256']='0'*64
    elif damage=='row':candidate['row_index']=1
    elif damage=='source-receipt':candidate['source_receipt_sha256']='0'*64
    elif damage=='helper-return':candidate['helper_python_entry_return_verified']=False
    elif damage=='selected-seed':case['sampling_info_to_processor_candidates'][0]['seed_constructor']['selected_seed']['value']=8
    else:candidate['context']={**candidate['context'],'pid':candidate['context']['pid']+1}
    # Independent EXAMPLE current-case receipt matches this deliberately changed
    # source metadata; semantic mismatch must remain a gap inside that receipt.
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    stop=replace(stop,native_case_sha256=capture.native_case_sha256)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert not result['exposed_seed']['sampler_seed_consumption_verified']
    assert not result['source_argument_path_verified']

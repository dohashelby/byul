"""Protected normal consumer integration on explicit EXAMPLE metadata only."""
from copy import deepcopy
from dataclasses import replace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_sampling_stop import (
    capture_requested_stop_literals,qualified_stop_input_review,stop_fingerprint)
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from test_native_a_sampling_live_target import specimen


def example(tmp_path,version):
    # Existing declared journal/independent response metadata helper. Original
    # Linux Runtime store tests are separate and must still run on Linux.
    plan,expected,mode,name,original=specimen(tmp_path,version)
    rid='1'*64;scope='2'*64;parent='3'*64;context={'unit':'EXAMPLE-worker'}
    from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import FIELDS
    from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import SglangReuseASamplingConsumptionCapture
    values=dict(temperature=1.0,top_p=1.0,top_k=1,min_p=0.0,min_new_tokens=0,max_new_tokens=1)
    state=dict(snapshot=dict(scalars={k:dict(present=True,type_supported=True,value=v) for k,v in values.items()}),
        scalar_categories={k:'int' if type(v) is int else 'finite_float' for k,v in values.items()})
    hosts=[dict(scope_sha256=scope,native_request_hmac_sha256=rid,field=field,host_operation_sha256=f'{i+4:064x}',
        native_parent_operation_sha256=parent,normalized_to_host_scalar_equal=True,frontend_to_input_dispatch_candidate_bound=True)
        for i,field in enumerate(FIELDS)]
    info=dict(scope_sha256=scope,native_request_hmac_sha256=rid,native_parent_operation_sha256=parent,context=context,row_index=0,
        host_operation_sha256_by_field={h['field']:h['host_operation_sha256'] for h in hosts},
        four_scalar_host_calls_bound_to_native_parent_return=True,normalized_four_scalars_bound_to_this_native_parent_return=True,
        paths=[dict(same_constructor_and_sampler_tensor_references=True,sampler_program_progress_observed=True,
            sampler_native_python_return_observed=True)])
    case=dict(scope_sha256=scope,native_request_hmac_sha256=rid,candidates=hosts,sampling_info_to_processor_candidates=[info],
        frontend_normalized_dto_candidates=[dict(normalized_object_to_native_dto=True,
            dto=dict(scope_sha256=scope,native_request_hmac_sha256=rid,state=state))],minimum_prepare_apply_candidates=[])
    native=dict(schema='guard-sglang-sampling-trial-native-review/1',cases={name:case},original_pair={'unit_example_sha256':'e'*64})
    cap=original.capture
    capture=SglangReuseASamplingConsumptionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,cap.journal_sha256,
        cap.request_id_sha256,cap.response_receipt_sha256,sha256_hex(canonical_json(native['original_pair'])),
        sha256_hex(canonical_json(case)),'a'*64,'b'*64,'c'*64,
        sha256_hex(canonical_json(case['sampling_info_to_processor_candidates'][0]['context'])))
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    keyraw=private['input-path-req08-key.json'];_,key,key_sha=decode_key(keyraw)
    plan.scope['identity_session_sha256']=key_sha;plan.scope_sha=sha256_hex(canonical_json(plan.scope))
    plan._bodies[name]['stop']=['OWNED-EXAMPLE-STOP']
    plan.cases[name]['body_sha256']=sha256_hex(canonical_json(plan.body(name)))
    original=replace(original,capture=replace(original.capture,case_binding_sha256=plan.binding(name,expected)),
        response_capture=replace(original.response_capture,case_binding_sha256=plan.binding(name,expected)))
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    selected=cohort['prepared']['cohort_selection_scopes'][cohort['logical_to_native_case'][name]]
    old_scope=native['cases'][name]['scope_sha256'];scope=sha256_hex(canonical_json(selected))
    def rebound(value):
        if type(value) is dict:return {k:rebound(v) for k,v in value.items()}
        if type(value) is list:return [rebound(v) for v in value]
        return scope if value==old_scope else value
    native=rebound(native);case=native['cases'][name]
    state=case['frontend_normalized_dto_candidates'][0]['dto']['state']
    state['snapshot']['container_counts']={'stop_strs':{'present':True,'count':1}}
    case['stop_comparison_candidates']=[dict(scope_sha256=scope,native_request_hmac_sha256=case['native_request_hmac_sha256'],
        membership_record_sha256='3'*64,source_receipt_sha256='4'*64,
        stop_value_hmac_sha256=stop_fingerprint(key,plan.body(name)['stop'][0]),tail_comparison_result=False)]
    capture=replace(capture,case_binding_sha256=original.capture.case_binding_sha256,
        native_case_sha256=sha256_hex(canonical_json(case)))
    stop=capture_requested_stop_literals(plan,cohort,name,native,keyraw)
    return plan,name,original,expected,native,capture,stop,cohort,keyraw,mode


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_protected_normal_consumer_accepts_exact_private_stop_comparison_only_as_that_boundary(version,tmp_path):
    plan,name,original,expected,native,capture,stop,cohort,keyraw,mode=example(tmp_path,version)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert result['source_argument_path_verified']
    observed=result['exposed_stop']
    assert observed['normalized_count_corresponds'] and observed['actual_stop_consumer_verified']
    assert observed['observed_boundary']=='original_requested_stop_in_tail_comparison'
    assert not observed['full_stop_decision_verified']
    assert not result['whole_scope_complete'] and not result['device_completion_verified']
    assert result['verified_boundary_violation_candidates']==[] and not result['gaps']
    assert b'OWNED-EXAMPLE-STOP' not in canonical_json(result)
    for missing in (None,vars(stop)):
        gap=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
            capture=capture,stop_capture=missing,target_identity=mode)
        assert not gap['source_argument_path_verified'] and not gap['exposed_stop']['actual_stop_consumer_verified']
        assert 'sampling_actual_stop_consumer_unobserved' in gap['gaps']


@pytest.mark.parametrize('damage',['version','scope','policy','case','body','native-case','key','review',
    'forged-full','events','request-set','count','missing-source'])
def test_other_attempt_or_mutated_receipt_cannot_close_stop_consumer(damage,tmp_path):
    plan,name,original,expected,native,capture,stop,cohort,keyraw,mode=example(tmp_path,'0.5.23')
    if damage=='version':stop=replace(stop,version='0.5.22')
    elif damage=='scope':stop=replace(stop,scope_sha256='0'*64)
    elif damage=='policy':stop=replace(stop,policy_values_sha256='0'*64)
    elif damage=='case':stop=replace(stop,case_id='other')
    elif damage=='body':stop=replace(stop,body_sha256='0'*64)
    elif damage=='native-case':stop=replace(stop,native_case_sha256='0'*64)
    elif damage=='key':stop=replace(stop,private_session_sha256='0'*64)
    elif damage=='review':stop.review['tail_true_comparisons']=1
    elif damage in {'forged-full','events','request-set'}:
        value=deepcopy(stop.review)
        if damage=='forged-full':value['full_stop_decision_verified']=True
        elif damage=='events':value['tail_false_comparisons']=0
        else:value['requested_stop_hmacs']=['0'*64]
        stop=replace(stop,review=value,review_sha256=sha256_hex(canonical_json(value)))
    elif damage=='count':
        native['cases'][name]['frontend_normalized_dto_candidates'][0]['dto']['state']['snapshot']['container_counts']['stop_strs']['count']=0
    else:capture=None
    if damage=='missing-source':
        result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
            capture=None,stop_capture=stop,target_identity=mode)
        assert not result['source_argument_path_verified'] and not result['exposed_stop']['actual_stop_consumer_verified']
    else:
        with pytest.raises(ValueError):review_sampling_normal_consumption(plan,name,original,expected=expected,
            native_review=native,capture=capture,stop_capture=stop,target_identity=mode)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_comparison_rejects_other_native_case_scope_before_consumption(version,tmp_path):
    plan,name,original,expected,native,capture,stop,cohort,keyraw,mode=example(tmp_path,version)
    native['cases'][name]['scope_sha256']='0'*64
    with pytest.raises(ValueError,match='CASE_SCOPE_UNMATCHED'):
        capture_requested_stop_literals(plan,cohort,name,native,keyraw)

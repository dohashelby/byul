"""Normal scalar/reference consumer on own EXAMPLE metadata, no engine/GPU."""
from copy import deepcopy
from dataclasses import replace
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import (
    SglangReuseASamplingConsumptionCapture,review_sampling_normal_consumption,_same_worker)
from test_native_a_sampling_trials import setup,exe,definition


def test_worker_context_receipt_must_name_every_actual_original_on_the_same_worker():
    context=dict(pid=101,start_ticks=7,uid=1000,boot_sha256='a'*64,pid_namespace=1,
                 time_namespace=1,time_offsets_sha256='b'*64)
    other={**context,'pid':102}
    capture=SglangReuseASamplingConsumptionCapture('1'*64,'2'*64,'3'*64,'4'*64,'5'*64,
        '6'*64,'7'*64,'8'*64,'9'*64,'a'*64,sha256_hex(canonical_json(context)))
    assert _same_worker(capture,[context])
    assert not _same_worker(capture,[context,other])
    assert not _same_worker(capture,[])
    assert not _same_worker(replace(capture,current_worker_context_sha256=None),[context])
    assert not _same_worker(capture,[{'unit':'EXAMPLE-worker'}])


def specimen(tmp_path,version='0.5.23'):
    plan,expected,policy,send,sent=setup(tmp_path,version)
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingRequest
    name='normal-before';request=SglangReuseASamplingRequest(name,plan.binding(name,expected),'POST',plan.scope['path'],
        plan.cases[name]['body_sha256'],plan.body(name))
    original=send(request);rid='1'*64;scope='2'*64;parent='3'*64;context={'unit':'EXAMPLE-worker'}
    values=dict(temperature=1.0,top_p=1.0,top_k=1,min_p=0.0,min_new_tokens=0,max_new_tokens=1)
    state=dict(snapshot=dict(scalars={k:dict(present=True,type_supported=True,value=v) for k,v in values.items()}),
        scalar_categories={k:'int' if type(v) is int else 'finite_float' for k,v in values.items()})
    from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import FIELDS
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
    review=dict(schema='guard-sglang-sampling-trial-native-review/1',cases={name:case},original_pair={'unit_example_sha256':'e'*64})
    cap=original.capture
    capture=SglangReuseASamplingConsumptionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,cap.journal_sha256,
        cap.request_id_sha256,cap.response_receipt_sha256,sha256_hex(canonical_json(review['original_pair'])),
        sha256_hex(canonical_json(case)),'a'*64,'b'*64,'c'*64,sha256_hex(canonical_json(context)))
    return plan,name,original,expected,review,capture


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_source_argument_path_does_not_claim_numeric_device_values_or_whole_runner_scope(version,tmp_path):
    plan,name,original,expected,review,capture=specimen(tmp_path,version)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=capture)
    assert result['source_argument_path_verified'] and result['normalized_scalar_relations_verified']
    assert result['same_worker_option_consumption_verified'] and result['worker_context_sha256']
    assert result['minimum_mode']=='observed_zero' and not result['gaps']
    assert not result['whole_scope_complete'] and not result['device_completion_verified'] and not result['materialized_device_values_verified']
    assert result['verified_boundary_violation_candidates']==[]
    for untrusted in (None,vars(capture)):
        result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=untrusted)
        assert not result['source_argument_path_verified']


@pytest.mark.parametrize('damage',['receipt','worker','pair','case','response','dto','dto-id','top-p','nonfinite','bool','relation','max',
    'host-field','host-parent','host-value','dispatch','info-parent','program','refs','return','positive-min','duplicate-dto'])
def test_same_parent_scalar_worker_program_and_original_response_require_all_independent_evidence(damage,tmp_path):
    plan,name,original,expected,review,capture=specimen(tmp_path);case=review['cases'][name]
    state=case['frontend_normalized_dto_candidates'][0]['dto']['state']
    scalars=state['snapshot']['scalars'];hosts=case['candidates'];info=case['sampling_info_to_processor_candidates'][0]
    if damage=='receipt':capture=replace(capture,current_worker_verification_receipt_sha256=None)
    elif damage=='worker':capture=replace(capture,current_worker_context_sha256=None)
    elif damage=='pair':capture=replace(capture,original_pair_sha256='0'*64)
    elif damage=='case':capture=replace(capture,native_case_sha256='0'*64)
    elif damage=='response':original=replace(original,response=b'other')
    elif damage=='dto':case['frontend_normalized_dto_candidates'][0]['normalized_object_to_native_dto']=False
    elif damage=='dto-id':case['frontend_normalized_dto_candidates'][0]['dto']['native_request_hmac_sha256']='0'*64
    elif damage=='top-p':scalars['top_p']['value']=0
    elif damage=='nonfinite':state['scalar_categories']['temperature']='nan';scalars['temperature']['value']=None
    elif damage=='bool':state['scalar_categories']['min_new_tokens']='bool';scalars['min_new_tokens']['value']=False
    elif damage=='relation':scalars['min_new_tokens']['value']=2
    elif damage=='max':scalars['max_new_tokens']['value']=2
    elif damage=='host-field':hosts.pop()
    elif damage=='host-parent':hosts[0]['native_parent_operation_sha256']='0'*64
    elif damage=='host-value':hosts[0]['normalized_to_host_scalar_equal']=False
    elif damage=='dispatch':hosts[0]['frontend_to_input_dispatch_candidate_bound']=False
    elif damage=='info-parent':info['four_scalar_host_calls_bound_to_native_parent_return']=False
    elif damage=='program':info['paths'][0]['sampler_program_progress_observed']=False
    elif damage=='refs':info['paths'][0]['same_constructor_and_sampler_tensor_references']=False
    elif damage=='return':info['paths'][0]['sampler_native_python_return_observed']=False
    elif damage=='positive-min':scalars['min_new_tokens']['value']=1
    else:case['frontend_normalized_dto_candidates']*=2
    if damage not in {'receipt','pair','case'}:capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    try:result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=capture)
    except ValueError:return
    assert not result['source_argument_path_verified']
    if damage in {'top-p','relation','nonfinite'}:
        assert result['verified_boundary_violation_candidates'] and not result['verified_boundary_violation_candidates'][0]['device_impact_verified']
    elif damage in {'bool','dto','dto-id'}:assert result['verified_boundary_violation_candidates']==[]


def test_positive_minimum_requires_same_worker_row_prepare_apply_and_normalized_selected_values(tmp_path):
    plan,name,original,expected,review,capture=specimen(tmp_path);case=review['cases'][name]
    case['frontend_normalized_dto_candidates'][0]['dto']['state']['snapshot']['scalars']['min_new_tokens']['value']=1
    info=case['sampling_info_to_processor_candidates'][0]
    case['minimum_prepare_apply_candidates']=[dict(scope_sha256=case['scope_sha256'],native_request_hmac_sha256=case['native_request_hmac_sha256'],
        context=info['context'],row_index=0,normalized_minimum_constructor_prepare_apply_source_bound=True)]
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=capture)
    assert result['source_argument_path_verified'] and result['minimum_mode']=='observed_positive_prepare_apply_path'
    case['minimum_prepare_apply_candidates'][0]['row_index']=1
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    assert not review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=capture)['source_argument_path_verified']


@pytest.mark.parametrize('kind',['missing','json','source-only'])
def test_normal_consumer_is_in_same_once_only_executor_artifact_and_missing_real_native_path_never_sets_whole_gate(kind,tmp_path):
    from test_native_a_sampling_trial_native import originals
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
    from types import SimpleNamespace
    from guard.models import Ref,DataOrigin
    plan,expected,policy,send,sent,cohort,receipt,original=originals(tmp_path,'0.5.23');order=[]
    def seal(*args):order.append('sealed');return original
    def qualify(actual,name,received,sealed,review):
        assert order[0]=='sealed' and len(sent)==len(plan.cases)
        order.append(name);case=review['cases'][name];cap=received.capture
        capture=SglangReuseASamplingConsumptionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,cap.journal_sha256,
            cap.request_id_sha256,cap.response_receipt_sha256,sha256_hex(canonical_json(review['original_pair'])),
            sha256_hex(canonical_json(case)),'a'*64,'b'*64,'c'*64)
        case['gaps'].append('UNIT-MUTATION-NOT-ORIGINAL')
        return None if kind=='missing' else vars(capture) if kind=='json' else capture
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,cohort=cohort,
        sampling_receipt=receipt,capture_native=seal,qualify_consumption=qualify)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=plan.scope['version']),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,policy,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert len(order)==11 and len(sent)==len(set(sent))==17
    assert {'temperature-boundary','top_p-boundary'} <= set(order)
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert review['normal_source_consumption'] and all(not r['source_argument_path_verified'] for r in review['normal_source_consumption'].values())
    assert 'UNIT-MUTATION-NOT-ORIGINAL' not in str(collector.native_review)
    assert not draft.observations['runner_consumption_verified'].collected
    if kind=='json':assert draft.status=='ABORTED'
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)

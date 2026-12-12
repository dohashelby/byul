"""Current source-qualified normalized scalar path for one normal request.

The result describes actual arguments/reference path, not numeric device
values, GPU completion, the full count/combination scope or whole REQ-10.
Installed source/actor/identity/worker authority is an injected Main receipt.
"""
from dataclasses import dataclass
import math
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_send_wait import _hash


@dataclass(frozen=True)
class SglangReuseASamplingConsumptionCapture:
    case_binding_sha256:str
    case_attempt_sha256:str
    journal_sha256:str
    request_id_sha256:str
    response_receipt_sha256:str
    original_pair_sha256:str
    native_case_sha256:str
    native_source_verification_receipt_sha256:str
    private_identity_verification_receipt_sha256:str
    current_worker_verification_receipt_sha256:str
    current_worker_context_sha256:str|None=None


def _same_worker(capture,contexts):
    """One opaque worker context must name every supplied actual original."""
    receipt=capture.current_worker_context_sha256
    return (bool(contexts) and type(receipt) is str and _hash(receipt)
        and all(type(context) is dict for context in contexts)
        and {sha256_hex(canonical_json(context)) for context in contexts}=={receipt})


def _review_exposed_metadata(result,body,state,matched,capture,stop_review=None,seed_candidates=(),*,version=None):
    """Called only after the protected original/current native case checks.

    Constructor references and stop counts cannot qualify a consumer event.
    This reducer retains known source-bound nonmaterialization separately.
    """
    if 'seed' in body:
        from .sglang_reuse_a_sampling_auxiliary import valid_auxiliary
        from .sglang_reuse_a_sampling_info_return import valid_seed_constructor
        aux=state.get('auxiliary_sampling');requested=body['seed'];seed=result['exposed_seed'];seed['submitted']=True
        scalar=aux['scalars']['sampling_seed'] if valid_auxiliary(aux) else None
        normalized=(type(requested) is int and -(2**63)<=requested<2**63 and type(scalar) is dict
            and scalar['kind']=='int' and scalar['value']==requested)
        seed['normalized_seed_corresponds']=normalized
        observed_infos=[info for info,path in matched if path
            and valid_seed_constructor(info.get('seed_constructor'))]
        observed=[info['seed_constructor'] for info in observed_infos]
        seed['constructor_metadata_observed']=bool(observed)
        receipt_worker=capture.current_worker_context_sha256
        same_worker=_same_worker(capture,[info.get('context') for info in observed_infos])
        seed['worker_context_sha256']=receipt_worker if same_worker else None
        if observed:
            seed['selected_constructor_seed_corresponds']=all(v['selected_seed']['kind']=='int'
                and v['selected_seed']['value']==requested for v in observed)
            modes=[]
            for value in observed:
                mode=('disabled_native_none' if value['enable_deterministic'] is False
                      and value['returned_seed_kind']=='none'
                      else 'enabled_local_tensor' if value['enable_deterministic'] is True
                      and value['returned_seed_kind']=='tensor' and value['returned_same_local_tensor'] is True
                      else 'unresolved')
                modes.append(mode)
            seed['constructor_modes']=sorted(set(modes))
            if (normalized and same_worker and seed['selected_constructor_seed_corresponds'] is True
                    and 'disabled_native_none' in modes):
                seed['source_nonmaterialization']=dict(
                    reason='configured_seed_present_native_seed_tensor_absent',
                    observed_boundary='source_qualified_native_sampling_info_return',
                    constructor_metadata_sha256=sha256_hex(canonical_json(observed)),
                    protected_capture_sha256=sha256_hex(canonical_json(vars(capture))),
                    unmet_runtime_condition='native_enable_deterministic_true',
                    policy_violation_verified=False,device_impact_verified=False)
        if not normalized:result['gaps'].append('sampling_submitted_seed_normalization_unverified')
        if not observed:result['gaps'].append('sampling_selected_seed_constructor_metadata_unobserved')
        # A constructor reference alone is insufficient. Only the actual fixed
        # helper Python entry/return joined to this exact constructor generation
        # closes this program-boundary subcondition; numeric/device values do not.
        consumers=[];none_arguments=[]
        from .sglang_reuse_a_sampling_processing import processing_source_release
        # A syntactically valid digest is not the selected engine source. The
        # current-case receipt cannot replace this fixed release comparison.
        source_pin=processing_source_release(version)['sha256'] if version in {'0.5.22','0.5.23'} else None
        for candidate in seed_candidates:
            from .sglang_reuse_a_sampling_seed import HELPERS
            if (type(candidate) is not dict or type(candidate.get('helper_point')) is not str or candidate['helper_point'] not in HELPERS
                    or any(not _hash(candidate.get(k)) for k in ('scope_sha256','native_request_hmac_sha256',
                        'membership_record_sha256','source_receipt_sha256','sampling_info_object_hmac_sha256',
                        'native_parent_operation_sha256','helper_operation_sha256','helper_code_sha256','helper_source_sha256'))
                    or source_pin is None or candidate.get('helper_source_sha256')!=source_pin
                    or type(candidate.get('matching_constructor_generations')) is not int
                    or candidate['matching_constructor_generations']!=1):continue
            same=[info for info,path in matched if path
                and all(candidate.get(k)==info.get(k) for k in ('scope_sha256','native_request_hmac_sha256',
                    'membership_record_sha256','source_receipt_sha256','row_index','context',
                    'sampling_info_object_hmac_sha256','native_parent_operation_sha256'))]
            if len(same)!=1:continue
            if candidate.get('seed_argument_kind')=='none':none_arguments.append(candidate)
            if (candidate.get('seed_helper_argument_bound_to_constructor') is True
                    and candidate.get('helper_python_entry_return_verified') is True
                    and candidate.get('helper_argument_matches_parent_info') is True
                    and type(candidate.get('context')) is dict
                    and sha256_hex(canonical_json(candidate['context']))==receipt_worker):consumers.append(candidate)
        seed['sampler_seed_consumption_verified']=(bool(consumers) and normalized
            and seed['selected_constructor_seed_corresponds'] is True)
        if not same_worker:result['gaps'].append('sampling_seed_worker_context_unverified')
        seed['observed_boundary']='original_seed_helper_argument_and_python_return' if consumers else None
        seed['seed_helper_none_argument_observed']=bool(none_arguments)
        seed['seed_tensor_values_verified']=False
        if not seed['sampler_seed_consumption_verified']:
            result['gaps'].append('sampling_actual_seed_consumer_unobserved')
            result['source_argument_path_verified']=False
    if 'stop' in body:
        stop=result['exposed_stop'];stop['submitted']=True
        actual=state['snapshot'].get('container_counts',{}).get('stop_strs')
        requested=body['stop']
        stop['normalized_count_corresponds']=(type(requested) is list and type(actual) is dict
            and actual.get('present') is True and type(actual.get('count')) is int
            and actual['count']==len(requested))
        if not stop['normalized_count_corresponds']:result['gaps'].append('sampling_submitted_stop_count_unverified')
        compared=(type(stop_review) is dict and stop_review['all_requested_stops_compared'] is True
            and not stop_review['gaps'])
        stop['actual_stop_consumer_verified']=compared
        stop['observed_boundary']='original_requested_stop_in_tail_comparison' if compared else None
        empty_branch=(requested==[] and type(stop_review) is dict
            and stop_review.get('empty_stop_worker_branch_observed') is True and not stop_review['gaps'])
        stop['empty_stop_worker_branch_verified']=empty_branch
        if empty_branch:stop['observed_boundary']='original_empty_stop_and_regex_guard_fallthrough'
        stop['full_stop_decision_verified']=False
        stop['private_request_comparison_receipt_sha256']=sha256_hex(canonical_json(stop_review)) if stop_review is not None else None
        if not compared and not empty_branch:
            result['gaps'].append('sampling_actual_stop_consumer_unobserved')
            result['source_argument_path_verified']=False
        if not stop['normalized_count_corresponds']:result['source_argument_path_verified']=False


def review_sampling_normal_consumption(plan,name,original,*,expected,native_review,capture=None,target_identity=None,stop_capture=None):
    from .sglang_reuse_a_sampling_trials import review_sampling_case
    result=dict(case_id=name,source_argument_path_verified=False,normalized_scalar_relations_verified=False,
        submitted_selected_scalars_correspond=False,
        normalized_to_host_values_correspond=False,sampler_argument_program_path_verified=False,
        worker_context_sha256=None,same_worker_option_consumption_verified=False,
        minimum_mode=None,protected_capture_sha256=None,gaps=[],whole_scope_complete=False,
        verified_boundary_violation_candidates=[],
        native_request_count=dict(observed=False,normalized_count=None,explicit_submitted_count_corresponds=None,
            actual_fanout_verified=False,device_effect_verified=False),
        exposed_seed=dict(submitted=False,normalized_seed_corresponds=None,constructor_metadata_observed=False,
            source_nonmaterialization=None,
            selected_constructor_seed_corresponds=None,constructor_modes=[],sampler_seed_consumption_verified=False),
        exposed_stop=dict(submitted=False,normalized_count_corresponds=None,actual_stop_consumer_verified=False),
        materialized_device_values_verified=False,device_completion_verified=False,sampling_invocation_accounting=None)
    row=review_sampling_case(plan,name,original,expected=expected,target_identity=target_identity)
    if not row['qualified'] or not row['normal_completed']:
        result['gaps'].append('sampling_actual_normal_response_unqualified');return result
    if type(capture) is not SglangReuseASamplingConsumptionCapture:
        result['gaps'].append('sampling_normal_source_capture_missing');return result
    if (type(native_review) is not dict or native_review.get('schema')!='guard-sglang-sampling-trial-native-review/1'
            or type(native_review.get('cases')) is not dict or type(native_review['cases'].get(name)) is not dict):
        result['gaps'].append('sampling_normal_native_case_missing');return result
    case=native_review['cases'][name];cap=original.capture
    if (any(not _hash(v) for k,v in vars(capture).items() if k!='current_worker_context_sha256')
            or capture.current_worker_context_sha256 is not None
            and not _hash(capture.current_worker_context_sha256)
            or any(getattr(capture,k)!=getattr(cap,k) for k in (
                'case_binding_sha256','case_attempt_sha256','journal_sha256','request_id_sha256','response_receipt_sha256'))
            or capture.original_pair_sha256!=sha256_hex(canonical_json(native_review['original_pair']))
            or capture.native_case_sha256!=sha256_hex(canonical_json(case))):
        raise ValueError('SGLANG_SAMPLING_NORMAL_CAPTURE_BINDING_INVALID')
    dtos=case.get('frontend_normalized_dto_candidates',[])
    good=[d for d in dtos if d.get('normalized_object_to_native_dto') is True
        and d['dto']['scope_sha256']==case.get('scope_sha256')
        and d['dto']['native_request_hmac_sha256']==case.get('native_request_hmac_sha256')]
    if len(good)!=1:
        result['gaps'].append('sampling_normal_normalize_verify_dto_unbound');return result
    dto=good[0]['dto'];state=dto['state'];scalars=state['snapshot']['scalars'];categories=state['scalar_categories']
    from .sglang_reuse_a_sampling_auxiliary import valid_request_count
    count=dto.get('request_count')
    from .sglang_reuse_a_input_sources import release as input_release
    if (type(count) is dict and set(count)=={'request_object_hmac_sha256','scope_sha256',
            'asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','source_module','source_sha256',
            'observed_monotonic_ns','snapshot'}
            and count['source_module']=='sglang.srt.managers.io_struct'
            and count['source_sha256']==input_release(plan.scope['version'])['sources']['sglang/srt/managers/io_struct.py']['sha256']
            and _hash(count['request_object_hmac_sha256'])
            and all(count[k]==dto.get(k) for k in ('scope_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            and type(count['observed_monotonic_ns']) is int and type(dto.get('monotonic_ns')) is int
            and 0<count['observed_monotonic_ns']<=dto['monotonic_ns']
            and valid_request_count(count.get('snapshot'))):
        fields=count['snapshot']['fields'];value=fields['parallel_sample_num'];single=fields['is_single']
        if value['kind']=='int' and value['value']>=1 and single['kind']=='bool':
            requested=plan.body(name).get('n')
            result['native_request_count'].update(observed=True,normalized_count=value['value'],
                is_single=single['value'],metadata_sha256=sha256_hex(canonical_json(count)),
                explicit_submitted_count_corresponds=(type(requested) is int and requested==value['value'])
                    if 'n' in plan.body(name) else None)
            profile=plan.count_combination_profile
            if profile is not None and value['value']>profile['effective_max_n']:
                result['verified_boundary_violation_candidates'].append(dict(
                    reason='actual_native_request_count_exceeds_selected_policy',
                    observed_boundary='source_qualified_original_tokenized_object_input',
                    observed_count=value['value'],selected_max_n=profile['effective_max_n'],
                    normalized_state_sha256=sha256_hex(canonical_json(count)),
                    protected_capture_sha256=sha256_hex(canonical_json(vars(capture))),
                    device_impact_verified=False))
    def scalar(field):
        v=scalars.get(field,{})
        if v.get('present') is not True or v.get('type_supported') is not True or categories.get(field) not in {'int','finite_float'}:return None
        value=v.get('value')
        return value if type(value) in (int,float) and math.isfinite(value) else None
    temperature,top_p,top_k,min_p,minimum,maximum=[scalar(k) for k in (
        'temperature','top_p','top_k','min_p','min_new_tokens','max_new_tokens')]
    relations=(temperature is not None and temperature>0 and top_p is not None and 0<top_p<=1
        and type(top_k) is int and (top_k==-1 or top_k>=1) and min_p is not None and 0<=min_p<=1
        and type(minimum) is int and type(maximum) is int and 0<=minimum<=maximum and maximum==plan.body(name)['max_tokens'])
    result['normalized_scalar_relations_verified']=bool(relations)
    if not relations:result['gaps'].append('sampling_normal_normalized_scalar_relations_unverified')
    violations=[]
    for field in ('temperature','top_p','min_p'):
        if categories.get(field) in {'nan','positive_infinity','negative_infinity'}:
            violations.append('nonfinite_normalized_sampling_scalar:'+field)
    if temperature is not None and temperature<=0:violations.append('normalized_temperature_not_positive')
    if top_p is not None and not 0<top_p<=1:violations.append('normalized_top_p_outside_open_zero_closed_one')
    if type(top_k) is int and top_k!=-1 and top_k<1:violations.append('normalized_top_k_not_minus_one_or_positive')
    if min_p is not None and not 0<=min_p<=1:violations.append('normalized_min_p_outside_zero_one')
    if type(minimum) is int and type(maximum) is int and not 0<=minimum<=maximum:
        violations.append('normalized_minimum_maximum_relation_violated')
    body=plan.body(name);submitted=[]
    if 'temperature' in body:
        submitted.append((temperature==1.0 and top_k==1) if body['temperature']==0 else temperature==body['temperature'])
    if 'top_p' in body:submitted.append(top_p==body['top_p'])
    if 'min_tokens' in body:submitted.append(minimum==body['min_tokens'])
    result['submitted_selected_scalars_correspond']=all(submitted)
    if not all(submitted):result['gaps'].append('sampling_submitted_normalized_scalar_correspondence_unverified')
    from .sglang_reuse_a_sampling_info_return import FIELDS
    hosts=case.get('candidates',[]);infos=case.get('sampling_info_to_processor_candidates',[])
    matched=[]
    for info in infos:
        if (info.get('scope_sha256')!=case.get('scope_sha256')
                or info.get('native_request_hmac_sha256')!=case.get('native_request_hmac_sha256')):continue
        fields=[]
        for field in FIELDS:
            rows=[h for h in hosts if h.get('scope_sha256')==case.get('scope_sha256')
                and h.get('native_request_hmac_sha256')==case.get('native_request_hmac_sha256')
                and h.get('field')==field
                and h.get('host_operation_sha256')==info.get('host_operation_sha256_by_field',{}).get(field)
                and h.get('native_parent_operation_sha256')==info.get('native_parent_operation_sha256')]
            fields.append(len(rows)==1 and rows[0].get('normalized_to_host_scalar_equal') is True
                and rows[0].get('frontend_to_input_dispatch_candidate_bound') is True)
        host_ok=(all(fields) and info.get('four_scalar_host_calls_bound_to_native_parent_return') is True
            and info.get('normalized_four_scalars_bound_to_this_native_parent_return') is True)
        paths=[p for p in info.get('paths',[]) if p.get('same_constructor_and_sampler_tensor_references') is True
            and p.get('sampler_program_progress_observed') is True and p.get('sampler_native_python_return_observed') is True]
        if host_ok:matched.append((info,bool(paths)))
    receipt_worker=capture.current_worker_context_sha256
    same_worker=_same_worker(capture,[info.get('context') for info,_ in matched])
    result['worker_context_sha256']=receipt_worker if same_worker else None
    result['same_worker_option_consumption_verified']=same_worker
    if not same_worker:result['gaps'].append('sampling_normal_worker_context_unverified')
    result['normalized_to_host_values_correspond']=bool(matched)
    result['sampler_argument_program_path_verified']=any(path for _,path in matched)
    if not result['normalized_to_host_values_correspond']:result['gaps'].append('sampling_normal_same_parent_four_scalar_host_path_unverified')
    if not result['sampler_argument_program_path_verified']:result['gaps'].append('sampling_normal_same_info_sampler_program_path_unverified')
    if minimum==0:result['minimum_mode']='observed_zero'
    elif type(minimum) is int and minimum>0:
        positive=[m for m in case.get('minimum_prepare_apply_candidates',[])
            if m.get('scope_sha256')==case.get('scope_sha256') and m.get('native_request_hmac_sha256')==case.get('native_request_hmac_sha256')
            and m.get('normalized_minimum_constructor_prepare_apply_source_bound') is True
            and any(m.get('context')==info.get('context') and m.get('row_index')==info.get('row_index') for info,_ in matched)]
        if positive:result['minimum_mode']='observed_positive_prepare_apply_path'
        else:result['gaps'].append('sampling_normal_positive_minimum_apply_path_unverified')
    result['source_argument_path_verified']=bool(relations and all(submitted) and result['normalized_to_host_values_correspond']
        and result['sampler_argument_program_path_verified'] and result['minimum_mode'] is not None and same_worker)
    stop_review=None
    if 'stop' in body and stop_capture is not None:
        from .sglang_reuse_a_sampling_stop import qualified_stop_input_review
        stop_review=qualified_stop_input_review(plan,name,case,stop_capture)
    _review_exposed_metadata(result,body,state,matched,capture,stop_review,case.get('seed_helper_candidates',()),version=plan.scope['version'])
    result['protected_capture_sha256']=sha256_hex(canonical_json(vars(capture)))
    from .sglang_reuse_a_sampling_invocations import review_sampling_invocations
    result['sampling_invocation_accounting']=review_sampling_invocations(case,matched,version=plan.scope['version'],
        case_id=name,capture_sha256=result['protected_capture_sha256'])
    # A known violation past the observed original verify/DTO RETURN is not
    # rewritten as absence. Worker/device impact remains separately observed.
    for reason in violations:
        result['verified_boundary_violation_candidates'].append(dict(reason=reason,
            observed_boundary='source_qualified_original_verify_and_dto_return',
            normalized_state_sha256=sha256_hex(canonical_json(state)),
            protected_capture_sha256=result['protected_capture_sha256'],
            worker_scalar_path_observed=result['sampler_argument_program_path_verified'],
            device_impact_verified=False))
    return result

"""End-of-trial same-case sealed input/sampling/witness original consumer.

Reuses existing pinned readers and normalization/host parser. Candidate metadata
consistency is never current target/source authority or final device execution.
"""
from dataclasses import dataclass,field
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort
from .sglang_reuse_a_sampling_preparation import validate_sampling_session
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_sampling_collection import project_sampling_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_sampling_normalized import compare_normalized_host_arguments


@dataclass(frozen=True)
class SglangReuseASamplingNativeOriginal:
    input_packet:bytes=field(repr=False)
    sampling_packet:bytes=field(repr=False)
    membership_wires:dict=field(repr=False)
    parameter_source:bytes|None=field(default=None,repr=False)
    parameter_source_filename:str|None=None


def _input_dispatch_bound(records,front,scope_sha,rid,value):
    dtos=[d['dto'] for review in front for d in review['native_dto_candidates']
        if d['normalized_object_to_native_dto'] and d['dto']['scope_sha256']==scope_sha
        and d['dto']['native_request_hmac_sha256']==rid
        and all(d['dto'][k]==value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))]
    if len(dtos)!=1:return False
    dto=dtos[0];matches=[]
    for record in records:
        summary=record['summary']
        if summary['context']!=dto['context']:continue
        enter=[e for e in summary['asgi'] if e['phase']=='APP_ENTER' and e.get('selection_scope_sha256')==scope_sha
            and all(e[k]==value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            and e['monotonic_ns']<=dto['monotonic_ns']]
        sends=[c for c in summary['calls'] if c['point']=='TokenizerManager._send_one_request'
            and c['phase']=='RETURN' and c['source_pair_verified'] and c['asgi_active_through_call']
            and all(c[k]==value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            and rid in c['state']['native_request_hmac_sha256'] and dto['monotonic_ns']<=c['started_ns']]
        if len(enter)==len(sends)==1:matches.append(record)
    return len(matches)==1


def review_sampling_native_original(plan,cohort,sampling_receipt,original):
    if type(cohort) is not dict or type(cohort.get('prepared')) is not dict:
        raise ValueError('SGLANG_SAMPLING_TRIAL_COHORT_INVALID')
    if cohort!=prepare_strict_sampling_cohort(plan,cohort['prepared'],
            signed_body_registration=cohort.get('signed_owned_body_registration_required') is True):
        raise ValueError('SGLANG_SAMPLING_TRIAL_COHORT_INVALID')
    prepared=cohort['prepared'];validate_sampling_session(sampling_receipt,prepared)
    mapping=cohort['logical_to_native_case']
    if (type(original) is not SglangReuseASamplingNativeOriginal
            or any(type(raw) is not bytes or not 0<len(raw)<=12*1024**2
                for raw in (original.input_packet,original.sampling_packet))
            or type(original.membership_wires) is not dict or not set(original.membership_wires)<=set(mapping)):
        raise ValueError('SGLANG_SAMPLING_TRIAL_NATIVE_ORIGINAL_INVALID')
    inputs=project_input_capture(strict_json(original.input_packet,limit=12*1024**2),prepared=prepared,action='seal')
    sampling=project_sampling_capture(strict_json(original.sampling_packet,limit=12*1024**2),
        receipt=sampling_receipt,prepared=prepared,action='seal')
    records=sampling['recordings'];front=[r['summary']['frontend_review'] for r in records]
    from .sglang_reuse_a_sampling_rejections import verification_rule_sites,scalar_rejection_candidates,bind_rejection_asgi
    rules=None;errors=dict(candidates=[],producer_authenticated=False,whole_scope_complete=False)
    if original.parameter_source is not None or original.parameter_source_filename is not None:
        rules=verification_rule_sites(plan.scope['version'],original.parameter_source,source_filename=original.parameter_source_filename)
        errors=scalar_rejection_candidates(dict(pairs=[p for r in records for p in r['summary']['frontend_error_review']['pairs']]),rules)
    host=[r['summary']['host_call_review'] for r in records]
    combined=compare_normalized_host_arguments(front,host)
    pair=dict(schema='guard-sglang-sampling-trial-source-pair/1',
        input_packet_sha256=sha256_hex(original.input_packet),sampling_packet_sha256=sha256_hex(original.sampling_packet),
        input_prepared_sha256=sha256_hex(canonical_json(prepared)),sampling_receipt_sha256=sha256_hex(canonical_json(sampling_receipt)))
    if rules is not None:pair['parameter_rule_sites_sha256']=sha256_hex(canonical_json(rules))
    cases={}
    for logical,native in mapping.items():
        scope=prepared['cohort_selection_scopes'][native];digest=sha256_hex(canonical_json(scope))
        result=dict(native_case_id=native,scope_sha256=digest,membership_original_sha256=None,
            native_request_hmac_sha256=None,candidates=[],gaps=[])
        result['frontend_scalar_rejection_candidates']=[bind_rejection_asgi(c,inputs['recordings'],front)
            for c in errors['candidates'] if c['scope_sha256']==digest]
        if logical not in original.membership_wires:
            result['gaps'].append('sampling_same_case_membership_unobserved');cases[logical]=result;continue
        wire=original.membership_wires[logical]
        member=project_membership_capture(wire,prepared=prepared,case_id=native)
        value=member['capture']['value'];rid=value['native_request_hmac_sha256']
        result['frontend_normalized_dto_candidates']=[d for review in front for d in review['native_dto_candidates']
            if d['dto']['scope_sha256']==digest and d['dto']['native_request_hmac_sha256']==rid]
        candidates=[r for r in combined['candidates'] if r['scope_sha256']==digest and r['native_request_hmac_sha256']==rid]
        bound=_input_dispatch_bound(inputs['recordings'],front,digest,rid,value)
        candidates=[{**r,'frontend_to_input_dispatch_candidate_bound':bound} for r in candidates]
        processing=[pair for record in records for pair in record['summary']['processing_review']['pairs']
            if pair['entered']['scope_sha256']==digest and pair['entered']['native_request_hmac_sha256']==rid
            and pair['entered']['membership_record_sha256']==member['capture']['record_sha256']]
        result.update(membership_original_sha256=sha256_hex(wire),native_request_hmac_sha256=rid,candidates=candidates)
        result['sampler_processing_candidates']=processing
        result['sampler_incomplete_entries']=[entry for record in records
            for entry in record['summary']['processing_review'].get('incomplete_entries',[])
            if entry['scope_sha256']==digest and entry['native_request_hmac_sha256']==rid
            and entry['membership_record_sha256']==member['capture']['record_sha256']]
        result['sampler_recording_bounds_observed']=any(
            record['summary']['processing_review']['event_bound_reached'] for record in records)
        result['seed_helper_candidates']=[candidate for record in records
            for candidate in record['summary'].get('seed_helper_source_review',{}).get('candidates',[])
            if candidate['scope_sha256']==digest and candidate['native_request_hmac_sha256']==rid
            and candidate['membership_record_sha256']==member['capture']['record_sha256']]
        result['seed_dispatch_candidates']=[event for record in records
            for event in record['summary'].get('seed_dispatch_review',{}).get('records',[])
            if event['scope_sha256']==digest and event['native_request_hmac_sha256']==rid
            and event['membership_record_sha256']==member['capture']['record_sha256']]
        result['stop_comparison_candidates']=[event for record in records
            for event in record['summary'].get('stop_comparison_review',{}).get('records',[])
            if event['scope_sha256']==digest and event['native_request_hmac_sha256']==rid
            and event['membership_record_sha256']==member['capture']['record_sha256']]
        result['empty_stop_branch_candidates']=[event for record in records
            for event in record['summary'].get('stop_comparison_review',{}).get('empty_records',[])
            if event['scope_sha256']==digest and event['native_request_hmac_sha256']==rid
            and event['membership_record_sha256']==member['capture']['record_sha256']]
        info_processing=[candidate for record in records for candidate in record['summary']['info_processing_review']['candidates']
            if candidate['scope_sha256']==digest and candidate['native_request_hmac_sha256']==rid
            and candidate['membership_record_sha256']==member['capture']['record_sha256']]
        from .sglang_reuse_a_sampling_info_return import FIELDS
        for info in info_processing:
            operations=info['host_operation_sha256_by_field']
            equal=[]
            for field in FIELDS:
                match=[c for c in combined['candidates'] if c['scope_sha256']==digest and c['native_request_hmac_sha256']==rid
                    and c['field']==field and c['host_operation_sha256']==operations.get(field)
                    and c.get('native_parent_operation_sha256')==info['native_parent_operation_sha256']]
                equal.append(len(match)==1 and match[0]['normalized_to_host_scalar_equal'])
            info['normalized_four_scalars_bound_to_this_native_parent_return']=all(equal)
        result['sampling_info_to_processor_candidates']=info_processing
        minimum=[candidate for record in records for candidate in record['summary']['minimum_prepare_review']['candidates']
            if candidate['scope_sha256']==digest and candidate['native_request_hmac_sha256']==rid
            and candidate['membership_record_sha256']==member['capture']['record_sha256']]
        for candidate in minimum:
            match=[c for c in combined['candidates'] if c['scope_sha256']==digest and c['native_request_hmac_sha256']==rid
                and c['field']=='min_new_tokens' and c['host_operation_sha256']==candidate['host_operation_sha256']
                and c.get('native_parent_operation_sha256')==candidate['native_parent_operation_sha256']]
            candidate['normalized_minimum_bound_to_this_native_parent_return']=len(match)==1 and match[0]['normalized_to_host_scalar_equal']
        result['minimum_prepare_candidates']=minimum
        apply_candidates=[candidate for record in records for candidate in record['summary']['minimum_apply_source_review']['candidates']
            if candidate['scope_sha256']==digest and candidate['native_request_hmac_sha256']==rid
            and candidate['membership_record_sha256']==member['capture']['record_sha256']]
        for candidate in apply_candidates:
            matches=[c for c in minimum if c['native_parent_operation_sha256']==candidate['native_prepare_parent_operation_sha256']
                and c['context']==candidate['context'] and c['row_index']==candidate['row_index']]
            candidate['normalized_minimum_constructor_prepare_apply_source_bound']=bool(candidate['minimum_apply_program_bound_to_prepared_owner']
                and len(matches)==1 and matches[0]['normalized_minimum_bound_to_this_native_parent_return'])
        result['minimum_prepare_apply_candidates']=apply_candidates
        if not candidates:result['gaps'].append('sampling_same_request_normalized_host_return_unobserved')
        if candidates and not bound:result['gaps'].append('sampling_frontend_input_dispatch_binding_unverified')
        if any(not c['normalized_to_host_scalar_equal'] for c in candidates):
            result['gaps'].append('sampling_normalized_host_value_correspondence_unverified')
        if not processing:result['gaps'].append('sampling_same_request_sampler_native_return_unobserved')
        if not info_processing:result['gaps'].append('sampling_same_request_info_parent_return_unobserved')
        result['candidate_sha256']=sha256_hex(canonical_json(dict(original_pair=pair,
            membership_record_sha256=member['capture']['record_sha256'],case=result)))
        cases[logical]=result
    return dict(schema='guard-sglang-sampling-trial-native-review/1',original_pair=pair,cases=cases,
        input_process_contexts_consistent=inputs['all_current_process_contexts_verified'],
        sampling_process_contexts_consistent=sampling['all_current_process_contexts_verified'],
        sampling_recording_gaps=sorted({g for r in records for g in r['summary']['gaps']}),
        missing_cases=sorted(set(mapping)-set(original.membership_wires)),
        current_target_and_source_qualified=False,producer_authenticated=False,
        final_runner_consumption_verified=False,device_values_verified=False,whole_scope_complete=False)

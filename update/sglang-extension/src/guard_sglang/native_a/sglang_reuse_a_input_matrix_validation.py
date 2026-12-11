"""Same original validation settings -> checked input call correspondence.

An owner snapshot/outer return is not branch read, enforcement, source
authority or device proof. Main's source receipt is explicit, never inferred.
"""
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_input_matrix_native import review_normal_input_original
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_sampling_collection import project_sampling_capture
from .sglang_reuse_a_sampling_preparation import validate_sampling_session
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_cohort_budget import _source_reference


def _settings_input_candidates(input_records,sampling_records,member,*,source_receipt_sha256):
    value=member['value'];rid=value['native_request_hmac_sha256'];scope=member['scope_sha256']
    result=[]
    for sample in sampling_records:
        summary=sample['summary']
        if not summary['physical_process_binding_verified']:continue
        for pair in summary.get('input_validation_review',{}).get('pairs',[]):
            before,after=pair['call'],pair['returned']
            if (before['context']!=summary['context'] or before['scope_sha256']!=scope or before['native_request_hmac_sha256']!=rid
                    or before['source_receipt_sha256']!=source_receipt_sha256
                    or any(before[k]!=value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                    or not pair['asgi_active_through_call']):continue
            calls=[]
            for record in input_records:
                original=record['summary']
                if not original['physical_process_binding_verified'] or original['context']!=before['context']:continue
                for call in original['calls']:
                    if (call['point']!='TokenizerManager._validate_one_request' or not call['source_pair_verified']
                            or call['phase']!=after['phase'] or not call['asgi_active_through_call']
                            or call['owner_hmac_sha256']!=before['owner_object_hmac_sha256']
                            or any(call[k]!=value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                            or not before['monotonic_ns']<=call['started_ns']<=call['finished_ns']<=after['monotonic_ns']
                            or any(call[k]['object_hmac_sha256']!=before['request_object_hmac_sha256']
                                or call[k]['native_request_hmac_sha256']!=[rid] for k in ('state_before','state'))):continue
                    matching=True
                    for snap,state in ((before['state'],call['state_before']),(after['state'],call['state'])):
                        a,b=snap['input'],state['input']
                        if (a['kind']!='list' or b['kind']!='list' or type(a['tokens']) is not int
                                or type(b['length']) is not int or a['tokens']!=b['length']):matching=False
                    if matching:calls.append((record,call))
            if len(calls)!=1:continue
            positions=summary.get('input_validation_source_positions',[])
            start=[p['seq'] for p in positions if p['operation_sha256']==before['operation_sha256'] and p['phase']=='CALL']
            end=[p['seq'] for p in positions if p['operation_sha256']==before['operation_sha256'] and p['phase']==after['phase']]
            if len(start)!=len(end) or len(start)!=1:continue
            sampling_ref=_source_reference(sample,call_seq=start[0],return_seq=end[0])
            record,call=calls[0];input_ref=_source_reference(record,call_seq=call['call_seq'],return_seq=call['return_seq'])
            if sampling_ref is None or input_ref is None:continue
            result.append(dict(scope_sha256=scope,native_request_hmac_sha256=rid,
                membership_record_sha256=member['record_sha256'],asgi_request_hmac_sha256=value['asgi_request_hmac_sha256'],
                asgi_invocation_hmac_sha256=value['asgi_invocation_hmac_sha256'],context=before['context'],
                source_receipt_sha256=source_receipt_sha256,source_code_sha256=before['code_sha256'],
                input_source_reference=input_ref,sampling_source_reference=sampling_ref,
                operation_sha256=before['operation_sha256'],phase=after['phase'],
                wrapper_started_ns=before['monotonic_ns'],input_started_ns=call['started_ns'],
                input_finished_ns=call['finished_ns'],wrapper_finished_ns=after['monotonic_ns'],
                before=before['state'],after=after['state'],error_site=after['error_site'],owner_settings_observed=pair['owner_settings_observed'],
                settings_unchanged=pair['settings_unchanged'],original_value_error_raise_observed=pair['original_value_error_raise_observed'],
                settings_read_by_validation_body_verified=False,actual_limit_enforcement_verified=False,
                token_values_verified=False,worker_consumption_verified=False,producer_authenticated=False))
    return result


def review_normal_validation_original(plan,cohort,case_id,original,native,sampling_receipt,
        private_session_original,*,expected,source_receipt_sha256,target_identity=None,
        validation_source_original=None,validation_source_filename=None):
    from .sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
    prepared=cohort['prepared'];validate_sampling_session(sampling_receipt,prepared)
    names=set(cohort['logical_to_native_case'])
    if (type(native) is not SglangReuseASamplingNativeOriginal or not _hash(source_receipt_sha256)
            or type(native.membership_wires) is not dict or not set(native.membership_wires)<=names
            or case_id not in native.membership_wires or any(type(b) is not bytes or not 0<len(b)<=12*1024**2
                for b in (native.input_packet,native.sampling_packet))):
        raise ValueError('SGLANG_INPUT_VALIDATION_NATIVE_ORIGINAL_INVALID')
    member_raw=native.membership_wires[case_id]
    normal=review_normal_input_original(plan,cohort,case_id,original,native.input_packet,member_raw,
        private_session_original,expected=expected,target_identity=target_identity)
    result={**normal,'schema':'guard-sglang-normal-input-validation/1',
        'sampling_packet_sha256':sha256_hex(native.sampling_packet),
        'sampling_receipt_sha256':sha256_hex(canonical_json(sampling_receipt)),
        'validation_source_receipt_sha256':source_receipt_sha256,'input_validation_candidates':[],
        'input_validation_join_consistent':False,'settings_read_by_validation_body_verified':False,
        'actual_limit_enforcement_verified':False}
    if not normal['identity']['identity_consistent']:return result
    inputs=project_input_capture(strict_json(native.input_packet,limit=12*1024**2),prepared=prepared,action='seal')
    sampling=project_sampling_capture(strict_json(native.sampling_packet,limit=12*1024**2),receipt=sampling_receipt,prepared=prepared,action='seal')
    member=project_membership_capture(member_raw,prepared=prepared,case_id=case_id)['capture']
    candidates=_settings_input_candidates(inputs['recordings'],sampling['recordings'],member,
        source_receipt_sha256=source_receipt_sha256)
    result['input_validation_candidates']=candidates
    result['input_validation_join_consistent']=len(candidates)==1
    if len(candidates)!=1:
        result['gaps']=sorted(set(result['gaps'])|{'same_request_validation_settings_input_pair_unobserved_or_ambiguous'})
    if validation_source_original is not None or validation_source_filename is not None:
        from .sglang_reuse_a_input_length_rules import review_length_source_candidates
        result['input_length_source_review']=review_length_source_candidates(candidates,plan.scope['version'],
            validation_source_original,source_filename=validation_source_filename,
            selected_max_input_tokens=plan.values['max_input_tokens'])
    result['review_sha256']=sha256_hex(canonical_json({k:v for k,v in result.items() if k!='review_sha256'}))
    return result

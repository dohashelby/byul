"""Gateway original -> private normal DTO or source-error ASGI consistency.

Only the existing sealed native reviewer may precede this comparison. This is
not an issuer, live target/actor grant, producer admission or worker proof.
Private key/header/native-ID contents are never returned or logged.
"""
import hmac
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_field_review import _parse
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import _hash


def check_sampling_private_session(cohort,private_original):
    session,_,key_sha=decode_key(private_original)
    try:
        if type(cohort) is not dict or type(cohort.get('prepared')) is not dict:raise ValueError
        prepared=cohort['prepared']
        scopes=prepared['cohort_selection_scopes']
        if (type(scopes) is not dict or not 1<=len(scopes)<=16
                or any(type(scope) is not dict for scope in scopes.values())
                or session!=prepared['session'] or prepared['slot']!='req08'
                or key_sha!=prepared['private_files']['input-path-req08-key.json']['sha256']
                or any(scope['identity_session_sha256']!=key_sha
                    for scope in prepared['cohort_selection_scopes'].values())):raise ValueError
    except (KeyError,TypeError,AttributeError,ValueError):
        raise ValueError('SGLANG_SAMPLING_IDENTITY_PRIVATE_SESSION_UNMATCHED') from None
    return session,key_sha


def compare_sampling_gateway_native_identity(plan,cohort,sampling_receipt,name,original,native_original,
                                            native_review,private_original,*,expected,target_identity=None,
                                            rejection_capture=None):
    from .sglang_reuse_a_sampling_trials import review_sampling_case
    from .sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
    _,key_sha=check_sampling_private_session(cohort,private_original)
    _,key,_=decode_key(private_original)
    if (type(native_original) is not SglangReuseASamplingNativeOriginal
            or any(type(raw) is not bytes or not 0<len(raw)<=12*1024**2
                for raw in (native_original.input_packet,native_original.sampling_packet))
            or type(native_original.membership_wires) is not dict
            or len(native_original.membership_wires)>16
            or any(type(raw) is not bytes or not 0<len(raw)<=16384
                for raw in native_original.membership_wires.values())):
        raise ValueError('SGLANG_SAMPLING_IDENTITY_NATIVE_ORIGINAL_REQUIRED')
    error_path=rejection_capture is not None
    if error_path:
        from .sglang_reuse_a_sampling_rejection_case import review_sampling_upstream_rejection
        reviewed=review_sampling_upstream_rejection(plan,name,original,expected=expected,
            native_review=native_review,capture=rejection_capture,target_identity=target_identity)
    else:reviewed=review_sampling_case(plan,name,original,expected=expected,target_identity=target_identity)
    result=dict(schema=('guard-sglang-sampling-gateway-error-identity/1' if error_path
                        else 'guard-sglang-sampling-gateway-native-identity/1'),case_id=name,
        identity_consistent=False,case_binding_sha256=reviewed['case_binding_sha256'],
        journal_sha256=reviewed['journal_sha256'],request_id_sha256=reviewed['request_id_sha256'],
        case_attempt_sha256=reviewed['case_attempt_sha256'],private_session_sha256=key_sha,
        current_source_target_actor_qualified=False,registered_before_relay_verified=False,
        actual_worker_consumption_verified=False,producer_authenticated=False,whole_scope_complete=False,gaps=[])
    if (reviewed['qualified'] is not True
            or reviewed.get('native_rejection_verified' if error_path else 'normal_completed') is not True):
        result['gaps'].append('sampling_engine_rejection_original_unqualified' if error_path
                              else 'sampling_normal_gateway_original_unqualified');return result
    if (type(native_review) is not dict or native_review.get('schema')!='guard-sglang-sampling-trial-native-review/1'
            or type(native_review.get('original_pair')) is not dict
            or type(native_review.get('cases')) is not dict):
        raise ValueError('SGLANG_SAMPLING_IDENTITY_NATIVE_REVIEW_INVALID')
    pair=native_review['original_pair'];prepared=cohort['prepared']
    if (prepared.get('version')!=plan.scope['version'] or sampling_receipt.get('version')!=plan.scope['version']
            or sampling_receipt.get('input_session')!=prepared['session']
            or pair.get('input_packet_sha256')!=sha256_hex(native_original.input_packet)
            or pair.get('sampling_packet_sha256')!=sha256_hex(native_original.sampling_packet)
            or pair.get('input_prepared_sha256')!=sha256_hex(canonical_json(prepared))
            or pair.get('sampling_receipt_sha256')!=sha256_hex(canonical_json(sampling_receipt))):
        raise ValueError('SGLANG_SAMPLING_IDENTITY_ORIGINAL_PAIR_UNMATCHED')
    case=native_review['cases'].get(name);mapping=cohort['logical_to_native_case']
    if (name not in mapping or type(case) is not dict or case.get('native_case_id')!=mapping[name]
            or not error_path and name not in native_original.membership_wires):
        result['gaps'].append('sampling_same_case_native_membership_unobserved');return result
    scope=prepared['cohort_selection_scopes'][mapping[name]];scope_sha=sha256_hex(canonical_json(scope))
    if (scope!={**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name}
            or case.get('scope_sha256')!=scope_sha
            or not error_path and (case.get('membership_original_sha256')!=sha256_hex(native_original.membership_wires[name])
                or not _hash(case.get('native_request_hmac_sha256')))):
        raise ValueError('SGLANG_SAMPLING_IDENTITY_MEMBERSHIP_REFERENCE_UNMATCHED')
    rows=_parse(original.journal)
    header=rows[0]['upstream_request_id'].encode('ascii')
    actual=fingerprint(key,'asgi-header',header)
    if error_path:
        if (name in native_original.membership_wires or case.get('native_request_hmac_sha256') is not None
                or case.get('membership_original_sha256') is not None):
            result['gaps'].append('sampling_unexpected_membership_on_preassignment_rejection');return result
        dtos=[c for c in case.get('frontend_scalar_rejection_candidates',[])
            if sha256_hex(canonical_json(c))==rejection_capture.rejection_candidate_sha256
            and c.get('same_asgi_rejection_trace_bound') is True and _hash(c.get('error_event_sha256'))]
    else:
        dtos=[candidate['dto'] for candidate in case.get('frontend_normalized_dto_candidates',[])
            if type(candidate) is dict and candidate.get('normalized_object_to_native_dto') is True
            and type(candidate.get('dto')) is dict
            and candidate['dto'].get('native_request_hmac_sha256')==case['native_request_hmac_sha256']]
    dtos=[dto for dto in dtos if dto.get('scope_sha256')==scope_sha and _context(dto.get('context'))
        and sha256_hex(canonical_json(dto['context']))==scope['context_sha256']
        and _hash(dto.get('asgi_request_hmac_sha256')) and _hash(dto.get('asgi_invocation_hmac_sha256'))]
    if len(dtos)!=1:
        result['gaps'].append('sampling_unique_original_error_identity_unobserved' if error_path
                              else 'sampling_unique_original_dto_identity_unobserved');return result
    dto=dtos[0]
    result.update(native_scope_sha256=scope_sha,native_request_hmac_sha256=case.get('native_request_hmac_sha256'),
        membership_original_sha256=case.get('membership_original_sha256'),
        original_pair_sha256=sha256_hex(canonical_json(pair)),native_case_sha256=sha256_hex(canonical_json(case)),
        asgi_invocation_hmac_sha256=dto['asgi_invocation_hmac_sha256'],
        asgi_request_hmac_sha256=dto['asgi_request_hmac_sha256'])
    if error_path:
        result.update(error_event_sha256=dto['error_event_sha256'],
            rejection_capture_sha256=sha256_hex(canonical_json(vars(rejection_capture))))
    result['identity_consistent']=actual is not None and hmac.compare_digest(actual,dto['asgi_request_hmac_sha256'])
    if not result['identity_consistent']:result['gaps'].append('sampling_gateway_id_native_asgi_hmac_mismatch')
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result


def sampling_case_identity_bound(plan,review,name,row,*,expected):
    """Bind the existing current private comparator output to this reduction.

    This is a private derived-review consumer, never a saved-JSON issuer or
    source/worker authority. The live collector already performs the real HMAC
    comparison; positive runner qualification must not omit that comparison.
    Native rejection before assignment has a separate original error proof.
    """
    try:
        collection=review.get('collection');identities=review.get('gateway_native_identity');native=review.get('native')
        if (type(collection) is not dict or collection.get('gateway_native_identity_required') is not True
                or type(identities) is not dict or type(native) is not dict or type(native.get('cases')) is not dict
                or type(native.get('original_pair')) is not dict or type(row) is not dict):return False
        identity=identities.get(name);case=native['cases'].get(name)
        if type(identity) is not dict or type(case) is not dict:return False
        error=row.get('native_rejection_verified') is True
        schema='guard-sglang-sampling-gateway-error-identity/1' if error else 'guard-sglang-sampling-gateway-native-identity/1'
        if (identity.get('schema')!=schema or identity.get('case_id')!=name or identity.get('identity_consistent') is not True
                or identity.get('gaps')!=[] or identity.get('private_session_sha256')!=plan.scope['identity_session_sha256']
                or not _hash(identity.get('private_session_sha256')) or not _hash(identity.get('binding_sha256'))
                or identity['binding_sha256']!=sha256_hex(canonical_json({k:v for k,v in identity.items() if k!='binding_sha256'}))
                or any(identity.get(k)!=row.get(k) or not _hash(identity.get(k)) for k in
                    ('case_binding_sha256','journal_sha256','request_id_sha256','case_attempt_sha256'))
                or identity['case_binding_sha256']!=plan.binding(name,expected)
                or identity.get('original_pair_sha256')!=sha256_hex(canonical_json(native['original_pair']))
                or identity.get('native_case_sha256')!=sha256_hex(canonical_json(case))
                or identity.get('native_scope_sha256')!=case.get('scope_sha256')
                or identity.get('native_scope_sha256')!=sha256_hex(canonical_json({**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name}))
                or any(not _hash(identity.get(k)) for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))):return False
        if error:
            return (identity.get('native_request_hmac_sha256') is None and case.get('native_request_hmac_sha256') is None
                and identity.get('membership_original_sha256') is None and case.get('membership_original_sha256') is None
                and _hash(identity.get('error_event_sha256')) and _hash(identity.get('rejection_capture_sha256')))
        return (identity.get('native_request_hmac_sha256')==case.get('native_request_hmac_sha256')
            and _hash(identity.get('native_request_hmac_sha256'))
            and identity.get('membership_original_sha256')==case.get('membership_original_sha256')
            and _hash(identity.get('membership_original_sha256')))
    except (KeyError,TypeError,ValueError):
        return False

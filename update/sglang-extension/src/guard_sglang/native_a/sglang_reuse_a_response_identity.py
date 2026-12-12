"""Original engine-ID note -> existing Gateway/native membership binding.

Compare exact HMAC domains. Do not strip response prefixes or reinterpret the
Runtime's existing engine_response_id_mismatch classification.
"""
from dataclasses import dataclass
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_reused_identity import bind_gateway_native_identity
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_response_ids import RELAY_CANDIDATE_SHA256


@dataclass(frozen=True)
class SglangReuseAResponseIdentityCapture:
    """Issued by Main after actual installed source/process/readback checks."""
    version:str
    case_binding_sha256:str
    scope_sha256:str
    original_sha256:str
    event_sha256:str
    gateway_context_sha256:str
    source_receipt_sha256:str
    verification_receipt_sha256:str


def _response_snapshot(response_original,version,scopes):
    if type(response_original) is not bytes or not 0<len(response_original)<=256*1024:
        raise ValueError('SGLANG_RESPONSE_ID_ORIGINAL_INVALID')
    value=strict_json(response_original,limit=256*1024)
    keys={'schema','version','events','note_counts','truncated','emit_failures','original_classification_preserved',
          'installed_source_qualified','producer_authenticated','whole_scope_complete'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-response-id-observation/1'
            or value['version']!=version or type(value['events']) is not list or len(value['events'])>64
            or type(value['note_counts']) is not dict or not set(value['note_counts'])<=set(scopes)
            or any(not _integer(v,1) for v in value['note_counts'].values())
            or type(value['truncated']) is not bool or not _integer(value['emit_failures'])
            or value['original_classification_preserved'] is not True
            or any(value[k] is not False for k in ('installed_source_qualified','producer_authenticated','whole_scope_complete'))):
        raise ValueError('SGLANG_RESPONSE_ID_SNAPSHOT_INVALID')
    event_keys={'schema','version','case_id','scope_sha256','case_binding_sha256','identity_session_sha256','context',
        'monotonic_ns','request_id_sha256','asgi_request_hmac_sha256','engine_response_id_sha256',
        'native_request_hmac_sha256','relay_source_sha256','source_receipt_sha256','phase','producer_authenticated'}
    for event in value['events']:
        if (type(event) is not dict or set(event)!=event_keys or event['schema']!='guard-sglang-response-id-note/1'
                or event['version']!=version or event['case_id'] not in scopes
                or not _context(event['context']) or not _integer(event['monotonic_ns'],1)
                or event['phase']!='ORIGINAL_NOTE_RETURN' or event['producer_authenticated'] is not False
                or any(not _hash(event[k]) for k in ('scope_sha256','case_binding_sha256','identity_session_sha256',
                    'request_id_sha256','asgi_request_hmac_sha256','relay_source_sha256','source_receipt_sha256'))
                or any(event[k] is not None and not _hash(event[k]) for k in
                    ('engine_response_id_sha256','native_request_hmac_sha256'))):
            raise ValueError('SGLANG_RESPONSE_ID_EVENT_INVALID')
    return value


def bind_engine_response_identity(plan,prepared,case_id,journal,field_capture,membership_original,
        private_session_original,response_original,*,expected,target_identity=None,verify_capture=None):
    identity=bind_gateway_native_identity(plan,prepared,case_id,journal,field_capture,membership_original,
        private_session_original,expected=expected,target_identity=target_identity)
    value=_response_snapshot(response_original,prepared['version'],prepared['cohort_selection_scopes'])
    result=dict(schema='guard-sglang-response-identity-binding/1',case_id=case_id,
        original_sha256=sha256_hex(response_original),gateway_native_binding_sha256=identity.get('binding_sha256'),
        response_identity_consistent=False,response_identity_qualified=False,gaps=[],
        Runtime_response_classification_changed=False,device_execution_verified=False,whole_scope_complete=False)
    events=[e for e in value['events'] if e['case_id']==case_id]
    if (not identity['identity_consistent'] or len(events)!=1 or value['note_counts'].get(case_id)!=1
            or value['truncated'] or value['emit_failures']):
        result['gaps'].append('response_id_unique_current_note_unobserved');return result
    event=events[0];scope=prepared['cohort_selection_scopes'][case_id]
    result['response_identity_consistent']=(event['scope_sha256']==sha256_hex(canonical_json(scope))
        and event['case_binding_sha256']==field_capture.case_binding_sha256
        and event['identity_session_sha256']==identity['private_session_sha256']
        and event['request_id_sha256']==field_capture.request_id_sha256
        and event['asgi_request_hmac_sha256']==identity['asgi_request_hmac_sha256']
        and event['native_request_hmac_sha256']==identity['native_request_hmac_sha256']
        and event['engine_response_id_sha256'] is not None and event['relay_source_sha256']==RELAY_CANDIDATE_SHA256)
    if not result['response_identity_consistent']:
        result['gaps'].append('engine_response_id_native_membership_mismatch');return result
    event_sha=sha256_hex(canonical_json(event));context_sha=sha256_hex(canonical_json(event['context']))
    try:
        cap=verify_capture(case_id=case_id,scope_sha256=event['scope_sha256'],original_sha256=result['original_sha256'],
            event_sha256=event_sha,context_sha256=context_sha) if verify_capture is not None else None
    except Exception:cap=None
    result['response_identity_qualified']=(type(cap) is SglangReuseAResponseIdentityCapture
        and cap.version==prepared['version'] and cap.case_binding_sha256==field_capture.case_binding_sha256
        and cap.scope_sha256==event['scope_sha256'] and cap.original_sha256==result['original_sha256']
        and cap.event_sha256==event_sha and cap.gateway_context_sha256==context_sha
        and cap.source_receipt_sha256==event['source_receipt_sha256'] and _hash(cap.verification_receipt_sha256))
    if not result['response_identity_qualified']:result['gaps'].append('response_id_installed_source_process_readback_unqualified')
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result


def bind_identity_trial_response_note(plan,prepared,case_id,field_original,membership_original,private_session_original,
        response_original,*,expected,target_identity=None,verify_capture=None):
    """First original parsed response ID -> dispatch RID; no body/receiver proof."""
    from .sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
    from .sglang_reuse_a_identity_gateway_collection import review_identity_gateway_case
    from .sglang_reuse_a_input_preparation import validate_session
    from .sglang_reuse_a_membership_collection import project_membership_capture
    from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
    from .sglang_reuse_a_field_review import _parse
    validate_session(prepared)
    if (type(plan) is not SglangReuseAIdentityPlan or prepared.get('cohort_selection_scopes')!=plan.scopes
            or prepared['version']!=plan.scope['version'] or case_id not in plan.cases):
        raise ValueError('SGLANG_IDENTITY_RESPONSE_NOTE_SCOPE_INVALID')
    row=review_identity_gateway_case(plan,case_id,field_original,expected=expected,target_identity=target_identity)
    session,key,digest=decode_key(private_session_original);scope=plan.scopes[case_id]
    if (session!=prepared['session'] or digest!=scope['identity_session_sha256']
            or digest!=prepared['private_files']['input-path-req08-key.json']['sha256']):
        raise ValueError('SGLANG_IDENTITY_RESPONSE_NOTE_KEY_UNMATCHED')
    value=_response_snapshot(response_original,prepared['version'],plan.scopes)
    result=dict(schema='guard-sglang-identity-trial-response-note/1',case_id=case_id,
        original_sha256=sha256_hex(response_original),membership_original_sha256=sha256_hex(membership_original),
        response_note_dispatch_consistent=False,Gateway_response_note_source_qualified=False,gaps=[],
        native_dispatch_source_qualified=False,native_output_body_origin_verified=False,
        Runtime_response_classification_changed=False,all_sse_events_verified=False,independent_arrival_verified=False,
        whole_scope_complete=False)
    events=[e for e in value['events'] if e['case_id']==case_id]
    if (not row['gateway_original_consistent'] or row['decision_class']!='gateway_response_id_consistent_only'
            or len(events)!=1 or value['note_counts'].get(case_id)!=1 or value['truncated'] or value['emit_failures']):
        result['gaps'].append('response_note_unique_normal_current_case_unobserved');return result
    native=project_membership_capture(membership_original,prepared=prepared,case_id=case_id)['capture']['value']
    event=events[0];header=_parse(field_original.journal)[0]['upstream_request_id'].encode('ascii')
    request=plan.request(case_id);scope_sha=sha256_hex(canonical_json(scope));context_sha=sha256_hex(canonical_json(event['context']))
    consistent=(event['scope_sha256']==scope_sha and event['case_binding_sha256']==request.case_binding_sha256
        and event['identity_session_sha256']==digest and event['request_id_sha256']==field_original.capture.request_id_sha256
        and event['asgi_request_hmac_sha256']==fingerprint(key,'asgi-header',header)==native['asgi_request_hmac_sha256']
        and event['native_request_hmac_sha256']==native['native_request_hmac_sha256']
        and event['engine_response_id_sha256'] is not None and event['relay_source_sha256']==RELAY_CANDIDATE_SHA256)
    result['response_note_dispatch_consistent']=bool(consistent)
    if not consistent:result['gaps'].append('response_note_dispatch_request_or_source_unmatched');return result
    event_sha=sha256_hex(canonical_json(event));cap=None
    if verify_capture is not None:
        try:cap=verify_capture(case_id=case_id,scope_sha256=scope_sha,original_sha256=result['original_sha256'],
            event_sha256=event_sha,context_sha256=context_sha)
        except Exception:pass
    result['Gateway_response_note_source_qualified']=(type(cap) is SglangReuseAResponseIdentityCapture
        and cap.version==prepared['version'] and cap.case_binding_sha256==request.case_binding_sha256
        and cap.scope_sha256==scope_sha and cap.original_sha256==result['original_sha256'] and cap.event_sha256==event_sha
        and cap.gateway_context_sha256==context_sha and cap.source_receipt_sha256==event['source_receipt_sha256']
        and _hash(cap.verification_receipt_sha256))
    if not result['Gateway_response_note_source_qualified']:result['gaps'].append('Gateway_response_note_current_source_readback_unqualified')
    result['binding_sha256']=sha256_hex(canonical_json(result));return result

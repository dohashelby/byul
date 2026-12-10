"""Same SSE request/phase/target-policy metadata, never independent arrival.

Main's typed capture remains an explicit trusted dependency. Original JSON is
not an authentication grant; target/source/channel authority is not minted.
"""
import re
from datetime import datetime
from guard.models import sha256_hex
from .sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from .sglang_reuse_a_field_review import SglangReuseAFieldCapture,_parse,_expected,_normal_phase_delivery
from .sglang_reuse_a_live_target import checked_target_identity,target_sequence_matches
from .sglang_reuse_a_send_wait import _hash


def review_buffer_gateway_original(plan,role,original,*,expected,target_identity=None):
    if type(plan) is not SglangReuseABufferInputPlan or type(original) is not SglangReuseAFieldCaseOriginal:
        raise ValueError('SGLANG_BUFFER_GATEWAY_DEPENDENCY_INVALID')
    plan._assert_current();expected=_expected(expected);target_identity=checked_target_identity(target_identity,expected['target_sha256'])
    if (expected['environment']!='S' or expected['target_sha256']!=plan.scope['target_sha256']
            or expected['runtime_policy_sha256']!=plan.runtime_policy_sha256):
        raise ValueError('SGLANG_BUFFER_GATEWAY_SELECTED_CONTEXT_UNMATCHED')
    request=plan.request(role);rows=_parse(original.journal);capture=original.capture
    result=dict(case_id=request.case_id,role=role,case_binding_sha256=request.case_binding_sha256,
        journal_sha256=sha256_hex(original.journal),gateway_identity_metadata_consistent=False,
        original_completed_delivery_metadata_consistent=False,request_id_sha256=None,
        actual_source_actor_authority_verified=False,actual_SSE_body_or_recipient_verified=False,
        actual_read_close_or_overlap_verified=False,whole_scope_complete=False,gaps=[])
    if type(capture) is not SglangReuseAFieldCapture:
        result['gaps'].append('buffer_Gateway_current_capture_unprovided');return result
    if (capture.case_binding_sha256!=request.case_binding_sha256 or capture.journal_sha256!=result['journal_sha256']
            or capture.gateway_source_sha256!=plan.scope['gateway_source_sha256']
            or any(not _hash(getattr(capture,k)) for k in ('request_id_sha256','verification_receipt_sha256',
                'case_attempt_sha256','response_receipt_sha256'))
            or type(capture.response_status) is not int or not 100<=capture.response_status<=599
            or type(capture.response_complete) is not bool):
        raise ValueError('SGLANG_BUFFER_GATEWAY_CAPTURE_UNMATCHED')
    times=[]
    for row in rows:
        rid=row.get('request_id');policy=row.get('policy');auth=row.get('auth')
        if (row.get('schema_version')!='runtime-mvp-record/1.0' or type(rid) is not str
                or re.fullmatch('[0-9a-f]{32}',rid) is None or row.get('upstream_request_id')!=rid
                or sha256_hex(rid.encode())!=capture.request_id_sha256
                or row.get('route')!='POST '+request.path or row.get('stream') is not True
                or row.get('backend_kind')!='sglang' or row.get('data_origin')!='external_backend'
                or type(row.get('request')) is not dict or row['request'].get('model')!=plan.model
                or any(row.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id','target_id'))
                or type(policy) is not dict or policy.get('sha256')!=expected['runtime_policy_sha256']
                or policy.get('profile')!='default' or type(auth) is not dict or auth.get('state')!='authenticated'
                or type(auth.get('principal_id')) is not str or not auth['principal_id']
                or sha256_hex(auth['principal_id'].encode())!=expected['principal_sha256']):
            result['gaps'].append('buffer_Gateway_original_identity_policy_or_actor_unmatched');return result
        try:
            value=row['recorded_at']
            if type(value) is not str or len(value)>40:raise ValueError()
            stamp=datetime.fromisoformat(value.replace('Z','+00:00'))
            if stamp.utcoffset() is None:raise ValueError()
            times.append(stamp)
        except (ValueError,TypeError,KeyError):
            result['gaps'].append('buffer_Gateway_original_time_invalid');return result
    if times!=sorted(times) or not target_sequence_matches(rows,expected['target_sha256'],live_target=target_identity):
        result['gaps'].append('buffer_Gateway_original_target_or_admission_order_unmatched');return result
    if (len(rows)!=2 or [r.get('phase') for r in rows]!=['started','final']
            or any(type(r.get('decision')) is not dict or r['decision'].get('result')!='ALLOWED'
                or r['decision'].get('source')!='gateway' for r in rows)
            or any(type(r.get('delivery')) is not dict for r in rows)
            or rows[0]['delivery'].get('attempted') is not False or rows[0]['delivery'].get('response')!='none'
            or rows[-1]['delivery'].get('attempted') is not True
            or rows[-1].get('http_start_status')!=capture.response_status):
        result['gaps'].append('buffer_Gateway_original_phase_or_relay_unmatched');return result
    result.update(gateway_identity_metadata_consistent=True,request_id_sha256=capture.request_id_sha256,
        original_completed_delivery_metadata_consistent=_normal_phase_delivery(rows) and capture.response_status==200
            and capture.response_complete and rows[-1].get('final_outcome')=='completed',
        capture_verification_receipt_sha256=capture.verification_receipt_sha256)
    return result

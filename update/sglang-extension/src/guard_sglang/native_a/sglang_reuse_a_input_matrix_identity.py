"""Gateway-mediated normal input identity subcondition, never worker proof.

Consumes protected originals through existing bounded journal/member readers.
The typed Gateway capture must be supplied by Main's actual trusted qualifier;
there is no capture issuer, sender, JSON authority loader or verdict here.
"""
import hmac,re
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_field_review import _parse,_expected,_normal_phase_delivery,SglangReuseAFieldCapture
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_live_target import checked_target_identity,target_sequence_matches
from .sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan


def review_normal_gateway_membership(plan,cohort,case_id,original,membership_original,private_session_original,*,expected,target_identity=None):
    """Bind one normal case only; no inference/body/input/authority promotion."""
    expected=_expected(expected);target_identity=checked_target_identity(target_identity,expected['target_sha256'])
    if (type(plan) is not SglangReuseAInputMatrixPlan or type(cohort) is not dict
            or type(cohort.get('prepared')) is not dict or cohort!=plan.prepare_native_cohort(cohort['prepared'])
            or type(case_id) is not str or case_id not in cohort['logical_to_native_case']
            or type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
            or type(membership_original) is not bytes):
        raise ValueError('SGLANG_INPUT_MATRIX_IDENTITY_ORIGINAL_INVALID')
    prepared=cohort['prepared'];scope=prepared['cohort_selection_scopes'][case_id]
    session,key,key_sha=decode_key(private_session_original)
    if (session!=prepared['session'] or key_sha!=prepared['private_files']['input-path-req08-key.json']['sha256']
            or key_sha!=scope['identity_session_sha256']):
        raise ValueError('SGLANG_INPUT_MATRIX_IDENTITY_PRIVATE_SESSION_UNMATCHED')
    request=plan.normal_request(case_id);cap=original.capture
    result=dict(schema='guard-sglang-normal-input-gateway-membership/1',version=plan.scope['version'],case_id=case_id,
        case_binding_sha256=request.case_binding_sha256,scope_sha256=sha256_hex(canonical_json(scope)),
        journal_sha256=sha256_hex(original.journal),membership_original_sha256=sha256_hex(membership_original),
        private_session_sha256=key_sha,expected_context_sha256=sha256_hex(canonical_json(expected)),
        identity_consistent=False,gaps=[],current_source_target_actor_qualified=False,
        registered_before_relay_verified=False,normal_inference_response_verified=False,
        actual_worker_consumption_verified=False,producer_authenticated=False,whole_scope_complete=False)
    if (type(cap) is not SglangReuseAFieldCapture or cap.case_binding_sha256!=request.case_binding_sha256
            or cap.journal_sha256!=result['journal_sha256'] or cap.gateway_source_sha256!=plan.scope['gateway_source_sha256']
            or type(cap.response_status) is not int or cap.response_status!=200 or cap.response_complete is not True
            or any(not _hash(getattr(cap,k)) for k in ('request_id_sha256','verification_receipt_sha256','case_attempt_sha256','response_receipt_sha256'))):
        result['gaps'].append('normal_gateway_current_capture_unqualified');return result
    rows=_parse(original.journal)
    if not _normal_phase_delivery(rows):
        result['gaps'].append('normal_gateway_admission_and_final_unobserved');return result
    for row in rows:
        auth=row.get('auth');policy=row.get('policy');request_meta=row.get('request')
        if (row.get('schema_version')!='runtime-mvp-record/1.0' or row.get('backend_kind')!='sglang'
                or row.get('data_origin')!='external_backend' or row.get('route')!=request.method+' '+request.path
                or any(row.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id','target_id'))
                or type(auth) is not dict or auth.get('state')!='authenticated' or type(auth.get('principal_id')) is not str
                or sha256_hex(auth['principal_id'].encode())!=expected['principal_sha256']
                or type(policy) is not dict or policy.get('profile')!='default' or policy.get('sha256')!=expected['runtime_policy_sha256']
                or type(request_meta) is not dict or request_meta.get('model')!=plan.model):
            result['gaps'].append('normal_gateway_context_unmatched');return result
    rid=rows[0].get('request_id')
    if (type(rid) is not str or re.fullmatch('[0-9a-f]{32}',rid) is None
            or any(r.get('request_id')!=rid or r.get('upstream_request_id')!=rid for r in rows)
            or sha256_hex(rid.encode('ascii'))!=cap.request_id_sha256
            or not target_sequence_matches(rows,expected['target_sha256'],live_target=target_identity)):
        result['gaps'].append('normal_gateway_request_or_target_unmatched');return result
    member=project_membership_capture(membership_original,prepared=prepared,case_id=case_id)
    value=member['capture']['value'];actual=fingerprint(key,'asgi-header',rid.encode('ascii'))
    result.update(gateway_capture_sha256=sha256_hex(canonical_json(vars(cap))),request_id_sha256=cap.request_id_sha256,
        case_attempt_sha256=cap.case_attempt_sha256,membership_record_sha256=member['capture']['record_sha256'],
        native_request_hmac_sha256=value['native_request_hmac_sha256'],
        asgi_request_hmac_sha256=value['asgi_request_hmac_sha256'],asgi_invocation_hmac_sha256=value['asgi_invocation_hmac_sha256'])
    result['identity_consistent']=actual is not None and hmac.compare_digest(actual,value['asgi_request_hmac_sha256'])
    if not result['identity_consistent']:result['gaps'].append('normal_gateway_header_native_membership_hmac_mismatch')
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result

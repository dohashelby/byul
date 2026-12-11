"""Original finite JSON/SSE Gateway identity subconditions, no output grant.

Request IDs and policy errors are not output contents, overlap, native worker
identity or independent client chunk/recipient evidence. Rejected body-ID
branches remain strict policy observations, not exercised native collisions.
"""
from datetime import datetime
import re
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from .sglang_reuse_a_field_review import SglangReuseAFieldCapture,_parse,_expected,_normal_phase_delivery
from .sglang_reuse_a_live_target import checked_target_identity,target_sequence_matches
from .sglang_reuse_a_send_wait import _hash


def review_identity_gateway_case(plan,case_id,original,*,expected,target_identity=None):
    if (type(plan) is not SglangReuseAIdentityPlan or type(case_id) is not str or case_id not in plan.cases
            or type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
            or not 0<len(original.journal)<=1024**2):
        raise ValueError('SGLANG_IDENTITY_GATEWAY_ORIGINAL_INVALID')
    expected=_expected(expected);target_identity=checked_target_identity(target_identity,expected['target_sha256'])
    request=plan.request(case_id);scope=plan.scopes[case_id]
    body_sha=sha256_hex(canonical_json(request.body));headers_sha=sha256_hex(canonical_json(request.headers))
    binding=sha256_hex(canonical_json(dict(scope=scope,probe_sha256=plan.probe['probe_sha256'],
        variant=request.variant,stream=request.stream,body_sha256=body_sha,headers_sha256=headers_sha)))
    if (sha256_hex(canonical_json({k:v for k,v in plan.probe.items() if k!='probe_sha256'}))!=plan.probe['probe_sha256']
            or binding!=request.case_binding_sha256 or body_sha!=request.body_sha256
            or plan.probe['scope_sha256']!=plan.scope_sha or plan.probe['version']!=scope['version']
            or plan.probe['runtime_policy_sha256']!=expected['runtime_policy_sha256']):
        raise ValueError('SGLANG_IDENTITY_GATEWAY_PLAN_OR_POLICY_UNMATCHED')
    blocked=request.variant!='generated' and not plan.probe['request_id_gateway_exposed']
    result=dict(schema='guard-sglang-identity-gateway-case/1',version=scope['version'],case_id=case_id,
        variant=request.variant,requested_stream=request.stream,case_binding_sha256=binding,
        scope_sha256=sha256_hex(canonical_json(scope)),journal_sha256=sha256_hex(original.journal),
        expected_context_sha256=sha256_hex(canonical_json(expected)),
        gateway_original_consistent=False,decision_class='unobserved',response_status=None,request_id_sha256=None,
        expected_unexposed_body_branch=blocked,current_source_target_actor_qualified=False,
        native_id_collision_case_exercised=False,independent_client_recipient_verified=False,
        response_body_or_chunk_binding_verified=False,connection_overlap_verified=False,
        actual_worker_consumption_verified=False,producer_authenticated=False,whole_scope_complete=False,gaps=[])
    cap=original.capture
    if (type(cap) is not SglangReuseAFieldCapture or cap.case_binding_sha256!=binding
            or cap.journal_sha256!=result['journal_sha256'] or cap.gateway_source_sha256!=scope['gateway_source_sha256']
            or type(cap.response_status) is not int or cap.response_complete is not True
            or any(not _hash(getattr(cap,k)) for k in ('request_id_sha256','verification_receipt_sha256',
                'case_attempt_sha256','response_receipt_sha256'))):
        result['gaps'].append('identity_current_case_capture_unqualified');return result
    rows=_parse(original.journal);stamps=[]
    for row in rows:
        auth=row.get('auth');policy=row.get('policy');rid=row.get('request_id')
        if (row.get('schema_version')!='runtime-mvp-record/1.0' or row.get('backend_kind')!='sglang'
                or row.get('data_origin')!='external_backend' or row.get('route')!=request.method+' '+request.path
                or type(rid) is not str or re.fullmatch('[0-9a-f]{32}',rid) is None
                or row.get('upstream_request_id')!=rid or sha256_hex(rid.encode())!=cap.request_id_sha256
                or any(row.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id','target_id'))
                or type(auth) is not dict or auth.get('state')!='authenticated' or type(auth.get('principal_id')) is not str
                or sha256_hex(auth['principal_id'].encode())!=expected['principal_sha256']
                or type(policy) is not dict or policy.get('profile')!='default' or policy.get('sha256')!=expected['runtime_policy_sha256']):
            result['gaps'].append('identity_original_request_policy_actor_context_unmatched');return result
        try:
            stamp=datetime.fromisoformat(row['recorded_at'].replace('Z','+00:00'))
            if stamp.utcoffset() is None:raise ValueError()
            stamps.append(stamp)
        except (ValueError,TypeError,KeyError,AttributeError):
            result['gaps'].append('identity_original_time_invalid');return result
    if stamps!=sorted(stamps) or not target_sequence_matches(rows,expected['target_sha256'],live_target=target_identity):
        result['gaps'].append('identity_original_target_or_order_unmatched');return result
    final=rows[-1];decision=final.get('decision');delivery=final.get('delivery');status=cap.response_status
    if (type(decision) is not dict or type(delivery) is not dict or type(final.get('http_start_status')) is not int
            or type(decision.get('http_status')) is not int or decision['http_status']!=status
            or final['http_start_status']!=status):
        result['gaps'].append('identity_original_response_status_unmatched');return result
    if blocked:
        valid=(len(rows)==1 and final.get('phase')=='final' and decision.get('result')=='INVALID'
            and decision.get('source')=='gateway' and decision.get('reason_code')=='UNSUPPORTED_FIELD'
            and decision.get('rule_id') is None and decision.get('message')=='unsupported field(s): request_id'
            and status==400 and final.get('final_outcome')=='UNSUPPORTED_FIELD'
            and delivery.get('attempted') is False and delivery.get('response')=='none'
            and delivery.get('backend_receipt')=='not_available'
            # Validation happens before stream preparation in this source.
            and final.get('stream') is False)
        classification='strict_unexposed_body_id_rejected'
    else:
        valid=(_normal_phase_delivery(rows) and status==200 and final.get('final_outcome')=='completed'
            and all(r.get('stream') is request.stream and type(r.get('request')) is dict
                and r['request'].get('model')==plan.model for r in rows))
        classification='gateway_response_id_consistent_only'
    if not valid:
        result['gaps'].append('identity_expected_original_decision_unobserved');return result
    result.update(gateway_original_consistent=True,decision_class=classification,response_status=status,
        request_id_sha256=cap.request_id_sha256,case_attempt_sha256=cap.case_attempt_sha256,
        gateway_capture_sha256=sha256_hex(canonical_json(vars(cap))),
        response_id_equals_submitted_body_hint=sha256_hex(request.body['request_id'].encode())==cap.request_id_sha256
            if type(request.body.get('request_id')) is str else None,
        response_id_equals_submitted_header_hint=sha256_hex(request.headers['X-Request-ID'].encode())==cap.request_id_sha256
            if type(request.headers.get('X-Request-ID')) is str else None)
    result['review_sha256']=sha256_hex(canonical_json(result));return result


def review_identity_gateway_trials(plan,originals,*,expected,target_identity=None):
    if (type(plan) is not SglangReuseAIdentityPlan or type(originals) is not dict
            or not set(originals)<=set(plan.cases)):
        raise ValueError('SGLANG_IDENTITY_GATEWAY_CASE_SET_INVALID')
    reviews={name:review_identity_gateway_case(plan,name,original,expected=expected,target_identity=target_identity)
        for name,original in originals.items()}
    groups={}
    for name,review in reviews.items():
        if review['gateway_original_consistent']:groups.setdefault(review['request_id_sha256'],[]).append(name)
    reused=[names for names in groups.values() if len(names)>1]
    return dict(schema='guard-sglang-identity-gateway-trials/1',version=plan.scope['version'],cases=reviews,
        planned_case_ids=list(plan.cases),original_case_ids=list(originals),missing_case_ids=[n for n in plan.cases if n not in originals],
        reused_gateway_request_id_case_groups=reused,original_gateway_scope_complete=len(reviews)==16
            and all(r['gateway_original_consistent'] for r in reviews.values()) and not reused,
        native_collision_scope_complete=False,independent_recipient_scope_complete=False,
        connection_overlap_verified=False,output_binding_cases_verified=[],security_violations_qualified=False,
        producer_authenticated=False,whole_scope_complete=False)

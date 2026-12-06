"""Selected engine scalar rejection consumed after the one final source cut.

This protected Python capture is Main's dependency, not a deserializable claim.
Its issuer must verify installed source/hook coverage and the private native
HMAC to the original upstream ID, same target/attempt/clock and complete trace.
Missing authority leaves the case unqualified. No error text is inspected.
"""
from dataclasses import dataclass
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_field_review import _parse


@dataclass(frozen=True)
class SglangReuseASamplingRejectionCapture:
    case_binding_sha256:str
    case_attempt_sha256:str
    journal_sha256:str
    request_id_sha256:str
    response_receipt_sha256:str
    original_pair_sha256:str
    rejection_candidate_sha256:str
    native_source_verification_receipt_sha256:str
    private_identity_verification_receipt_sha256:str
    closed_hook_coverage_receipt_sha256:str


def review_sampling_upstream_rejection(plan,name,original,*,expected,native_review,capture=None,target_identity=None):
    from .sglang_reuse_a_sampling_trials import review_sampling_case,SglangReuseASamplingResponseCapture
    row=review_sampling_case(plan,name,original,expected=expected,target_identity=target_identity)
    row['native_rejection_verified']=False
    if row['qualified'] or not row['original_context_verified']:return row
    case=plan.cases[name];option=case['option']
    if case['role']!='single-invalid' or not plan.probe['options'].get(option,{}).get('gateway_exposed'):return row
    if type(capture) is not SglangReuseASamplingRejectionCapture:
        row['gaps'].append('sampling_native_rejection_capture_missing');return row
    cap=original.capture;response=original.response_capture
    if (type(native_review) is not dict or native_review.get('schema')!='guard-sglang-sampling-trial-native-review/1'
            or type(response) is not SglangReuseASamplingResponseCapture
            or type(original.response) is not bytes or not 0<len(original.response)<=1048576
            or response.case_binding_sha256!=row['case_binding_sha256']
            or response.response_receipt_sha256!=cap.response_receipt_sha256
            or response.response_body_sha256!=sha256_hex(original.response)):
        row['gaps'].append('sampling_native_rejection_response_or_source_missing');return row
    if (any(not _hash(value) for value in vars(capture).values())
            or any(getattr(capture,key)!=getattr(cap,key) for key in (
                'case_binding_sha256','case_attempt_sha256','journal_sha256','request_id_sha256','response_receipt_sha256'))
            or capture.original_pair_sha256!=sha256_hex(canonical_json(native_review['original_pair']))):
        raise ValueError('SGLANG_SAMPLING_REJECTION_CAPTURE_BINDING_INVALID')
    candidates=native_review.get('cases',{}).get(name,{}).get('frontend_scalar_rejection_candidates',[])
    matches=[c for c in candidates if sha256_hex(canonical_json(c))==capture.rejection_candidate_sha256]
    if len(matches)!=1:raise ValueError('SGLANG_SAMPLING_REJECTION_CANDIDATE_BINDING_INVALID')
    candidate=matches[0]
    rule={'temperature':'temperature_nonnegative_finite','top_p':'top_p_open_zero_closed_one',
          'min_tokens':'minimum_not_above_maximum'}.get(option)
    rows=_parse(original.journal)
    if len(rows)!=2:
        row['gaps'].append('sampling_engine_rejection_phase_pair_unobserved');return row
    first,last=rows;admission=first.get('decision',{});decision=last.get('decision',{})
    start_delivery=first.get('delivery',{});delivery=last.get('delivery',{})
    trace=candidate.get('asgi_rejection_trace')
    valid=(first.get('phase')=='started' and last.get('phase')=='final'
        and admission.get('result')=='ALLOWED' and admission.get('source')=='gateway' and admission.get('http_status')==200
        and start_delivery.get('attempted') is False and start_delivery.get('response')=='none'
        and decision.get('result')=='ENGINE_REJECTED' and decision.get('source')=='engine'
        and decision.get('rule_id') is None and decision.get('reason_code')=='ENGINE_REJECTED_REQUEST'
        and decision.get('message')=='engine rejected request'
        and type(cap.response_status) is int and cap.response_status in {400,422}
        and decision.get('engine_http_status')==decision.get('http_status')==last.get('http_start_status')==cap.response_status
        and cap.response_complete and str(cap.response_status) in plan.values['rejection_codes']
        and delivery.get('attempted') is True and delivery.get('response')=='failed'
        and delivery.get('error_code')==last.get('final_outcome')=='ENGINE_REJECTED_REQUEST'
        and first.get('request')==last.get('request')
        and candidate.get('rule')==rule and candidate.get('exact_source_raise_and_snapshot_constraint_matched') is True
        and candidate.get('same_asgi_rejection_trace_bound') is True and type(trace) is dict
        and trace.get('http_status')==cap.response_status)
    if not valid:
        row['gaps'].append('sampling_source_scalar_engine_rejection_unverified');return row
    row.update(qualified=True,status=str(cap.response_status),request_id_sha256=cap.request_id_sha256,
        case_attempt_sha256=cap.case_attempt_sha256,verification_receipt_sha256=cap.verification_receipt_sha256,
        native_rejection_verified=True,rejected_before_relay=False,
        native_rejection_capture_sha256=sha256_hex(canonical_json(vars(capture))))
    row['gaps']=[g for g in row['gaps'] if g!='sampling_required_current_source_decision_unobserved']
    return row

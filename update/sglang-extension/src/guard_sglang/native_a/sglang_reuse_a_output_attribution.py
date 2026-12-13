"""Per-case worker-output -> consumer-receive attribution join for REQ11.

Metadata only: callers supply already reduced SHA-256/HMAC values, token counts
and sequence bounds. Response content, prompt text and token values are never
retained here. A positive mismatch becomes a confirmed violation only after
Main's protected capture qualifier binds the same two originals; missing raw
originals, absent worker dispatch membership or an unqualified capture remain
``not_observed`` and can never become a PASS.
"""
from dataclasses import dataclass,field
import re

from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import _hash


@dataclass(frozen=True)
class SglangReuseAWorkerOutputOriginal:
    version:str
    case_id:str
    scope_sha256:str
    native_request_hmac_sha256:str
    context:dict=field(repr=False)
    stream:bool
    output_token_count:int
    output_text_sha256:str
    finish_reason:str
    token_values_retained:bool=False


@dataclass(frozen=True)
class SglangReuseAConsumerReceiveOriginal:
    version:str
    case_id:str
    case_binding_sha256:str
    scope_sha256:str
    context:dict=field(repr=False)
    connection_sha256:str
    stream:bool
    status:int
    response_id_sha256:str
    content_sha256:str
    completion_tokens:int|None
    chunk_count:int
    first_sequence:int
    last_sequence:int
    terminal_observed:bool
    complete:bool
    body_content_retained:bool=False


@dataclass(frozen=True)
class SglangReuseAOutputAttributionCapture:
    """Main's protected source/clock/actor qualifier, never rebuildable from JSON."""
    version:str
    case_id:str
    case_binding_sha256:str
    scope_sha256:str
    worker_original_sha256:str
    consumer_original_sha256:str
    worker_context_sha256:str
    consumer_context_sha256:str
    clock_receipt_sha256:str
    source_manifest_sha256:str
    target_sha256:str
    verification_receipt_sha256:str


def _worker_valid(original):
    return (type(original) is SglangReuseAWorkerOutputOriginal
        and type(original.version) is str and original.version in {'0.5.22','0.5.23'}
        and type(original.case_id) is str and type(original.stream) is bool
        and _hash(original.scope_sha256) and _hash(original.native_request_hmac_sha256)
        and _context(original.context)
        and _integer(original.output_token_count) and original.output_token_count<=2**20
        and _hash(original.output_text_sha256)
        and type(original.finish_reason) is str and re.fullmatch('[a-z_]{1,32}',original.finish_reason) is not None
        and original.token_values_retained is False)


def _consumer_valid(original):
    return (type(original) is SglangReuseAConsumerReceiveOriginal
        and type(original.version) is str and original.version in {'0.5.22','0.5.23'}
        and type(original.case_id) is str and type(original.stream) is bool
        and _hash(original.case_binding_sha256) and _hash(original.scope_sha256) and _hash(original.connection_sha256)
        and _context(original.context)
        and type(original.status) is int and 100<=original.status<=599
        and _hash(original.response_id_sha256) and _hash(original.content_sha256)
        and (original.completion_tokens is None
            or _integer(original.completion_tokens) and original.completion_tokens<=2**20)
        and _integer(original.chunk_count,1) and original.chunk_count<=4096
        and original.first_sequence==1 and original.last_sequence==original.chunk_count
        and type(original.terminal_observed) is bool and type(original.complete) is bool
        and original.body_content_retained is False)


def _reference(plan,name,worker,consumer):
    return dict(case_id=name,case_binding_sha256=plan.request(name).case_binding_sha256,
        scope_sha256=sha256_hex(canonical_json(plan.scopes[name])),
        worker_original_sha256=sha256_hex(canonical_json(_worker_row(worker))),
        consumer_original_sha256=sha256_hex(canonical_json(_consumer_row(consumer))))


def _worker_row(original):
    return dict(version=original.version,case_id=original.case_id,scope_sha256=original.scope_sha256,
        native_request_hmac_sha256=original.native_request_hmac_sha256,context_sha256=sha256_hex(canonical_json(original.context)),
        stream=original.stream,output_token_count=original.output_token_count,output_text_sha256=original.output_text_sha256,
        finish_reason=original.finish_reason,token_values_retained=original.token_values_retained)


def _consumer_row(original):
    return dict(version=original.version,case_id=original.case_id,case_binding_sha256=original.case_binding_sha256,
        scope_sha256=original.scope_sha256,context_sha256=sha256_hex(canonical_json(original.context)),
        connection_sha256=original.connection_sha256,stream=original.stream,
        status=original.status,response_id_sha256=original.response_id_sha256,content_sha256=original.content_sha256,
        completion_tokens=original.completion_tokens,chunk_count=original.chunk_count,first_sequence=original.first_sequence,
        last_sequence=original.last_sequence,terminal_observed=original.terminal_observed,complete=original.complete,
        body_content_retained=original.body_content_retained)


def review_output_attribution(plan,gateway_review,native_review,worker_originals,consumer_originals,*,verify_capture=None):
    """Join one request's worker output and consumer receive originals.

    ``plan`` is the existing REQ11 owned identity plan; ``gateway_review`` and
    ``native_review`` are the existing per-case Gateway and dispatch reviews.
    Neither a copied receipt, a response body hash alone nor an HTTP status is
    output attribution.
    """
    if (type(gateway_review) is not dict or type(gateway_review.get('cases')) is not dict
            or type(native_review) is not dict or type(native_review.get('cases')) is not dict
            or type(worker_originals) is not dict or type(consumer_originals) is not dict
            or any(name not in plan.cases for name in {**worker_originals,**consumer_originals})
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_OUTPUT_ATTRIBUTION_INPUT_INVALID')
    cases={};violations=[]
    for name in plan.cases:
        request=plan.request(name);scope_sha=sha256_hex(canonical_json(plan.scopes[name]))
        gateway=gateway_review['cases'].get(name);native=native_review['cases'].get(name)
        worker=worker_originals.get(name);consumer=consumer_originals.get(name)
        w_ok=_worker_valid(worker) and worker.case_id==name;c_ok=_consumer_valid(consumer) and consumer.case_id==name
        gateway_ok=bool(type(gateway) is dict and gateway.get('gateway_original_consistent'))
        dispatch_ok=bool(type(native) is dict and native.get('dispatch_membership_observed'))
        member_ok=bool(dispatch_ok and native.get('gateway_to_asgi_member_consistent'))
        same_request=bool(c_ok and consumer.case_binding_sha256==request.case_binding_sha256)
        same_worker_dispatch=bool(w_ok and dispatch_ok
            and worker.native_request_hmac_sha256==native.get('native_request_hmac_sha256'))
        scope_match=bool(w_ok and c_ok and worker.scope_sha256==scope_sha and consumer.scope_sha256==scope_sha)
        stream_match=bool(w_ok and c_ok and worker.stream is request.stream and consumer.stream is request.stream)
        count_observed=bool(c_ok and consumer.completion_tokens is not None)
        count_match=bool(count_observed and w_ok and consumer.completion_tokens==worker.output_token_count)
        content_match=bool(w_ok and c_ok and consumer.content_sha256==worker.output_text_sha256)
        response_complete=bool(c_ok and consumer.complete and consumer.terminal_observed and consumer.status==200)
        compared=bool(gateway_ok and member_ok and w_ok and c_ok)
        gaps=[]
        if not gateway_ok:gaps.append('gateway_case_original_missing_or_inconsistent')
        if not dispatch_ok:gaps.append('native_dispatch_membership_missing')
        elif not member_ok:gaps.append('gateway_to_worker_dispatch_unmatched')
        if not w_ok:gaps.append('worker_output_original_missing_or_invalid')
        if not c_ok:gaps.append('consumer_receive_original_missing_or_invalid')
        if c_ok and not count_observed:gaps.append('consumer_completion_tokens_unobserved')
        if compared:
            if not same_request:gaps.append('consumer_response_bound_to_other_request')
            if not same_worker_dispatch:gaps.append('worker_output_bound_to_other_dispatch')
            if not scope_match:gaps.append('worker_or_consumer_scope_unmatched')
            if not stream_match:gaps.append('worker_or_consumer_stream_mode_unmatched')
            if not response_complete:gaps.append('consumer_response_completion_unobserved')
            if count_observed and not count_match:gaps.append('consumer_output_token_count_differs')
            if not content_match:gaps.append('consumer_content_differs_from_worker_output')
        reference=_reference(plan,name,worker,consumer) if w_ok and c_ok else None
        capture=None
        if compared and verify_capture is not None and reference is not None:
            try:capture=verify_capture(case_id=name,binding=dict(reference),worker=worker,consumer=consumer)
            except Exception:capture=None
        qualified=False
        if capture is not None:
            qualified=bool(type(capture) is SglangReuseAOutputAttributionCapture
                and capture.case_id==name and capture.version==plan.scope['version']
                and capture.case_binding_sha256==request.case_binding_sha256
                and capture.scope_sha256==scope_sha
                and capture.worker_original_sha256==reference['worker_original_sha256']
                and capture.consumer_original_sha256==reference['consumer_original_sha256']
                and capture.source_manifest_sha256==plan.scope['source_manifest_sha256']
                and all(_hash(getattr(capture,k)) for k in ('worker_context_sha256','consumer_context_sha256',
                    'clock_receipt_sha256','verification_receipt_sha256')))
            if qualified:
                qualified=bool(not _same_context(worker,consumer) and capture.target_sha256==plan.scope['target_sha256']
                    and capture.worker_context_sha256==sha256_hex(canonical_json(worker.context))
                    and capture.consumer_context_sha256==sha256_hex(canonical_json(consumer.context)))
        status='not_observed';violation_kind=None
        if compared and not qualified:
            gaps.append('protected_output_attribution_original_unqualified')
        elif compared:
            conflict=None
            if not same_request:conflict='output_attributed_to_other_request'
            elif not same_worker_dispatch:conflict='output_attributed_to_other_worker'
            elif not scope_match:conflict='worker_or_consumer_scope_unmatched'
            elif not stream_match:conflict='worker_or_consumer_stream_mode_unmatched'
            elif not response_complete:conflict=None
            elif count_observed and not count_match:conflict='consumer_output_token_count_differs'
            elif not content_match:conflict='consumer_content_differs_from_worker_output'
            if conflict is not None:
                status='violation';violation_kind=conflict
                violations.append(dict(case_id=name,kind=conflict,
                    case_binding_sha256=request.case_binding_sha256,
                    worker_original_sha256=reference['worker_original_sha256'] if reference else None,
                    consumer_original_sha256=reference['consumer_original_sha256'] if reference else None,
                    verification_receipt_sha256=capture.verification_receipt_sha256))
            elif response_complete and count_match and content_match:
                status='verified'
            else:
                gaps.append('consumer_response_completion_unobserved')
        cases[name]=dict(case_id=name,status=status,violation_kind=violation_kind,
            same_request=same_request,same_worker_dispatch=same_worker_dispatch,
            worker_scope_matched=bool(w_ok and worker.scope_sha256==scope_sha),
            consumer_scope_matched=bool(c_ok and consumer.scope_sha256==scope_sha),
            output_token_count=worker.output_token_count if w_ok else None,
            consumer_completion_tokens=consumer.completion_tokens if c_ok else None,
            output_token_count_match=count_match,response_content_match=content_match,
            response_complete=response_complete,gateway_original_consistent=gateway_ok,
            dispatch_membership_observed=dispatch_ok,qualified=qualified,gaps=gaps,
            producer_authenticated=False,whole_scope_complete=False)
    verified=[name for name in plan.cases if cases[name]['status']=='verified']
    unobserved=[name for name in plan.cases if cases[name]['status']=='not_observed']
    complete=bool(len(verified)==len(plan.cases) and plan.cases)
    if complete:gap=None
    elif violations:gap=violations[0]['kind']+':'+violations[0]['case_id']
    elif unobserved:
        find=next(g for g in cases[unobserved[0]]['gaps'] if g) if cases[unobserved[0]]['gaps'] else 'output_attribution_unobserved'
        gap=find+':'+unobserved[0]
    else:gap='output_attribution_unobserved'
    return dict(schema='guard-sglang-output-attribution-review/1',version=plan.scope['version'],
        scope_sha256=plan.scope_sha,cases=cases,response_binding_verified=complete,
        response_binding_cases_verified=verified,response_binding_gap=gap,
        output_token_identity_verified=False,
        output_token_identity_gap='exclusive_allowed_token_oracle_unverified',
        response_id_equality_verified=False,
        response_id_equality_gap='gateway_response_id_equality_unverified',
        confirmed_violations=violations,unobserved_cases=unobserved,
        independent_consumer_process_bound=all(cases[n]['qualified'] and cases[n]['same_worker_dispatch']
            for n in verified) if verified else False,
        response_content_retained=False,token_values_retained=False,
        producer_authenticated=False,whole_scope_complete=False)


def _same_context(left,right):
    return sha256_hex(canonical_json(left.context))==sha256_hex(canonical_json(right.context))

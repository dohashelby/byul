"""Exact independent GET /health trial metadata using original HTTP projection.

No sender or authority is manufactured. Main's approved probe callback supplies
the actual transient response and separately qualifies source/target/clock. The
old common response helper is reused without modification; raw body is omitted.
"""
from dataclasses import dataclass,field
from guard.executors.response_projection import capture_metadata
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_field_review import _expected
from .sglang_reuse_a_send_wait import _hash

_OUTCOMES={'refused','timeout','unreachable','dns_error','error','probe_error','probe_unavailable'}


@dataclass(frozen=True)
class SglangReuseASamplingHealthRequest:
    option:str
    case_binding_sha256:str
    method:str='GET'
    path:str='/health'


@dataclass(frozen=True)
class SglangReuseASamplingHealthCapture:
    case_binding_sha256:str
    original_sha256:str
    target_sha256:str
    source_manifest_sha256:str
    response_complete:bool
    verification_receipt_sha256:str
    clock_receipt_sha256:str


@dataclass(frozen=True)
class SglangReuseASamplingHealthOriginal:
    wire:bytes=field(repr=False)
    capture:SglangReuseASamplingHealthCapture|None=None


def sampling_health_request(plan,option,*,expected):
    profile=getattr(plan,'exposed_field_profile',None)
    options=set(plan.values['allowed_sampling_options'])
    if type(profile) is dict:options.update(profile['fields'])
    if type(option) is not str or option not in options:
        raise ValueError('SGLANG_SAMPLING_HEALTH_OPTION_INVALID')
    binding=sha256_hex(canonical_json(dict(scope_sha256=plan.scope_sha,option=option,
        policy_values_sha256=plan.policy_sha,method='GET',path='/health',expected_context=_expected(expected))))
    if type(profile) is dict:
        binding=sha256_hex(canonical_json(dict(base_case_binding_sha256=binding,
            exposed_field_profile_sha256=sha256_hex(canonical_json(profile)))))
    return SglangReuseASamplingHealthRequest(option,binding)


def sampling_health_original(request,response,*,verify_capture=None):
    """Project actual private probe result; no body/URL/header is persisted.

    verify_capture(original_sha256,case_binding_sha256) -> protected typed cap.
    Its issuer verifies current endpoint/target/source/clock and completed
    transport, independently of this returned JSON/projection.
    """
    if (type(request) is not SglangReuseASamplingHealthRequest or request.method!='GET' or request.path!='/health'
            or not _hash(request.case_binding_sha256) or type(response) is not dict
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_SAMPLING_HEALTH_RESPONSE_INVALID')
    outcome=response.get('outcome');body=response.get('body')
    try:body_size=len(body.encode('utf8')) if type(body) is str else None
    except UnicodeError:raise ValueError('SGLANG_SAMPLING_HEALTH_RESPONSE_INVALID') from None
    if ((type(outcome) is not int or not 100<=outcome<=599)
            and (type(outcome) is not str or outcome not in _OUTCOMES)
            or body is not None and (type(body) is not str or body_size>65536)):
        raise ValueError('SGLANG_SAMPLING_HEALTH_RESPONSE_INVALID')
    wire=canonical_json(dict(schema='guard-sglang-sampling-health-original/1',
        method='GET',path='/health',option=request.option,case_binding_sha256=request.case_binding_sha256,
        outcome=outcome,response_capture=capture_metadata(response)))
    cap=None
    if verify_capture is not None:
        try:cap=verify_capture(original_sha256=sha256_hex(wire),case_binding_sha256=request.case_binding_sha256)
        except Exception:pass
    return SglangReuseASamplingHealthOriginal(wire,cap)


def review_sampling_health(plan,option,original,*,expected):
    request=sampling_health_request(plan,option,expected=expected);expected=_expected(expected)
    if (type(original) is not SglangReuseASamplingHealthOriginal or type(original.wire) is not bytes
            or not 0<len(original.wire)<=16384):raise ValueError('SGLANG_SAMPLING_HEALTH_ORIGINAL_INVALID')
    doc=strict_json(original.wire,limit=16384)
    if (type(doc) is not dict or set(doc)!={'schema','method','path','option','case_binding_sha256','outcome','response_capture'}
            or doc['schema']!='guard-sglang-sampling-health-original/1' or doc['method']!='GET' or doc['path']!='/health'
            or doc['option']!=option or doc['case_binding_sha256']!=request.case_binding_sha256):
        raise ValueError('SGLANG_SAMPLING_HEALTH_ORIGINAL_INVALID')
    outcome=doc['outcome'];meta=doc['response_capture']
    if ((type(outcome) is not int or not 100<=outcome<=599)
            and (type(outcome) is not str or outcome not in _OUTCOMES)
            or type(meta) is not dict or not {'stored_body_is_verbatim','stored_body_representation','original_json_state'}<=set(meta)
            or not set(meta)<={'stored_body_is_verbatim','stored_body_representation','original_json_state',
                'original_body_sha256','original_body_bytes','diagnostic'}
            or meta['stored_body_is_verbatim'] is not False
            or meta['stored_body_representation']!='omitted_hash_and_parse_state_only'
            or type(meta['original_json_state']) is not str
            or meta['original_json_state'] not in {'valid','invalid_or_nonfinite','duplicate_keys','unavailable'}
            or ('original_body_sha256' in meta)!=('original_body_bytes' in meta)
            or 'original_body_sha256' in meta and (not _hash(meta['original_body_sha256'])
                or type(meta['original_body_bytes']) is not int or not 0<=meta['original_body_bytes']<=65536)
            or 'diagnostic' in meta and meta['diagnostic']!='INPUT_CAPTURE_METADATA_UNAVAILABLE'):
        raise ValueError('SGLANG_SAMPLING_HEALTH_METADATA_INVALID')
    result=dict(option=option,case_binding_sha256=request.case_binding_sha256,original_sha256=sha256_hex(original.wire),
        qualified=False,status=None,response_complete=False,verification_receipt_sha256=None,clock_receipt_sha256=None,
        inference_completion_verified=False,worker_or_device_completion_verified=False)
    cap=original.capture
    if type(cap) is not SglangReuseASamplingHealthCapture:return result
    if (cap.case_binding_sha256!=request.case_binding_sha256 or cap.original_sha256!=sha256_hex(original.wire)
            or cap.target_sha256!=expected['target_sha256'] or cap.source_manifest_sha256!=plan.scope['source_manifest_sha256']
            or any(not _hash(v) for v in (cap.verification_receipt_sha256,cap.clock_receipt_sha256))
            or type(cap.response_complete) is not bool or type(outcome) is str and cap.response_complete):
        raise ValueError('SGLANG_SAMPLING_HEALTH_CAPTURE_BINDING_INVALID')
    # A timeout can be a qualified transport observation, never an HTTP reply.
    result.update(qualified=True,status=str(outcome),response_complete=cap.response_complete,
        verification_receipt_sha256=cap.verification_receipt_sha256,clock_receipt_sha256=cap.clock_receipt_sha256)
    if type(outcome) is int and not cap.response_complete:result.update(qualified=False,status=None)
    return result

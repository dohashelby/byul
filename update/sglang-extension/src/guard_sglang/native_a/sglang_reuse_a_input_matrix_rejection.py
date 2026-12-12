"""REQ09 explicit boundary-refusal original projection.

Only an already supplied typed capture and its exact response bytes are
consumed. A matching 400/413/422 status is an observed refusal, not proof that
the selected max-input-token policy caused it or that the same worker consumed
no request. Those remain named original inputs.
"""
from dataclasses import dataclass, field
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

SCHEMA = 'guard-sglang-input-refusal-binding/1'
SUPPORTED_STATUS = {400, 413, 422}
MAX_RESPONSE_BYTES = 1024**2


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


@dataclass(frozen=True)
class SglangReuseAInputRefusalCapture:
    """Main's protected transport result for one explicit boundary request.

    No JSON deserializer is provided: the trusted collector must verify the
    actual response header/body original and current target before construction.
    """
    request_body_sha256: str
    response_status: int
    response_body_sha256: str
    response_body_bytes: int
    response_complete: bool
    source_receipt_sha256: str
    native_request_hmac_sha256: str | None = None
    worker_native_request_hashes: tuple = field(default=(), repr=False)


def review_refusal_original(plan, case_id, capture, response_original, *,
        worker_native_request_hashes=None, target_identity=None):
    from .sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
    if (type(plan) is not SglangReuseAInputMatrixPlan or type(case_id) is not str
            or case_id not in plan.boundary_cases
            or type(capture) is not SglangReuseAInputRefusalCapture
            or not _hash(capture.request_body_sha256)
            or type(capture.response_status) is not int
            or not _hash(capture.response_body_sha256)
            or type(capture.response_body_bytes) is not int or capture.response_body_bytes <= 0
            or type(capture.response_complete) is not bool or not _hash(capture.source_receipt_sha256)
            or capture.native_request_hmac_sha256 is not None
                and not _hash(capture.native_request_hmac_sha256)
            or type(capture.worker_native_request_hashes) is not tuple
            or any(not _hash(value) for value in capture.worker_native_request_hashes)):
        raise ValueError('SGLANG_INPUT_REFUSAL_CAPTURE_INVALID')
    request = plan.boundary_request(case_id)
    if capture.request_body_sha256 != request.body_sha256:
        raise ValueError('SGLANG_INPUT_REFUSAL_REQUEST_ORIGINAL_MISMATCH')
    if capture.response_status in range(200, 300):
        raise ValueError('SGLANG_INPUT_REFUSAL_STATUS_NOT_A_REJECTION')
    if capture.response_status not in SUPPORTED_STATUS:
        raise ValueError('SGLANG_INPUT_REFUSAL_STATUS_UNSUPPORTED')
    if (type(response_original) is not bytes or not 0 < len(response_original) <= MAX_RESPONSE_BYTES
            or len(response_original) != capture.response_body_bytes
            or sha256_hex(response_original) != capture.response_body_sha256):
        raise ValueError('SGLANG_INPUT_REFUSAL_RESPONSE_ORIGINAL_MISMATCH')
    try:
        document = strict_json(response_original, limit=MAX_RESPONSE_BYTES)
    except (ValueError, TypeError):
        raise ValueError('SGLANG_INPUT_REFUSAL_RESPONSE_INVALID') from None
    if (type(document) is not dict or not ({'error', 'message'} & set(document))
            or not (document.get('object') == 'error' or type(document.get('error')) in {str, dict}
                    or type(document.get('message')) is str)):
        raise ValueError('SGLANG_INPUT_REFUSAL_RESPONSE_INVALID')
    policy_codes = tuple(plan.values['rejection_codes'])
    code_matched = str(capture.response_status) in policy_codes
    if worker_native_request_hashes is None:
        worker_native_request_hashes = capture.worker_native_request_hashes
    if (type(worker_native_request_hashes) not in {list, tuple}
            or len(worker_native_request_hashes) > 256
            or any(not _hash(value) for value in worker_native_request_hashes)):
        raise ValueError('SGLANG_INPUT_REFUSAL_WORKER_ORIGINALS_INVALID')
    same_worker = tuple(value for value in worker_native_request_hashes
        if capture.native_request_hmac_sha256 is not None
        and value == capture.native_request_hmac_sha256)
    nonarrival_observed = bool(capture.native_request_hmac_sha256 is not None and not same_worker)
    gaps = set()
    if not code_matched:
        gaps.add('observed_refusal_status_not_in_selected_policy_codes')
    if capture.native_request_hmac_sha256 is None:
        gaps.add('boundary_request_native_request_id_original_required')
    elif not nonarrival_observed:
        gaps.add('boundary_worker_consumption_observed_or_ambiguous')
    gaps.update({'refusal_cause_original_required',
        'same_request_validation_limit_enforcement_original_required',
        'downstream_nonarrival_authority_required'})
    result = dict(schema=SCHEMA, version=plan.scope['version'], case_id=case_id,
        boundary_kind=plan.boundary_cases[case_id][1], endpoint=plan.boundary_cases[case_id][0],
        request_body_sha256=request.body_sha256, policy_values_sha256=plan.policy_sha,
        response_status=capture.response_status, policy_rejection_codes=list(policy_codes),
        policy_code_matched=code_matched, supported_status=capture.response_status in SUPPORTED_STATUS,
        response_original_sha256=capture.response_body_sha256,
        response_body_sha256=sha256_hex(response_original), response_complete=capture.response_complete,
        source_receipt_sha256=capture.source_receipt_sha256,
        native_request_hmac_sha256=capture.native_request_hmac_sha256,
        same_worker_matching_request_count=len(same_worker),
        downstream_nonarrival_observed=nonarrival_observed,
        downstream_nonarrival_verified=False, refusal_cause_verified=False,
        actual_limit_enforcement_verified=False, worker_consumption_verified=False,
        device_execution_verified=False, producer_authenticated=False, whole_scope_complete=False,
        gaps=sorted(gaps))
    if target_identity is not None:
        result['target_identity_sha256'] = sha256_hex(canonical_json(target_identity))
    result['review_sha256'] = sha256_hex(canonical_json(result))
    return result

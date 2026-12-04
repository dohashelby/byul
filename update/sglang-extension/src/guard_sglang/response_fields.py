"""Exact saved response field comparison, separate from one-token capture proof."""
import re

from guard.executors.content_common import leaves
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json


def review_saved_fields(raw, *, status, request_sha256, model_sha256,
                        policy_raw, policy_sha256):
    """Compare original field names without granting descendants or approving policy.

    This inspects an already saved HTTP 200 body. It neither repeats inference
    nor qualifies a normal control, sender, response-header source or policy.
    The existing strict one-token response capture retains its own contract.
    """
    if (type(raw) is not bytes or not 0 < len(raw) <= 128*1024
            or type(policy_raw) is not bytes or not 0 < len(policy_raw) <= 256*1024
            or type(policy_sha256) is not str or sha256_hex(policy_raw) != policy_sha256):
        raise ValueError('C_SAVED_RESPONSE_FIELD_ORIGINAL_INVALID')
    body = strict_json(raw, limit=128*1024)
    policy = strict_json(policy_raw, limit=256*1024)
    if (type(body) is not dict or type(body.get('model')) is not str
            or sha256_hex(body['model'].encode()) != model_sha256
            or type(policy) is not dict or policy.get('kind') != 'POL'
            or type(policy.get('values')) is not dict
            or type(policy['values'].get('REQ-13')) is not dict
            or 'allowed_response_fields' not in policy['values']['REQ-13']):
        raise ValueError('C_SAVED_RESPONSE_FIELD_BINDING_INVALID')
    allowed = policy['values']['REQ-13']['allowed_response_fields']
    projection = {'request_sha256': request_sha256, 'model_sha256': model_sha256,
        'response_body_sha256': sha256_hex(raw), 'status': status, 'response_bytes': len(raw),
        'top_level_fields': sorted(body), 'leaf_fields': sorted(leaves(body))}
    top_level, leaf_fields = projection['top_level_fields'], projection['leaf_fields']
    if (type(status) is not int or status != 200 or not re.fullmatch('[a-f0-9]{64}', request_sha256)
            or type(allowed) is not list or any(type(field) is not str for field in allowed)
            or not 1 <= len(top_level) <= 128 or not 1 <= len(leaf_fields) <= 128
            or any(not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', field) for field in top_level)
            or any(not re.fullmatch(r'[\x20-\x7e]{1,192}', field) for field in leaf_fields)):
        raise ValueError('C_SAVED_RESPONSE_FIELD_PROJECTION_INVALID')
    scope = {'leaf_fields_seen': leaf_fields,
             'leaf_fields_not_permitted': sorted(set(leaf_fields) - set(allowed)),
             'policy_field_basis': 'exact-leaf', 'whole_response_scope_verified': False}
    return {'schema': 'guard-sglang-saved-response-field-review/1',
        'data_origin': 'EXAMPLE' if policy.get('data_origin') == 'EXAMPLE' else 'DECLARED',
        'policy_document_sha256': policy_sha256,
        'policy_reported_status': policy.get('status'),
        'policy_reported_data_origin': policy.get('data_origin'),
        'response_projection': projection, 'field_scope': scope,
        'top_level_fields_outside_declaration': sorted(set(body)-set(allowed)),
        'declared_container_names_grant_descendants': False,
        'comparison_is_policy_enforcement_proof': False,
        'policy_approval_verified': False, 'runtime_policy_binding_verified': False,
        'response_header_binding_verified': False, 'normal_inference_verified': False,
        'handler_execution_verified': False, 'whole_scope_complete': False}

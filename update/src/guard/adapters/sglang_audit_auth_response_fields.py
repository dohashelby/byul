"""Exact saved response field comparison, separate from one-token capture proof."""
from guard.executors.content_common import leaves
from guard.executors.kubernetes_gateway_route_control import normal_response_field_scope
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
    scope = normal_response_field_scope(projection, allowed)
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

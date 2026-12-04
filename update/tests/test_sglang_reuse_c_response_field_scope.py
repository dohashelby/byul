"""Saved ordinary response metadata only; no requests, engine or source mutation."""
import json

import pytest

from guard.adapters.sglang_audit_auth_response_fields import review_saved_fields
from guard.executors.content_common import leaves
from guard.models import canonical_json, sha256_hex
from tools.sglang_env_s_gateway import response_projection


def example(version):
    model = 'EXAMPLE-owned-model-'+version
    body = {'id': 'EXAMPLE-private-id', 'model': model,
        'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': 'EXAMPLE-private-output'},
                     'finish_reason': 'stop'}],
        'usage': {'prompt_tokens': 2, 'completion_tokens': 2, 'total_tokens': 4},
        'metadata': {'weight_version': 'EXAMPLE-private-version'}}
    policy = {'kind': 'POL', 'status': 'DRAFT', 'data_origin': 'EXAMPLE',
        'values': {'REQ-13': {'allowed_response_fields': ['id', 'model', 'choices', 'usage']}}}
    return model, body, policy


def review(model, body, policy):
    raw = canonical_json(body); declaration = canonical_json(policy)
    return review_saved_fields(raw, status=200, request_sha256='a'*64,
        model_sha256=sha256_hex(model.encode()), policy_raw=declaration,
        policy_sha256=sha256_hex(declaration))


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_saved_normal_fields_keep_exact_policy_and_draft_origin_without_token_contract_change(version):
    model, body, policy = example(version)
    result = review(model, body, policy)
    assert result['field_scope']['leaf_fields_not_permitted'] == sorted(set(leaves(body))-{'id','model','choices','usage'})
    assert result['top_level_fields_outside_declaration'] == ['metadata']
    assert result['data_origin'] == result['policy_reported_data_origin'] == 'EXAMPLE'
    assert result['policy_reported_status'] == 'DRAFT'
    assert not result['declared_container_names_grant_descendants']
    assert all(result[k] is False for k in ('comparison_is_policy_enforcement_proof',
        'policy_approval_verified','runtime_policy_binding_verified','response_header_binding_verified',
        'normal_inference_verified','handler_execution_verified','whole_scope_complete'))
    assert all(value not in json.dumps(result) for value in ('EXAMPLE-private-id','EXAMPLE-private-output','EXAMPLE-private-version'))
    # Existing capture deliberately requires a single completion token. A saved
    # multi-token field review must not broaden that separate proof contract.
    with pytest.raises(ValueError, match='SGLANG_ENV_S_GATEWAY_RESPONSE_SHAPE_INVALID'):
        response_projection(canonical_json(body), model)


def test_explicit_leaf_declaration_compares_exactly_but_does_not_qualify_whole_check():
    model, body, policy = example('0.5.23')
    policy['values']['REQ-13']['allowed_response_fields'] = sorted(leaves(body))
    result = review(model, body, policy)
    assert result['field_scope']['leaf_fields_not_permitted'] == []
    assert not result['policy_approval_verified'] and not result['whole_scope_complete']


def test_missing_declaration_remains_missing_and_explicit_empty_forbids_every_leaf():
    model, body, policy = example('0.5.23')
    policy['values']['REQ-13']['allowed_response_fields'] = []
    assert review(model, body, policy)['field_scope']['leaf_fields_not_permitted'] == sorted(leaves(body))
    del policy['values']['REQ-13']['allowed_response_fields']
    with pytest.raises(ValueError, match='C_SAVED_RESPONSE_FIELD_BINDING_INVALID'):
        review(model, body, policy)

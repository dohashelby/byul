"""Fixed environment S owner-only trial scope; no identity authority issued."""
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_stored_responses import contract as stored_response_contract
MODEL_ID='Qwen/Qwen2.5-VL-3B-Instruct'
MODEL_REVISION='66285546d2b821cf421d4f5eb2576359d3770cd3'


def _scope(env):
    if (not env.hash_ok() or env.engine.name != 'sglang' or env.engine.version not in {'0.5.22', '0.5.23'}
            or env.model.id != MODEL_ID or env.model.revision != MODEL_REVISION
            or env.runtime.gpu_count != 1 or env.runtime.gpu_model not in {'L4', 'NVIDIA L4'}
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('C_VARIANT_ENVIRONMENT_SCOPE_INVALID')


def review_stored_owner_pair(*, env, create_body, get_body, object_id, api_model,
                             owner_principal_sha256, identity_policy_sha256,
                             create_status, get_status):
    """Use the existing provider's response shape on a saved same-owner normal pair.

    Body shapes cannot prove the effective HTTP principal, persistence or object
    authorization. The full existing REQ-06 executor performs cross-owner cases
    and must not be invoked for this single-owner-only testbed procedure.
    """
    _scope(env)
    if (any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v)
            for v in (owner_principal_sha256, identity_policy_sha256))
            or type(object_id) is not str or not re.fullmatch('[A-Za-z0-9_.:-]{1,200}', object_id)
            or type(api_model) is not str or not api_model
            or type(create_status) is not int or create_status != 200
            or type(get_status) is not int or get_status != 200
            or any(type(v) is not bytes for v in (create_body,get_body))):
        raise ValueError('C_TESTBED_STORED_NORMAL_INPUT_REQUIRED')
    contract = stored_response_contract(env)
    project = contract['response_projection']
    create, own = [project(strict_json(raw,limit=128*1024), expected_id=object_id, api_model=api_model)
                   for raw in (create_body,get_body)]
    if not all(r['object_shape_verified'] and r['object_id_matches']
               and r['probe_marker']=='owned-original' for r in (create,own)):
        raise ValueError('C_TESTBED_STORED_NORMAL_SHAPE_MISMATCH')
    return {'schema':'guard-sglang-testbed-owned-response-pair/1',
        'environment_ref':env.ref().model_dump(mode='json'),
        'object_id_sha256':sha256_hex(object_id.encode()),
        'owner_principal_sha256':owner_principal_sha256, 'identity_policy_sha256':identity_policy_sha256,
        'original_sha256':[sha256_hex(create_body),sha256_hex(get_body)],
        'create':create,'get_own':own,'same_response_object_shape_correlated':True,
        'same_returned_content':create['content_sha256']==own['content_sha256'],
        'effective_principal_verified':False,'object_authorization_verified':False,
        'store_effect_verified':False,'whole_scope_complete':False,
        'required_inputs':['actual_same_principal_HTTP_captures','separate_store_enabled_target_binding',
                           'installed_source_qualification','owned_trial_object_inventory_and_cleanup']}

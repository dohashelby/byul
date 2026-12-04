"""Offline separate-deployment inputs; this module never starts or sends anything."""
from copy import deepcopy
from urllib.parse import urlsplit
import re

from guard.models import canonical_json, sha256_hex
from guard.executors.usage_report import validate_policy, SCOPE_PROFILE
from types import SimpleNamespace
from tools.sglang_env_s_workloads import MODEL_ID, MODEL_REVISION


def _scope(env):
    if (not env.hash_ok() or env.engine.name != 'sglang' or env.engine.version not in {'0.5.22', '0.5.23'}
            or env.model.id != MODEL_ID or env.model.revision != MODEL_REVISION
            or env.runtime.gpu_count != 1 or env.runtime.gpu_model not in {'L4', 'NVIDIA L4'}
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('C_VARIANT_ENVIRONMENT_SCOPE_INVALID')


def stored_owner_normal_variant(deployment, *, env, variant_id, owner_key_env, decision_sha256):
    """Return a pre-boot argument delta and OWN-owner controls only, not an applyable workload.

    The new campaign still needs new mounts, namespace/route and sessions. Existing
    deployments, credentials and object ownership are never changed here.
    """
    _scope(env)
    if (type(variant_id) is not str or not re.fullmatch('sglang-store-[a-z0-9-]{1,40}', variant_id)
            or type(owner_key_env) is not str or not re.fullmatch('[A-Z_][A-Z0-9_]{0,127}', owner_key_env)
            or type(decision_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', decision_sha256)):
        raise ValueError('STORED_OWNER_VARIANT_INPUT_INVALID')
    try:
        engine, = [r for r in deployment['spec']['template']['spec']['containers'] if r['name'] == 'engine']
        if engine['image'] != env.engine.image_digest or engine['command'] != ['python3', '-m', 'sglang.launch_server']:
            raise ValueError
        args = engine['args']
        if type(args) is not list or any(type(arg) is not str for arg in args):
            raise ValueError
        names = [arg.partition('=')[0].replace('_', '-') for arg in args]
        if '--enable-response-store' in names:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError('STORED_OWNER_BASE_DEPLOYMENT_INVALID') from None
    return {'schema': 'guard-sglang-owned-store-variant-plan/1', 'variant_id': variant_id,
            'environment_ref': env.ref().model_dump(mode='json'), 'base_deployment_sha256': sha256_hex(canonical_json(deployment)),
            'decision_sha256': decision_sha256, 'engine_args': [*args, '--enable-response-store'],
            'owner_key_env': owner_key_env, 'origin': 'direct',
            'normal_controls': [{'operation': 'create', 'actor': 'owner', 'path': '/v1/responses', 'expect': 200},
                                {'operation': 'get-own-created', 'actor': 'owner', 'path': '/v1/responses/{owned_id}', 'expect': 200}],
            'required_inputs': ['separate_deployment_approval', 'fresh_mounts_and_sessions', 'owned_object_inventory',
                                'owner_principal_binding', 'new_target_binding', 'retention_and_cleanup_decision'],
            'live_deployment_ready': False, 'object_authorization_verified': False, 'engine_started': False}


def usage_allowed_variant(*, env, current_policy, variant_policy=None, sink_bindings=None, selected_fields=None):
    """Keep a forbidden current policy intact; require separate exact grants for a variant."""
    _scope(env)
    if type(current_policy) is not dict or current_policy.get('usage_allowed') is not False:
        raise ValueError('USAGE_CURRENT_FORBIDDEN_POLICY_REQUIRED')
    base = {'schema': 'guard-sglang-usage-allowed-variant-plan/1', 'environment_ref': env.ref().model_dump(mode='json'),
            'current_policy_sha256': sha256_hex(canonical_json(current_policy)), 'transmission_enabled': False,
            'live_deployment_ready': False, 'send_executed': False}
    if variant_policy is None:
        return {**base, 'variant_policy': None, 'required_inputs': ['separate_usage_allowed_policy',
            'exact_field_allowlist', 'exact_sink_allowlist', 'owned_sink_bindings', 'fresh_process_deployment']}
    validate_policy(SimpleNamespace(collection_profile=SCOPE_PROFILE), variant_policy)
    if variant_policy['usage_allowed'] is not True or not variant_policy['allowed_usage_fields'] or not variant_policy['allowed_usage_sinks']:
        raise ValueError('USAGE_SEPARATE_EXPLICIT_ALLOWLIST_REQUIRED')
    sinks, fields = variant_policy['allowed_usage_sinks'], variant_policy['allowed_usage_fields']
    if (len(sinks) != len(set(sinks)) or len(fields) != len(set(fields)) or type(selected_fields) is not list
            or len(selected_fields) != len(set(selected_fields)) or any(f not in fields for f in selected_fields)
            or type(sink_bindings) is not dict or set(sink_bindings) != set(sinks)):
        raise ValueError('USAGE_VARIANT_BINDING_INVALID')
    for sink, binding in sink_bindings.items():
        url = urlsplit(sink)
        if (('://' in sink and (not url.hostname or url.username is not None or url.password is not None
                or url.query or url.fragment)) or type(binding) is not dict
                or set(binding) != {'owner_sha256', 'deployment_sha256'}
                or any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v) for v in binding.values())):
            raise ValueError('USAGE_OWNED_SINK_REQUIRED')
    return {**base, 'variant_policy': deepcopy(variant_policy),
            'variant_policy_sha256': sha256_hex(canonical_json(variant_policy)),
            'selected_fields': list(selected_fields), 'owned_sink_bindings': deepcopy(sink_bindings),
            'required_inputs': ['sink_endpoint_binding_and_channel_policy', 'sender_field_filtering_enforcement', 'fresh_process_effective_settings',
                                'actual_sender_payload_capture', 'independent_sink_receipts', 'separate_deployment_approval']}

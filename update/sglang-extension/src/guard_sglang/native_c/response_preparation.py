"""Pinned request declarations and the unchanged REQ-13 collector's case scope.

No engine import, request, installation or policy change. A missing model field
is not measured rejection/stripping and never removes a selected policy option.
"""
import ast
import re
from copy import deepcopy
from guard.models import canonical_json, sha256_hex
from guard.executors.response_content import OPTIONS, ENDPOINTS
from .sglang_response_preparation import release

PROTOCOL = 'sglang/srt/entrypoints/openai/protocol.py'
MODELS = {'/v1/completions': 'CompletionRequest', '/v1/chat/completions': 'ChatCompletionRequest'}


def response_request_capabilities(version, protocol_raw, *, endpoint, selected_options):
    row = release(version)
    pin = row['sources'][PROTOCOL]
    if (type(endpoint) is not str or endpoint not in ENDPOINTS or type(protocol_raw) is not bytes
            or len(protocol_raw) != pin['size'] or sha256_hex(protocol_raw) != pin['sha256']
            or type(selected_options) is not list or len(selected_options) > len(OPTIONS)
            or any(type(o) is not str or o not in OPTIONS for o in selected_options)
            or len(selected_options) != len(set(selected_options))):
        raise ValueError('C_RESPONSE_PINNED_REQUEST_SOURCE_REQUIRED')
    classes = {n.name: n for n in ast.parse(protocol_raw).body if isinstance(n, ast.ClassDef)}
    declarations = {}
    seen = set()
    def fields(name):
        if name in seen:
            raise ValueError('C_RESPONSE_REQUEST_MODEL_INHERITANCE_UNVERIFIED')
        seen.add(name)
        node = classes.get(name)
        if node is None:
            return  # external BaseModel behavior remains explicitly unresolved
        for base in node.bases:
            if isinstance(base, ast.Name) and base.id in classes:
                fields(base.id)
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                declarations[item.target.id] = {'class': name, 'line': item.lineno,
                    'annotation': ast.unparse(item.annotation),
                    'default_source': ast.unparse(item.value) if item.value is not None else None}
    model = MODELS[endpoint]
    if model not in classes:
        raise ValueError('C_RESPONSE_REQUEST_MODEL_UNOBSERVED')
    fields(model)
    return {'schema': 'guard-sglang-response-request-declarations/1', 'version': version,
        'source_commit_claim': row['source_commit'], 'source_path': PROTOCOL,
        'source_sha256': pin['sha256'], 'source_bytes': pin['size'], 'endpoint': endpoint, 'request_model': model,
        'selected_options': [{ 'option': option,
            'state': 'DECLARED_ON_PINNED_MODEL' if option in declarations else 'NOT_DECLARED_ON_PINNED_MODEL',
            'declaration': deepcopy(declarations.get(option))} for option in selected_options],
        'external_base_configuration_resolved': False, 'installed_source_verified': False,
        'actual_request_parsing_verified': False, 'option_rejection_or_stripping_verified': False,
        'whole_check_verified': False}


def response_case_inputs(*, env, policy, plan, check, target, attempt_id, endpoint, protocol_raw):
    from .trial_scope import _scope
    _scope(env)
    values = policy.values.get('REQ-13')
    keys = {'allowed_response_fields', 'allowed_error_fields', 'forbidden_return_options', 'required_targets'}
    if (check.id != 'REQ-13' or check.executor != 'response_content' or not policy.hash_ok() or not plan.hash_ok()
            or plan.inputs.policy != policy.ref() or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision != check.revision
            or plan.item(check.id).executor != check.executor
            or type(values) is not dict or set(values) != keys
            or any(type(v) is not list or len(v) > 256
                or any(type(x) is not str or not 0 < len(x) <= 192 for x in v)
                or len(v) != len(set(v)) for v in values.values())
            or not values['allowed_response_fields'] or not values['allowed_error_fields']
            or not values['required_targets'] or set(values['required_targets']) - {'engine', 'gateway'}
            or type(target) is not dict or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None):
        raise ValueError('C_RESPONSE_SELECTED_CASE_SCOPE_INVALID')
    # The original response collector uses the full mapping helper. Do not
    # silently invent mount/snapshot fields from a minimal API alias mapping.
    from guard.collectors.model_mapping import validate_model_mapping
    validate_model_mapping(env, target.get('model_mapping'))
    capability = response_request_capabilities(env.engine.version, protocol_raw, endpoint=endpoint,
        selected_options=values['forbidden_return_options'])
    cases = []
    gaps = []
    for target_name in values['required_targets']:
        labels = ['normal']
        if endpoint == '/v1/chat/completions':
            labels.append('private_system')
        else:
            gaps.append(target_name + ':private_system_not_exercised_by_completions')
        labels += ['option:' + option for option in values['forbidden_return_options']]
        labels += ['safe_error', 'after']
        cases.extend({'target': target_name, 'case': label} for label in labels)
    return {'schema': 'guard-sglang-response-case-inputs/1', 'check_id': check.id, 'version': env.engine.version,
        'environment_ref': env.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'plan_ref': plan.ref().model_dump(mode='json'), 'attempt_id': attempt_id,
        'target_sha256': sha256_hex(canonical_json(target)), 'endpoint': endpoint,
        'policy_values_sha256': sha256_hex(canonical_json(values)), 'cases': cases,
        'request_declarations': capability, 'preparation_gaps': gaps,
        'fixture_producer': 'unchanged guard.executors.response_content.ResponseContentExecutor.collect',
        'fixture_rule': 'Fresh owned markers; one token; temperature is omitted when the SGLang-selected request is created. Normal/private/option/safe_error/after cases and all source-derived options are retained.',
        'source_declaration_is_not_installed_support': True, 'requests_sent': False, 'whole_check_verified': False}

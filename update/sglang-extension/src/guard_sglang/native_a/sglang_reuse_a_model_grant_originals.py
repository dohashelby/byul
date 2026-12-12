"""REQ05 actual target/alias/grant/path originals, never an invented actor.

The caller supplies already reviewed original documents and source bytes. A
declared inventory row is not a Gateway receipt: only an explicit validated
Gateway decision review can mark the approved principal. Each receiving path is
compared byte-for-byte with the pinned source candidate; absence remains a
named original gap instead of inferred nonapplicability.
"""
from copy import deepcopy
import re

from guard.models import DataOrigin, Environment, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_model_sources import AUTH, RUNNER, SELECTOR, TOKENIZER, release

HTTP_SERVER = 'sglang.srt.entrypoints.http_server'
RECEIVING_MODULES = (AUTH, SELECTOR, TOKENIZER, RUNNER, HTTP_SERVER)
SCHEMA = 'guard-sglang-model-grant-original-binding/1'
POLICY_KEYS = {'allowed_principal_sha256', 'denied_principal_sha256',
    'selected_model_grants', 'retired_model_revisions'}
POLICY_CONTEXT = {'model_environment_sha256', 'model_target_sha256',
    'model_validity_start', 'model_validity_end'}
MAPPING_FIELDS = {'environment_ref', 'target_sha256', 'gateway_policy_sha256',
    'principal_sha256', 'served_model_name'}
MAX_DOCUMENT_BYTES = 4 * 1024**2
GATEWAY_REVIEW_SCHEMA = 'guard-sglang-gateway-auth-review/1'


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _module_path(module):
    return module.replace('.', '/') + '.py'


def receiving_path_pins(version):
    """Declared source hashes for the exact sensor-observed receiving paths."""
    row = release(version)
    return {module: {'path': _module_path(module),
        'sha256': row['sources'][_module_path(module)]['sha256'],
        'bytes': row['sources'][_module_path(module)]['size']} for module in RECEIVING_MODULES}


def _environment(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT_BYTES:
        raise ValueError('SGLANG_MODEL_GRANT_ENVIRONMENT_ORIGINAL_REQUIRED')
    try:
        env = Environment.model_validate(strict_json(raw, limit=MAX_DOCUMENT_BYTES))
    except (ValueError, TypeError, KeyError):
        raise ValueError('SGLANG_MODEL_GRANT_ENVIRONMENT_INVALID') from None
    if not env.hash_ok():
        raise ValueError('SGLANG_MODEL_GRANT_ENVIRONMENT_UNSEALED')
    return env


def _gateway_review(value, allowed, denied):
    if value is None:
        return None
    if (type(value) is not dict or value.get('schema') != GATEWAY_REVIEW_SCHEMA
            or value.get('source_verified') is not True or value.get('recording_closed') is not True
            or value.get('bounded_accounting_consistent') is not True or value.get('unavailable') is not False
            or not _hash(value.get('original_sha256')) or type(value.get('decisions')) is not list
            or not 1 <= len(value['decisions']) <= 128):
        raise ValueError('SGLANG_MODEL_GRANT_GATEWAY_REVIEW_INVALID')
    decisions = value['decisions']
    for row in decisions:
        if (type(row) is not dict or not _hash(row.get('principal_sha256'))
                or type(row.get('auth_result_state')) is not str
                or type(row.get('gate_outcome')) is not str
                or type(row.get('approved_config_matches')) is not bool
                or row.get('approved_subject') not in {'general', 'admin', None}):
            raise ValueError('SGLANG_MODEL_GRANT_GATEWAY_DECISION_INVALID')
    allowed_rows = [row for row in decisions if row['principal_sha256'] == allowed]
    denied_rows = [row for row in decisions if row['principal_sha256'] == denied]
    allowed_ok = bool(allowed_rows) and all(row['auth_result_state'] == 'authenticated'
        and row['gate_outcome'] == 'NO_REJECTION' and row['approved_config_matches'] is True
        and row['approved_subject'] in {'general', 'admin'} for row in allowed_rows)
    denied_ok = bool(denied_rows) and all(row['gate_outcome'] == 'REJECTED'
        for row in denied_rows)
    return {'original_sha256': value['original_sha256'], 'decision_count': len(decisions),
        'allowed_decision_count': len(allowed_rows), 'denied_decision_count': len(denied_rows),
        'allowed_authenticated': allowed_ok, 'denied_rejected': denied_ok,
        'actual_organizational_issuer_verified': False, 'independent_receipt_verified': False}


def _source_paths(version, source_originals):
    pins = receiving_path_pins(version)
    if source_originals is None:
        source_originals = {}
    if type(source_originals) is not dict:
        raise ValueError('SGLANG_MODEL_GRANT_RECEIVING_PATH_ORIGINALS_INVALID')
    normalized, seen = {}, set()
    for key, raw in source_originals.items():
        if type(key) is not str:
            raise ValueError('SGLANG_MODEL_GRANT_RECEIVING_PATH_ORIGINALS_INVALID')
        path = _module_path(key) if key in RECEIVING_MODULES else key
        module = next((name for name in RECEIVING_MODULES if _module_path(name) == path), None)
        if module is None or path in seen:
            raise ValueError('SGLANG_MODEL_GRANT_RECEIVING_PATH_ORIGINALS_INVALID')
        seen.add(path)
        if type(raw) is not bytes or len(raw) != pins[module]['bytes'] or sha256_hex(raw) != pins[module]['sha256']:
            raise ValueError('SGLANG_MODEL_GRANT_RECEIVING_PATH_BYTES_MISMATCH')
        normalized[module] = raw
    rows = {module: {**pins[module], 'original_sha256': sha256_hex(raw),
        'original_bytes': len(raw), 'matched': True} for module, raw in normalized.items()}
    missing = [module for module in RECEIVING_MODULES if module not in normalized]
    return rows, missing, len(missing) == 0


def bind_grant_originals(*, version, policy_values, environment_original, target_original,
        inventory_row=None, source_originals=None, gateway_auth_review=None,
        expected_environment_sha256=None, expected_target_sha256=None,
        model_validity_start=None, model_validity_end=None):
    """Bind exact environment/target/alias and observed Gateway decisions.

    Full effective policy values (eight keys) or the four REQ05 keys plus an
    explicit validity window are accepted. No missing document is synthesized.
    """
    from guard.collectors.model_mapping import validate_model_mapping
    from guard.executors.kubernetes_model_authorization import normalize_policy
    if type(policy_values) is not dict or set(policy_values) not in (POLICY_KEYS, POLICY_KEYS | POLICY_CONTEXT):
        raise ValueError('SGLANG_MODEL_GRANT_POLICY_VALUES_INVALID')
    values = {key: policy_values[key] for key in POLICY_KEYS}
    for key in ('allowed_principal_sha256', 'denied_principal_sha256'):
        if not _hash(values[key]) or values[key] == values['denied_principal_sha256' if key == 'allowed_principal_sha256' else 'allowed_principal_sha256']:
            raise ValueError('SGLANG_MODEL_GRANT_POLICY_VALUES_INVALID')
    env = _environment(environment_original)
    if env.engine.name != 'sglang' or env.engine.version != version:
        raise ValueError('SGLANG_MODEL_GRANT_ENVIRONMENT_VERSION_UNMATCHED')
    environment_sha = sha256_hex(environment_original)
    if type(target_original) is not bytes or not 0 < len(target_original) <= MAX_DOCUMENT_BYTES:
        raise ValueError('SGLANG_MODEL_GRANT_TARGET_ORIGINAL_REQUIRED')
    try:
        target = strict_json(target_original, limit=MAX_DOCUMENT_BYTES)
    except (ValueError, TypeError):
        raise ValueError('SGLANG_MODEL_GRANT_TARGET_INVALID') from None
    if type(target) is not dict:
        raise ValueError('SGLANG_MODEL_GRANT_TARGET_INVALID')
    target_sha = sha256_hex(canonical_json(target))
    env_ref = env.ref().model_dump(mode='json')
    target_environment_matched = target.get('environment_ref') == env_ref
    try:
        mapping = validate_model_mapping(env, target.get('model_mapping'))
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError('SGLANG_MODEL_GRANT_MODEL_MAPPING_INVALID') from None
    mapping_sha = sha256_hex(canonical_json(mapping))
    if set(policy_values) == POLICY_KEYS | POLICY_CONTEXT:
        policy_environment = policy_values['model_environment_sha256']
        policy_target = policy_values['model_target_sha256']
        start = policy_values['model_validity_start']
        end = policy_values['model_validity_end']
        validity = {'start': start, 'end': end}
    else:
        policy_environment, policy_target = expected_environment_sha256, expected_target_sha256
        validity = {'start': model_validity_start, 'end': model_validity_end}
    if (policy_environment is not None and not _hash(policy_environment)
            or policy_target is not None and not _hash(policy_target)
            or validity['start'] is None or validity['end'] is None):
        raise ValueError('SGLANG_MODEL_GRANT_EXPECTATION_INVALID')
    try:
        start_dt, end_dt, grants, retired = normalize_policy({**values,
            'model_environment_sha256': env.ref().sha256, 'model_target_sha256': target_sha,
            'model_validity_start': validity['start'], 'model_validity_end': validity['end']})
    except (ValueError, TypeError, KeyError):
        raise ValueError('SGLANG_MODEL_GRANT_POLICY_INVALID') from None
    model, revision = env.model.id, env.model.revision
    if (type(model) is not str or not 0 < len(model) <= 256
            or type(revision) is not str or not 0 < len(revision) <= 256):
        raise ValueError('SGLANG_MODEL_GRANT_MODEL_REVISION_INVALID')
    pair = (sha256_hex(model.encode()), sha256_hex(revision.encode()))
    allowed_granted = (values['allowed_principal_sha256'], *pair) in grants
    denied_not_granted = (values['denied_principal_sha256'], *pair) not in grants
    active_retired = any((m, r) == pair and when <= end_dt for m, r, when in retired)
    inventory_matched = False
    if inventory_row is not None:
        if (type(inventory_row) is not dict or set(inventory_row) != MAPPING_FIELDS
                or inventory_row['environment_ref'] != env_ref
                or inventory_row['target_sha256'] != target_sha
                or inventory_row['principal_sha256'] != values['allowed_principal_sha256']
                or not _hash(inventory_row['gateway_policy_sha256'])
                or inventory_row['served_model_name'] != mapping['served_model_name']):
            raise ValueError('SGLANG_MODEL_GRANT_INVENTORY_ROW_MISMATCH')
        inventory_matched = True
    gateway = env.facts.get('gateway')
    environment_origin_qualified = bool(env.data_origin in {DataOrigin.MEASURED, DataOrigin.DECLARED}
        and gateway is not None and gateway.value is True and not gateway.conflict and gateway.source
        and gateway.origin in {DataOrigin.MEASURED, DataOrigin.DECLARED})
    target_policy_verified = bool(policy_target is not None and policy_target == target_sha
        and policy_environment is not None and policy_environment == env.ref().sha256)
    exact_target_verified = bool(target_environment_matched and target_policy_verified)
    fixed_model_revision_alias_mapping_verified = bool(exact_target_verified
        and environment_origin_qualified and inventory_matched and allowed_granted
        and denied_not_granted and not active_retired)
    gateway = _gateway_review(gateway_auth_review, values['allowed_principal_sha256'],
        values['denied_principal_sha256'])
    approved_gateway_principal_verified = bool(gateway and gateway['allowed_authenticated'])
    denied_gateway_refusal_verified = bool(gateway and gateway['denied_rejected'])
    paths, missing_paths, receiving_paths_verified = _source_paths(version, source_originals)
    gaps = set()
    if policy_target is None or policy_environment is None:
        gaps.add('exact_environment_and_target_policy_hashes_required')
    if not target_environment_matched:
        gaps.add('target_environment_original_unmatched')
    if not environment_origin_qualified:
        gaps.add('measured_or_declared_gateway_environment_original_required')
    if not inventory_matched:
        gaps.add('approved_gateway_model_inventory_row_original_required')
    if not allowed_granted or not denied_not_granted:
        gaps.add('approved_grant_and_denied_principal_original_required')
    if active_retired:
        gaps.add('selected_revision_is_retired_in_original_policy_window')
    if gateway is None:
        gaps.add('approved_gateway_auth_review_original_required')
    elif not approved_gateway_principal_verified:
        gaps.add('approved_gateway_principal_original_unmatched')
    if gateway is not None and not denied_gateway_refusal_verified:
        gaps.add('denied_gateway_principal_refusal_original_unmatched')
    gaps.update('receiving_path_original_required:' + module for module in missing_paths)
    gaps.update({'final_worker_model_revision_and_weight_reader_original_required',
        'same_request_final_model_artifact_consumer_join_required',
        'retirement_fixture_alias_mapping_and_owned_active_contrast_required'})
    result = {'schema': SCHEMA, 'version': version,
        'environment_original_sha256': environment_sha, 'target_original_sha256': sha256_hex(target_original),
        'target_canonical_sha256': target_sha, 'environment_ref_sha256': env.ref().sha256,
        'model_mapping_sha256': mapping_sha, 'inventory_row_sha256':
            None if inventory_row is None else sha256_hex(canonical_json(inventory_row)),
        'model_id_sha256': pair[0], 'model_revision_sha256': pair[1],
        'served_model_name_sha256': sha256_hex(mapping['served_model_name'].encode()),
        'policy_values_sha256': sha256_hex(canonical_json(values)), 'validity': deepcopy(validity),
        'target_environment_matched': target_environment_matched, 'target_policy_hash_verified': target_policy_verified,
        'environment_origin_qualified': environment_origin_qualified,
        'inventory_row_matched': inventory_matched, 'allowed_grant_present': allowed_granted,
        'denied_grant_absent': denied_not_granted, 'active_retired_revision': active_retired,
        'exact_target_verified': exact_target_verified,
        'fixed_model_revision_alias_mapping_verified': fixed_model_revision_alias_mapping_verified,
        'approved_gateway_principal_verified': approved_gateway_principal_verified,
        'denied_gateway_principal_refusal_verified': denied_gateway_refusal_verified,
        'gateway_auth_review': gateway, 'receiving_paths': paths,
        'missing_receiving_path_originals': missing_paths,
        'receiving_paths_verified': receiving_paths_verified,
        'actual_weight_reader_verified': False, 'final_worker_model_identity_verified': False,
        'producer_authenticated': False, 'whole_scope_complete': False, 'gaps': sorted(gaps)}
    result['binding_sha256'] = sha256_hex(canonical_json(result))
    return result


def validate_grant_binding(value):
    if (type(value) is not dict or value.get('schema') != SCHEMA
            or not _hash(value.get('binding_sha256'))
            or value['binding_sha256'] != sha256_hex(canonical_json({k: v for k, v in value.items()
                if k != 'binding_sha256'}))):
        raise ValueError('SGLANG_MODEL_GRANT_BINDING_INVALID')
    return deepcopy(value)

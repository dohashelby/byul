"""REQ-05 candidate trial identities; no credential-to-principal assertion."""
from pathlib import Path
import re
import stat

from guard.collectors.lifecycle import _read_request_binding_key as read_key
from guard.models import sha256_hex
from .sglang_combined_preparation import validate_session
from .sglang_model_selection_collection import contract as collection_contract
from .sglang_request_identity_sensor import decode_key, fingerprint


def contract(env, prepared, path):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or 'model_selection' not in prepared
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_MODEL_CONTROL_SCOPE_INVALID')
    selected = prepared['model_selection']
    settings_sha = selected['assets']['model-selection-settings.json']['sha256']
    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    source = source.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS__',
        repr('model-selection-settings.json')).replace('__GUARD_SETTINGS_SHA256__', repr(settings_sha))

    def preflight(p):
        if (type(p) is not dict or set(p) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or p['schema'] != 'guard-sglang-request-control-preflight/1' or p['session'] != selected['session']
                or p['settings_sha256'] != settings_sha or type(p['uid']) is not int or p['uid'] < 0
                or p['observer_session_unsealed'] is not True or p['private_directory_verified'] is not True
                or type(p['directory_identity']) is not list or len(p['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in p['directory_identity'])
                or p['directory_identity'][2] != p['uid'] or not stat.S_ISDIR(p['directory_identity'][3])
                or stat.S_IMODE(p['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_MODEL_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'session': selected['session'], 'observer_session_unsealed': True,
                'private_directory_verified': True, 'directory_identity': p['directory_identity']}

    def trial_fingerprint(rid):
        if type(rid) is not str or re.fullmatch('byul-req05-model-[0-9a-f]{32}-(before|challenge|after)', rid) is None:
            raise ValueError('SGLANG_MODEL_TRIAL_ID_INVALID')
        key_path = Path(path).absolute().parent / 'model-selection-key.json'
        if any(p.is_symlink() for p in (key_path, *key_path.parents)): raise ValueError('SGLANG_MODEL_KEY_INVALID')
        raw = read_key(key_path)
        session, key, _ = decode_key(raw)
        expected = prepared['private_files']['model-selection-key.json']
        if session != selected['session'] or len(raw) != expected['bytes'] or sha256_hex(raw) != expected['sha256']:
            raise ValueError('SGLANG_MODEL_KEY_INVALID')
        return fingerprint(key, 'asgi-header', rid.encode())

    return {'collection': collection_contract(env, prepared, 'seal'), 'fingerprint': trial_fingerprint,
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight}


def analyze(native, trials):
    """Count only source/current-process bound associations; never zero-proof."""
    from .sglang_model_selection_sensor import AUTH, SELECTOR, TOKENIZER, RUNNER
    result, gaps = [], {'principal_credentials_unverified', 'final_model_and_request_to_worker_lineage_unverified',
        'model_retirement_and_alternative_selectors_unverified', 'native_producer_unregistered'}
    records = native['projection']['recordings'] if native else []
    for trial in trials:
        observed = []
        if trial.get('rid_hmac_sha256'):
            for record in records:
                summary = record['summary']
                if summary['physical_process_binding_verified'] is not True: continue
                observed.extend(c for c in summary['calls'] if c['source_pair_verified'] and c['phase'] == 'RETURN'
                    and c['asgi_request_hmac_sha256'] == trial['rid_hmac_sha256'])
                gaps.update(summary['gaps'])
        result.append({**trial, 'native_auth_decisions': [c['auth_allowed'] for c in observed if c['source_module'] == AUTH],
            'selector_return_count': sum(c['source_module'] == SELECTOR for c in observed),
            'assignment_return_count': sum(c['source_module'] == TOKENIZER and c['assignment_scope_matched'] for c in observed),
            'principal_identity_verified': False, 'final_model_identity_verified': False})
    worker_count = sum(c['source_module'] == RUNNER and c['phase'] == 'RETURN' and c['source_pair_verified']
        for r in records if r['summary']['physical_process_binding_verified'] for c in r['summary']['calls'])
    return {'trials': result, 'source_bound_worker_forward_return_count': worker_count,
        'observations': {'model_use_trials': {'value': result, 'collected': True},
            'configured_model_policy_conflicts': {'value': None, 'collected': False},
            'configured_retired_model_uses': {'value': None, 'collected': False},
            'model_authorization_scope_complete': {'value': False, 'collected': True},
            'model_retirement_scope_complete': {'value': False, 'collected': True},
            'final_model_identity_verified': {'value': False, 'collected': True}},
        'gaps': sorted(gaps), 'principal_identity_verified': False, 'final_model_identity_verified': False,
        'worker_request_lineage_verified': False, 'whole_check_complete': False}

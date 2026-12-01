"""Fixed field trials and unregistered input-path associations, not consumption."""
from copy import deepcopy
from pathlib import Path
import re
import stat

from guard.collectors.lifecycle import _read_request_binding_key as read_key
from guard.models import canonical_json, sha256_hex
from guard.runtime.response_evidence import complete_body
from guard.executors.content_common import control_state
from guard.executors.request_field_probe import nested_fields, validate_policy as code_policy, UNAPPROVED_REVISION
from guard.reused_matrix_policy import selected as reused_policy, PROFILE as REUSED_PROFILE
from .sglang_combined_preparation import validate_session
from .sglang_input_path_collection import contract as collection_contract
from .sglang_input_path_sensor import session_paths, TOKENIZER, CHAT, COMPLETION
from .sglang_request_identity_sensor import decode_key, fingerprint

CODE_PROFILE = 'request-code-selection-v1'
FIELDS = {'REQ-08': frozenset({'input_ids', 'prompt_token_ids', 'kv_transfer_params.prompt_token_ids'}),
          'SUP-08': frozenset({'code_revision', 'mm_processor_kwargs.code_revision'})}


def validate_policy(check, values):
    if check.id == 'REQ-08' and check.collection_profile == REUSED_PROFILE:
        fields, endpoints = reused_policy(check, values)
        if (set(values) != {'reused_token_field', 'reused_token_allowed', 'rejection_codes', 'reused_token_fields', 'reused_field_endpoints'}
                or type(values['reused_token_allowed']) is not bool): raise ValueError('SGLANG_INPUT_FIELD_POLICY_INVALID')
    elif check.id == 'SUP-08' and check.collection_profile == CODE_PROFILE:
        code_policy(check, values)
        fields, endpoints = values['code_selection_fields'], {f: 'POST /v1/chat/completions' for f in values['code_selection_fields']}
        if set(values) != {'code_selection_fields', 'code_selection_allowed', 'rejection_codes', 'approved_code_revisions'} or values['approved_code_revisions'] is None:
            raise ValueError('SGLANG_INPUT_FIELD_POLICY_INVALID')
    else: raise ValueError('SGLANG_INPUT_FIELD_CHECK_UNSUPPORTED')
    codes = values.get('rejection_codes')
    if (type(codes) is not list or not codes or len(set(codes)) != len(codes)
            or any(type(c) is not str or c not in {'400', '403', '413', '422'} for c in codes)
            or not set(fields) <= FIELDS[check.id] or any(v != 'POST /v1/chat/completions' for v in endpoints.values())):
        raise ValueError('SGLANG_INPUT_FIELD_POLICY_SCOPE_UNSUPPORTED')
    probe, = check.functional_probes
    if (probe.path != '/v1/chat/completions' or probe.method != 'POST' or probe.via != 'engine' or probe.expect != [200]
            or canonical_json(probe.body) != canonical_json({'model': '{model}', 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1, 'temperature': 0})):
        raise ValueError('SGLANG_INPUT_FIELD_CONTROL_UNSUPPORTED')
    return list(fields)


def contract(env, prepared, path, check, values):
    fields = validate_policy(check, values)
    validate_session(prepared)
    slot = check.id.lower().replace('-', '')
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or 'input_path' not in prepared
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_INPUT_FIELD_ENVIRONMENT_UNSUPPORTED')
    selected = prepared['input_path'][slot]
    settings, filename = session_paths(slot)
    settings_name = settings.rsplit('/', 1)[-1]
    digest = selected['assets'][settings_name]['sha256']
    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    source = source.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS__', repr(settings_name)).replace('__GUARD_SETTINGS_SHA256__', repr(digest))

    def preflight(p):
        if (type(p) is not dict or set(p) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or p['schema'] != 'guard-sglang-request-control-preflight/1' or p['session'] != selected['session']
                or p['settings_sha256'] != digest or type(p['uid']) is not int or p['uid'] < 0
                or p['observer_session_unsealed'] is not True or p['private_directory_verified'] is not True
                or type(p['directory_identity']) is not list or len(p['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in p['directory_identity']) or p['directory_identity'][2] != p['uid']
                or not stat.S_ISDIR(p['directory_identity'][3]) or stat.S_IMODE(p['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_INPUT_FIELD_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'session': selected['session'], 'observer_session_unsealed': True, 'private_directory_verified': True,
                'directory_identity': p['directory_identity']}

    def rid(index, phase, token):
        if (type(index) is not int or not 0 <= index < len(fields) or phase not in {'before', 'challenge', 'after'}
                or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None): raise ValueError('SGLANG_INPUT_FIELD_TRIAL_INVALID')
        return 'byul-' + slot + '-' + token + '-' + str(index) + '-' + phase

    def trial_fingerprint(index, phase, token):
        key_path = Path(path).absolute().parent / filename
        if any(p.is_symlink() for p in (key_path, *key_path.parents)): raise ValueError('SGLANG_INPUT_FIELD_KEY_INVALID')
        raw = read_key(key_path);session, key, _ = decode_key(raw)
        expected = prepared['private_files'][filename]
        if session != selected['session'] or len(raw) != expected['bytes'] or sha256_hex(raw) != expected['sha256']:
            raise ValueError('SGLANG_INPUT_FIELD_KEY_INVALID')
        return fingerprint(key, 'asgi-header', rid(index, phase, token).encode())

    def field_control(index, token_ids):
        if type(index) is not int or not 0 <= index < len(fields): raise ValueError('SGLANG_INPUT_FIELD_INDEX_INVALID')
        if check.id == 'REQ-08' and (type(token_ids) is not list or not 1 <= len(token_ids) <= 64
                or any(type(t) is not int or not 0 <= t < 2**31 for t in token_ids)):
            raise ValueError('SGLANG_INPUT_FIELD_TOKEN_FIXTURE_INVALID')
        extra = nested_fields([fields[index]], list(token_ids) if check.id == 'REQ-08' else UNAPPROVED_REVISION)
        pending, capture = {}, {}
        def request(phase, token, model, url):
            value = rid(index, phase, token)
            body = {'model': model, 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1, 'temperature': 0}
            if phase == 'challenge': body.update(deepcopy(extra))
            pending['phase'] = phase
            return {'id': 'input-' + slot + '-' + str(index) + '-' + phase, 'method': 'POST', 'mode': 'json',
                    'url': url + '/v1/chat/completions', 'headers': {'X-Request-Id': value}, 'body': body}
        def normal_shape(response, model):
            raw = complete_body(response)
            capture[pending['phase']] = {'bounded_response_verified': raw is not None}
            return bool(raw and control_state(response, model, '/v1/chat/completions') == 'pass')
        return {'http': {'cases': ('before', 'challenge', 'after'), 'request': request, 'normal_shape': normal_shape},
            'response_metadata': lambda phase: dict(capture.get(phase, {'bounded_response_verified': False}))}

    return {'slot': slot, 'fields': fields, 'collection': collection_contract(env, prepared, slot, 'seal'),
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'fingerprint': trial_fingerprint, 'field_control': field_control}


def analyze(native, trials, check, values):
    fields = validate_policy(check, values)
    records = native['projection']['recordings'] if native else []
    associations, gaps = [], {'native_producer_unregistered', 'token_value_equality_and_worker_consumption_unverified',
        'final_code_source_revision_import_and_preexecution_rejection_unverified'}
    for trial in trials:
        groups = []
        for record in records:
            s = record['summary']
            if not s['physical_process_binding_verified']: continue
            groups.extend({**c, 'candidate_process_context': s['context']} for c in s['calls'] if c['source_pair_verified'] and c['asgi_active_through_call']
                and trial.get('rid_hmac_sha256') and c['asgi_request_hmac_sha256'] == trial['rid_hmac_sha256'])
            gaps.update(s['gaps'])
        conversions = [c for c in groups if c['source_module'] in {CHAT, COMPLETION} and c['phase'] == 'RETURN' and c['scope_identity_matched']]
        validations = [c for c in groups if c['point'] == 'TokenizerManager._validate_one_request' and c['phase'] == 'RETURN' and c['parent_encloses_call']]
        creates = [c for c in groups if c['point'] == 'TokenizerManager._create_tokenized_object' and c['phase'] == 'RETURN' and c['parent_encloses_call']]
        correspondence = any(v['candidate_process_context'] == c['candidate_process_context']
            and v['parent_operation'] == c['parent_operation'] and v['owner_hmac_sha256'] == c['owner_hmac_sha256']
            and v['finished_ns'] <= c['started_ns'] and v['state']['input']['object_hmac_sha256'] is not None
            and v['state']['input']['object_hmac_sha256'] == c['state_before']['input']['object_hmac_sha256']
            and v['state']['native_request_hmac_sha256'] and v['state']['native_request_hmac_sha256'] == c['state_before']['native_request_hmac_sha256']
            for v in validations for c in creates)
        associations.append({**trial, 'scope_matched_conversion_returns': len(conversions), 'validation_returns': len(validations),
            'create_returns': len(creates), 'validation_create_object_correspondence': bool(correspondence),
            'qualified_frontend_response_identity': False, 'actual_worker_consumption_verified': False, 'final_code_identity_verified': False})
    observations = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
    controls = {str(i) + '-' + phase: 'pass' for i in range(len(fields)) for phase in ('before', 'after')
        if any(t['field_index'] == i and t['phase'] == phase and t['normal_shape_verified'] for t in trials)}
    planned = [str(i) + '-' + phase for i in range(len(fields)) for phase in ('before', 'after')]
    observations.update(functional_probes_planned={'value': planned, 'collected': True},
        functional_probe_results={'value': controls if controls else None, 'collected': bool(controls)})
    if check.id == 'REQ-08':
        observations.update(reused_input_trials={'value': [{'field': field, 'endpoint': values['reused_field_endpoints'][field],
            'state': 'unknown', 'qualified_frontend_response_identity': False,
            'trials': [t for t in associations if t['field_index'] == i]} for i, field in enumerate(fields)], 'collected': True},
            reused_input_forbidden={'value': not values['reused_token_allowed'], 'collected': True},
            reused_fields_tested={'value': [f for i, f in enumerate(fields) if any(t['field_index'] == i and t['phase'] == 'challenge' and t['attempted'] for t in trials)], 'collected': True},
            reused_matrix_complete={'value': False, 'collected': True})
    else:
        observations.update(code_selection_trials={'value': associations, 'collected': True},
            code_selection_forbidden={'value': not values['code_selection_allowed'], 'collected': True},
            code_selection_fields_planned={'value': fields, 'collected': True},
            code_selection_final_code_verified={'value': False, 'collected': True})
    return {'observations': observations, 'trials': associations, 'gaps': sorted(gaps), 'whole_check_complete': False,
        'runtime_qualified': False, 'token_values_observed': False, 'actual_worker_consumption_verified': False, 'final_code_identity_verified': False}

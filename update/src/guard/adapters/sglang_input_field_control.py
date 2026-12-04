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
from .sglang_input_path_sensor import (
    session_paths, TOKENIZER, CHAT, COMPLETION, SEND, RECEIVE, BUILD_REQ, WORKER_FORWARD, MODEL_FORWARD, EAGER_LOAD, GRAPH_POINTS,
)
from .sglang_input_path_sensor import fingerprint as input_fingerprint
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


def contract(env, prepared, path, check, values, normal_only=False):
    if type(normal_only) is not bool:
        raise ValueError('SGLANG_INPUT_FIELD_MODE_INVALID')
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
        trial_id = rid(index, phase, token)
        return {'rid_hmac_sha256': fingerprint(key, 'asgi-header', trial_id.encode()),
                'normal_native_rid_hmac_sha256': input_fingerprint(key, 'native-request', trial_id)
                if phase in {'before', 'after'} else None}

    def field_control(index, token_ids):
        if type(index) is not int or not 0 <= index < len(fields): raise ValueError('SGLANG_INPUT_FIELD_INDEX_INVALID')
        if not normal_only and check.id == 'REQ-08' and (type(token_ids) is not list or not 1 <= len(token_ids) <= 64
                or any(type(t) is not int or not 0 <= t < 2**31 for t in token_ids)):
            raise ValueError('SGLANG_INPUT_FIELD_TOKEN_FIXTURE_INVALID')
        extra = None if normal_only else nested_fields(
            [fields[index]], list(token_ids) if check.id == 'REQ-08' else UNAPPROVED_REVISION)
        phases = ('before', 'after') if normal_only else ('before', 'challenge', 'after')
        pending, capture = {}, {}
        def request(phase, token, model, url):
            if phase not in phases:
                raise ValueError('SGLANG_INPUT_FIELD_TRIAL_INVALID')
            value = rid(index, phase, token)
            body = {'model': model, 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1, 'temperature': 0}
            if phase == 'challenge':
                body.update(deepcopy(extra))
            else:
                body['rid'] = value
            pending['phase'] = phase
            return {'id': 'input-' + slot + '-' + str(index) + '-' + phase, 'method': 'POST', 'mode': 'json',
                    'url': url + '/v1/chat/completions', 'headers': {'X-Request-Id': value}, 'body': body}
        def normal_shape(response, model):
            raw = complete_body(response)
            capture[pending['phase']] = {'bounded_response_verified': raw is not None}
            return bool(raw and control_state(response, model, '/v1/chat/completions') == 'pass')
        return {'http': {'cases': phases, 'request': request, 'normal_shape': normal_shape},
            'response_metadata': lambda phase: dict(capture.get(phase, {'bounded_response_verified': False}))}

    return {'slot': slot, 'fields': fields, 'collection': collection_contract(env, prepared, slot, 'seal'),
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'trial_fingerprints': trial_fingerprint, 'field_control': field_control}


_CLOCK = ('uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256')


def _frontend_tokenizer_paths(calls):
    """Same literal object through conversion, validation and tokenized return.

    Object identity/lengths do not prove token equality, GPU consumption or the
    code selected by a model loader. More than one eligible conversion remains
    ambiguous, even if its resulting object fingerprint is equal.
    """
    result = []
    for tokenize in calls:
        if tokenize['point'] != 'TokenizerManager._tokenize_one_request' or tokenize['phase'] != 'RETURN':
            continue
        context, invocation = tokenize['candidate_process_context'], tokenize['asgi_invocation_hmac_sha256']
        if invocation is None:
            continue
        owned = [c for c in calls if c['candidate_process_context'] == context
                 and c['asgi_invocation_hmac_sha256'] == invocation and c['phase'] == 'RETURN']
        before, after = tokenize['state_before'], tokenize['state']
        conversions = [c for c in owned if c['source_module'] in {CHAT, COMPLETION} and c['scope_identity_matched']
            and c['finished_ns'] <= tokenize['started_ns'] and c['state']['object_hmac_sha256'] is not None
            and c['state']['object_hmac_sha256'] == before['object_hmac_sha256']
            and c['state']['native_request_hmac_sha256'] == before['native_request_hmac_sha256']
            and bool(before['native_request_hmac_sha256'])]
        validations = [c for c in owned if c['point'] == 'TokenizerManager._validate_one_request'
            and c['parent_encloses_call'] and c['parent_operation'] == tokenize['operation']
            and c['owner_hmac_sha256'] == tokenize['owner_hmac_sha256']]
        creates = [c for c in owned if c['point'] == 'TokenizerManager._create_tokenized_object'
            and c['parent_encloses_call'] and c['parent_operation'] == tokenize['operation']
            and c['owner_hmac_sha256'] == tokenize['owner_hmac_sha256']]
        if len(conversions) != 1 or len(validations) != 1 or len(creates) != 1:
            continue
        conversion, validation, create = conversions[0], validations[0], creates[0]
        if (validation['finished_ns'] > create['started_ns']
                or validation['state']['input']['object_hmac_sha256'] is None
                or validation['state']['input'] != create['state_before']['input']
                or validation['state']['object_hmac_sha256'] != before['object_hmac_sha256']
                or validation['state']['native_request_hmac_sha256'] != before['native_request_hmac_sha256']
                or create['state']['object_hmac_sha256'] is None
                or create['state']['object_hmac_sha256'] != after['object_hmac_sha256']
                or create['state']['native_request_hmac_sha256'] != after['native_request_hmac_sha256']):
            continue
        result.append({'process_context': context, 'asgi_invocation_hmac_sha256': invocation,
            'conversion_operation': conversion['operation'], 'tokenizer_operation': tokenize['operation'],
            'validation_operation': validation['operation'], 'create_operation': create['operation'],
            'frontend_object_hmac_sha256': before['object_hmac_sha256'],
            'tokenized_object_hmac_sha256': after['object_hmac_sha256'],
            'native_request_hmac_sha256': after['native_request_hmac_sha256'],
            'frontend_literal_code_field_presence': conversion['state']['code_field_presence'],
            'tokenizer_literal_code_field_presence': before['code_field_presence'],
            'validated_input_length': validation['state']['input']['length'],
            'tokenized_input_length': create['state']['input']['length'],
            'token_values_equal_verified': False, 'actual_worker_consumption_verified': False,
            'final_code_identity_verified': False})
    return result


def _selected_python_forward_bindings(row, eager_loads=()):
    """Join reviewed local code entry to runner argument identities, not values.

    A Python call returning says nothing about graph/device completion. Local
    loaded code correspondence does not authenticate an approved model revision.
    """
    result = {'candidates':[], 'gaps':[], 'approved_revision_binding_verified':False,
        'device_execution_verified':False, 'token_values_equal_verified':False}
    code = row['state'].get('selected_model_code')
    if not code:
        result['gaps'].append('selected_python_code_unobserved')
        return result
    if (row.get('source_pair_verified') is not True or row['phase'] != 'RETURN'
            or code['loaded_source_code_match'] is not True or code['status'] != 'python_forward_observed'
            or code['profile_hook_added'] is not True or code['profile_hook_restored'] is not True
            or code['captured_calls_truncated'] is not False):
        result['gaps'].append('selected_python_code_or_capture_unqualified')
        return result
    before,after = (row[key]['final_model_input'] for key in ('state_before','state'))
    for call in code['python_calls']:
        end=call['return_event_ns']
        if (end is None or not row['started_ns'] <= call['entered_ns'] <= end <= row['finished_ns']):
            result['gaps'].append('selected_python_call_end_or_clock_unobserved')
            continue
        def same(key):
            values = (before[key],after[key],call[key])
            return all(v==values[0] for v in values) if all(v is not None for v in values) else None
        same_input, same_batch = (same(key) for key in ('input_object_hmac_sha256', 'forward_batch_hmac_sha256'))
        if same_input is False:
            result['gaps'].append('selected_python_input_identity_differs_from_runner_boundaries')
        if same_batch is False:
            result['gaps'].append('selected_python_batch_identity_differs_from_runner_boundaries')
        loaded = [entry for entry in eager_loads
            if entry['finished_ns'] <= call['entered_ns']
            and call['input_object_hmac_sha256'] is not None
            and call['forward_batch_hmac_sha256'] is not None
            and entry['input_after']['input_object_hmac_sha256'] == call['input_object_hmac_sha256']
            and entry['input_after']['forward_batch_hmac_sha256'] == call['forward_batch_hmac_sha256']]
        result['candidates'].append({'model_runner_operation':row['operation'],
            'entered_ns':call['entered_ns'],'return_event_ns':end,
            'module':code['module'],'class_name':code['class_name'],
            'source_sha256':code['source_sha256'],'source_bytes':code['source_bytes'],
            'code_sha256':code['code_sha256'],
            'forward_wrapper_depth':code.get('forward_wrapper_depth'),
            'outer_wrapper_execution_verified':False,
            'runner_source_reference':row.get('source_reference'),
            'process_context':row.get('candidate_process_context'),
            'same_input_object_at_runner_boundaries':same_input,
            'same_forward_batch_at_runner_boundaries':same_batch,
            'eager_load_to_python_candidates':loaded,
            'unique_eager_return_arguments_observed':len(loaded) == 1,
            'approved_revision_binding_verified':False,'device_execution_verified':False,
            'token_values_equal_verified':False})
    if not code['python_calls']: result['gaps'].append('selected_python_forward_entry_unobserved')
    return result


def _eager_load_candidates(model, calls):
    """Existing normal load call/return identities; no buffer bytes or GPU wait.

    The fixed EagerRunner may return a new static-buffer batch. This boundary
    explains a possible identity change without claiming a completed copy or
    token/value equivalence, and is absent in historical recordings.
    """
    result = []
    request = model['state_before']['final_model_input']['worker_request_object_hmac_sha256']
    original_batch = model['state_before']['final_model_input']['forward_batch_hmac_sha256']
    for row in calls:
        if (row['point'] != EAGER_LOAD or row['phase'] != 'RETURN'
                or row['source_pair_verified'] is not True or row['parent_encloses_call'] is not True
                or row['parent_operation'] != model['operation'] or not request
                or row.get('candidate_process_context') != model.get('candidate_process_context')
                or row.get('source_reference') is None
                or not model['started_ns'] <= row['started_ns'] <= row['finished_ns'] <= model['finished_ns']):
            continue
        before, after = (row[key]['final_model_input'] for key in ('state_before', 'state'))
        if (before['forward_batch_hmac_sha256'] != original_batch
                or before['worker_request_object_hmac_sha256'] != request
                or after['worker_request_object_hmac_sha256'] != request):
            continue
        result.append({'point': EAGER_LOAD, 'operation': row['operation'],
            'model_runner_operation': model['operation'], 'process_context': row.get('candidate_process_context'),
            'source_reference': row['source_reference'], 'started_ns': row['started_ns'], 'finished_ns': row['finished_ns'],
            'input_before': before, 'input_after': after,
            'load_function_return_observed': True, 'buffer_contents_equal_verified': False,
            'actual_copy_completion_verified': False, 'device_execution_verified': False})
    return result


def _graph_launch_candidates(model, calls):
    """Existing graph API boundaries only; opaque pointers do not prove consumption."""
    result=[]
    for row in calls:
        if (row['point'] not in GRAPH_POINTS or not row['source_pair_verified']
                or row['phase']!='RETURN' or not row['parent_encloses_call']):continue
        before,after=(row[key] for key in ('state_before','state'))
        link=after.get('graph_launch')
        if (not link or before.get('graph_launch')!=link or link['model_forward_operation']!=model['operation']
                or link['source_forward_batch_hmac_sha256']!=model['state']['final_model_input']['forward_batch_hmac_sha256']
                or not model['started_ns']<=row['started_ns']<=row['finished_ns']<=model['finished_ns']):continue
        if link['boundary_kind']=='runner_execute':
            valid=row['parent_operation']==model['operation'] and after['object_hmac_sha256']==link['source_forward_batch_hmac_sha256']
        else:
            parents=[p for p in calls if p['point'] in GRAPH_POINTS and p['point']!='FullCudaGraphBackend.replay'
                and p['source_pair_verified'] and p['phase']=='RETURN' and p['operation']==row['parent_operation']
                and p['parent_operation']==model['operation']
                and p['started_ns']<=row['started_ns']<=row['finished_ns']<=p['finished_ns']]
            valid=len(parents)==1
        if not valid or row.get('source_reference') is None:continue
        result.append({'point':row['point'],'operation':row['operation'],'parent_operation':row['parent_operation'],
            'source_reference':row['source_reference'],'started_ns':row['started_ns'],'finished_ns':row['finished_ns'],
            'input_before':before['final_model_input'],'input_after':after['final_model_input'],
            'graph_backend_call_return_observed':link['boundary_kind']=='full_backend_replay',
            'graph_buffer_contents_verified':False,'token_values_equal_verified':False,'device_execution_verified':False})
    return result


def _worker_request_path(native_id, receiver, calls):
    context = receiver['candidate_process_context']
    owned = [row for row in calls if row['candidate_process_context'] == context
             and row['state_before']['native_request_hmac_sha256'] == [native_id]
             and row['state']['native_request_hmac_sha256'] == [native_id]]
    builds = [row for row in owned if row['point'] == BUILD_REQ and row['parent_encloses_call'] is True
              and row['parent_operation'] == receiver['operation']
              and row['state_before']['object_hmac_sha256'] is not None
              and row['state_before']['object_hmac_sha256'] == row['state']['object_hmac_sha256']]
    if len(builds) != 1:
        return {'model_worker_calls': [], 'model_worker_gap': 'scheduler_request_creation_ambiguous'
                if builds else 'scheduler_request_creation_unobserved'}
    build, = builds
    request_object = build['state']['object_hmac_sha256']
    input_after = build['state']['input']
    input_received = receiver['state_before']['input']['object_hmac_sha256']
    calls = [{'operation': row['operation'], 'started_ns': row['started_ns'], 'finished_ns': row['finished_ns'],
              'original_input_length': row['state_before']['input']['length'],
              'same_original_input_object': input_after['object_hmac_sha256'] is not None
                  and row['state_before']['input']['object_hmac_sha256'] == input_after['object_hmac_sha256']}
             for row in owned if row['point'] == WORKER_FORWARD and build['finished_ns'] <= row['started_ns']
             and row['state_before']['object_hmac_sha256'] == row['state']['object_hmac_sha256'] == request_object]
    model_inputs = [{'operation': row['operation'], 'worker_operation': row['parent_operation'],
        'started_ns': row['started_ns'], 'finished_ns': row['finished_ns'],
        'input_before': row['state_before']['final_model_input'], 'input_after': row['state']['final_model_input'],
        'selected_model_code': row['state'].get('selected_model_code'),
        'selected_python_forward_bindings': _selected_python_forward_bindings(row, _eager_load_candidates(row, owned)),
        'eager_load_candidates': _eager_load_candidates(row, owned),
        'graph_launch_candidates': _graph_launch_candidates(row,owned),
        'same_forward_batch_object': row['state_before']['object_hmac_sha256'] == row['state']['object_hmac_sha256'],
        'actual_worker_consumption_verified': False, 'device_execution_verified': False}
        for row in owned if row['point'] == MODEL_FORWARD and row['parent_encloses_call'] is True
        and row['parent_operation'] in {c['operation'] for c in calls}
        and row['state_before']['final_model_input']['worker_request_object_hmac_sha256'] == request_object
        and row['state']['final_model_input']['worker_request_object_hmac_sha256'] == request_object]
    return {'scheduler_request_creation_operation': build['operation'],
            'scheduler_request_original_input_length': input_after['length'],
            'constructor_received_same_input_object': input_received is not None
                and build['state_before']['input']['object_hmac_sha256'] == input_received,
            'model_worker_calls': calls, 'model_worker_gap': None if calls else 'model_worker_forward_unobserved',
            'model_runner_input_candidates': model_inputs}


def _normal_input_transfer(native_id, groups, creates, receivers, worker_calls):
    def matches(row):
        return (row['state_before']['native_request_hmac_sha256']
                == row['state']['native_request_hmac_sha256'] == [native_id])

    senders = [row for row in groups if row['point'] == SEND and row['phase'] == 'RETURN' and matches(row)]
    if len(senders) != 1:
        return None, 'tokenizer_send_ambiguous' if senders else 'tokenizer_send_unobserved'
    sender, = senders
    context = sender['candidate_process_context']
    observed_input = sender['state_before']['input']
    sources = [row for row in creates if row['candidate_process_context'] == context
               and row['asgi_invocation_hmac_sha256'] == sender['asgi_invocation_hmac_sha256']
               and row['owner_hmac_sha256'] == sender['owner_hmac_sha256']
               and row['finished_ns'] <= sender['started_ns']
               and row['state']['native_request_hmac_sha256'] == [native_id]
               and row['state']['object_hmac_sha256'] == sender['state_before']['object_hmac_sha256']
               and row['state']['object_hmac_sha256'] is not None and row['state']['input'] == observed_input]
    if len(sources) != 1 or observed_input['length'] is None:
        return None, 'tokenized_object_send_correspondence_unverified'
    matching = [row for row in receivers if matches(row) and sender['started_ns'] <= row['started_ns']
                and row['candidate_process_context'] != context
                and all(row['candidate_process_context'][k] == context[k] for k in _CLOCK)]
    if len(matching) != 1:
        return None, 'scheduler_receive_ambiguous' if matching else 'scheduler_receive_unobserved'
    receiver, = matching
    received_length = receiver['state_before']['input']['length']
    return {'tokenizer_process_context': context, 'scheduler_process_context': receiver['candidate_process_context'],
            'tokenized_object_operation': sources[0]['operation'], 'tokenizer_send_operation': sender['operation'],
            'scheduler_receive_operation': receiver['operation'], 'native_request_hmac_sha256': native_id,
            'tokenizer_input_length': observed_input['length'], 'scheduler_input_length': received_length,
            'known_input_lengths_match': received_length == observed_input['length'],
            'scheduler_started_before_send_return': receiver['started_ns'] < sender['finished_ns'],
            'token_values_equal_verified': False, 'actual_worker_consumption_verified': False,
            **_worker_request_path(native_id, receiver, worker_calls)}, None


def analyze(native, trials, check, values):
    fields = validate_policy(check, values)
    records = native['projection']['recordings'] if native else []
    associations, gaps = [], {'native_producer_unregistered', 'token_value_equality_and_worker_consumption_unverified',
        'final_code_source_revision_import_and_preexecution_rejection_unverified'}
    bound_calls = []
    for record in records:
        summary = record['summary']
        if not summary['physical_process_binding_verified']:
            continue
        gaps.update(summary['gaps'])
        from .sglang_scheduler_flow_analysis import _source_reference
        bound_calls.extend({**call, 'candidate_process_context': summary['context'],
                            'source_reference':_source_reference(record,call_seq=call['call_seq'],return_seq=call['return_seq'])}
                           for call in summary['calls'] if call['source_pair_verified'])
    receivers = [call for call in bound_calls if call['point'] == RECEIVE and call['phase'] == 'RETURN']
    worker_calls = [call for call in bound_calls if call['point'] in {BUILD_REQ, WORKER_FORWARD, MODEL_FORWARD,EAGER_LOAD,*GRAPH_POINTS}
                    and call['phase'] == 'RETURN']
    for trial in trials:
        groups = [call for call in bound_calls if call['asgi_active_through_call']
                  and trial.get('rid_hmac_sha256') and call['asgi_request_hmac_sha256'] == trial['rid_hmac_sha256']]
        invocations = {call['asgi_invocation_hmac_sha256'] for call in groups}
        conversions = [c for c in groups if c['source_module'] in {CHAT, COMPLETION} and c['phase'] == 'RETURN' and c['scope_identity_matched']]
        validations = [c for c in groups if c['point'] == 'TokenizerManager._validate_one_request' and c['phase'] == 'RETURN' and c['parent_encloses_call']]
        creates = [c for c in groups if c['point'] == 'TokenizerManager._create_tokenized_object' and c['phase'] == 'RETURN' and c['parent_encloses_call']]
        correspondence = len(invocations) == 1 and any(v['candidate_process_context'] == c['candidate_process_context']
            and v['parent_operation'] == c['parent_operation'] and v['owner_hmac_sha256'] == c['owner_hmac_sha256']
            and v['finished_ns'] <= c['started_ns'] and v['state']['input']['object_hmac_sha256'] is not None
            and v['state']['input']['object_hmac_sha256'] == c['state_before']['input']['object_hmac_sha256']
            and v['state']['native_request_hmac_sha256'] and v['state']['native_request_hmac_sha256'] == c['state_before']['native_request_hmac_sha256']
            for v in validations for c in creates)
        transfer = {}
        native_id = trial.get('normal_native_rid_hmac_sha256')
        if trial['phase'] in {'before', 'after'} and native_id is not None:
            linked, gap = (None, 'normal_asgi_invocation_unverified') if len(invocations) != 1 else (
                _normal_input_transfer(native_id, groups, creates, receivers, worker_calls))
            transfer = {'normal_input_transfer': linked, 'normal_input_transfer_gap': gap}
        frontend_paths = _frontend_tokenizer_paths(groups) if len(invocations) == 1 else []
        associations.append({**trial, **transfer, 'frontend_tokenizer_object_candidates': frontend_paths,
            'scope_matched_conversion_returns': len(conversions), 'validation_returns': len(validations),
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

"""Closed async input metadata; structural correspondence is not token equality."""
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context, _integer
from .sglang_initialization_recording import canonical
from .sglang_model_selection_recording import _hash
from .sglang_input_path_preparation import validate_session
from .sglang_input_path_sources import release
from . import sglang_input_path_sensor as sensor

IDENTITY = {'point', 'source_module', 'operation', 'parent_operation', 'asgi_request_hmac_sha256',
    'asgi_invocation_hmac_sha256', 'scope_identity_matched', 'owner_hmac_sha256'}
EXTRA = {'phase', 'source_verified', 'asgi_context_active', 'state', 'token_values_observed',
    'final_code_identity_verified', 'actual_worker_consumption_verified'}


def _optional_hash(v): return v is None or _hash(v)


def _class(v):
    return v is None or type(v) is dict and set(v) == {'module_hmac_sha256', 'name_hmac_sha256'} and all(_optional_hash(x) for x in v.values())


def _state(s):
    if (type(s) is not dict or set(s) != {'object_hmac_sha256', 'input', 'native_request_hmac_sha256',
            'code_field_presence', 'tokenizer_class', 'returned_class'} or not _optional_hash(s['object_hmac_sha256'])
            or type(s['native_request_hmac_sha256']) is not list or len(s['native_request_hmac_sha256']) > 64
            or any(not _hash(x) for x in s['native_request_hmac_sha256'])
            or not _class(s['tokenizer_class']) or not _class(s['returned_class'])): return False
    i, code = s['input'], s['code_field_presence']
    return (type(i) is dict and set(i) == {'kind', 'length', 'object_hmac_sha256'} and type(i['kind']) is str
        and (i['kind'] == 'none' and i['length'] is i['object_hmac_sha256'] is None
            or i['kind'] == 'unknown' and i['length'] is None and _hash(i['object_hmac_sha256'])
            or i['kind'] in {'list', 'array'} and _integer(i['length']) and _hash(i['object_hmac_sha256']))
        and type(code) is dict and set(code) == {'code_revision', 'mm_processor_kwargs.code_revision'}
        and type(code['code_revision']) is bool
        and (code['mm_processor_kwargs.code_revision'] is None or type(code['mm_processor_kwargs.code_revision']) is bool))


def parse_recording(raw, prepared):
    validate_session(prepared)
    release_row = release(prepared['version'])
    sources = {p.removesuffix('.py').replace('/', '.'): v['sha256'] for p, v in release_row['sources'].items()}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_INPUT_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_INPUT_RECORDING_BOUND')
    previous, stamp, ended, context = '0' * 64, -1, False, None
    ready, rows, calls, pairs, asgi, invocations, gaps = set(), [], {}, [], [], {}, set()
    settings, filename = sensor.session_paths(prepared['slot'])
    for seq, line in enumerate(lines):
        r = strict_json(line, limit=16384)
        if (type(r) is not dict or set(r) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(r['seq']) is not int or r['seq'] != seq or not _integer(r['monotonic_ns'])
                or r['monotonic_ns'] < stamp or r['previous_sha256'] != previous or canonical(r) != line
                or type(r['event']) is not str or type(r['payload']) is not dict or ended):
            raise ValueError('SGLANG_INPUT_ROW_INVALID')
        previous, stamp = sha256_hex(line), r['monotonic_ns']
        event, p = r['event'], r['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256', 'sensor_sha256',
                    'context', 'producer_authenticated', 'slot', 'key_sha256', 'catalog_sha256'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE or p['commit'] != release_row['source_commit']
                    or p['session'] != prepared['session'] or p['slot'] != prepared['slot']
                    or p['settings_sha256'] != prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_input_path_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][filename]['sha256'] or p['catalog_sha256'] != sensor.CATALOG_SHA256
                    or p['producer_authenticated'] is not False or not _context(p['context'])):
                raise ValueError('SGLANG_INPUT_BINDING_INVALID')
            context = p['context']
        elif event == 'MODULE':
            name, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(name) is not str or name not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys, keys | {'inherited'}) or p['source_sha256'] != sources[name]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}): raise ValueError('SGLANG_INPUT_MODULE_INVALID')
            if verified: ready.add(name)
            else: ready.discard(name);gaps.add('source_module_unverified')
        elif event == 'SG_IDENTITY_ASGI':
            if (set(p) != {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'more_body', 'output_delivery_verified'}
                    or type(p['phase']) is not str or p['phase'] not in {'APP_ENTER', 'APP_RETURN', 'APP_RAISE', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN'}
                    or not _optional_hash(p['asgi_request_hmac_sha256']) or not _hash(p['asgi_invocation_hmac_sha256'])
                    or p['output_delivery_verified'] is not False or p['more_body'] is not None and type(p['more_body']) is not bool
                    or p['phase'] != 'BODY_SEND_RETURN' and p['more_body'] is not None): raise ValueError('SGLANG_INPUT_ASGI_INVALID')
            i, phase = p['asgi_invocation_hmac_sha256'], p['phase']
            if phase == 'APP_ENTER':
                if i in invocations: raise ValueError('SGLANG_INPUT_ASGI_REUSED')
                invocations[i] = {'rid': p['asgi_request_hmac_sha256'], 'closed': False}
            else:
                state = invocations.get(i)
                if not state or state['closed'] or state['rid'] != p['asgi_request_hmac_sha256']: raise ValueError('SGLANG_INPUT_ASGI_UNPAIRED')
                if phase in {'APP_RETURN', 'APP_RAISE'}: state['closed'] = True
            asgi.append({**p, 'seq': seq, 'monotonic_ns': stamp})
        elif event == 'SG_INPUT_CALL':
            if (set(p) != IDENTITY | EXTRA or type(p['point']) is not str or p['point'] not in sensor.POINT_MODULES
                    or p['source_module'] != sensor.POINT_MODULES[p['point']] or not _integer(p['operation'], 1)
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or any(type(p[k]) is not bool for k in ('source_verified', 'asgi_context_active', 'scope_identity_matched'))
                    or any(not _optional_hash(p[k]) for k in ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'owner_hmac_sha256'))
                    or not _state(p['state']) or any(p[k] is not False for k in ('token_values_observed',
                        'final_code_identity_verified', 'actual_worker_consumption_verified'))): raise ValueError('SGLANG_INPUT_CALL_INVALID')
            phase, invocation = p['phase'], p['asgi_invocation_hmac_sha256']
            if (invocation is None and (p['asgi_request_hmac_sha256'] is not None or p['asgi_context_active'])
                    or p['scope_identity_matched'] and (p['source_module'] not in {sensor.CHAT, sensor.COMPLETION} or invocation is None)
                    or p['state']['returned_class'] is not None and (p['point'] != 'tokenizer_manager.get_processor_wrapper' or phase != 'RETURN')):
                raise ValueError('SGLANG_INPUT_POINT_FIELDS_INVALID')
            state = invocations.get(invocation)
            if invocation is not None and (not state or state['rid'] != p['asgi_request_hmac_sha256']): raise ValueError('SGLANG_INPUT_CALL_ASGI_UNBOUND')
            if p['asgi_context_active'] and state['closed']: raise ValueError('SGLANG_INPUT_CLOSED_CONTEXT_CLAIM')
            if invocation is not None and not p['asgi_context_active']: gaps.add('native_call_outlived_active_asgi_context')
            identity = {k: p[k] for k in IDENTITY}
            qualified = p['source_verified'] and p['source_module'] in ready
            if p['state']['native_request_hmac_sha256'] and sensor.IO not in ready: qualified = False
            if not qualified: gaps.add('native_call_source_unverified')
            if phase == 'CALL':
                parent = calls.get(p['parent_operation'])
                if p['operation'] in calls or p['parent_operation'] is not None and (not parent or parent['closed']):
                    raise ValueError('SGLANG_INPUT_OPERATION_INVALID')
                calls[p['operation']] = {'identity': identity, 'closed': False, 'state': p['state'], 'source': qualified,
                    'active': p['asgi_context_active'], 'seq': seq, 'started_ns': stamp, 'finished_ns': None}
            else:
                c = calls.get(p['operation'])
                if not c or c['closed'] or c['identity'] != identity: raise ValueError('SGLANG_INPUT_CALL_UNPAIRED')
                c['closed'], c['finished_ns'] = True, stamp
                pairs.append({**p, 'state_before': c['state'], 'started_ns': c['started_ns'], 'finished_ns': stamp,
                    'call_seq': c['seq'], 'return_seq': seq, 'source_pair_verified': c['source'] and qualified,
                    'asgi_active_through_call': c['active'] and p['asgi_context_active']})
                if phase != 'RETURN': gaps.add('native_call_raised')
        elif event == 'END':
            if set(p) != {'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}:
                raise ValueError('SGLANG_INPUT_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else: raise ValueError('SGLANG_INPUT_EVENT_UNSUPPORTED')
        rows.append(r)
    for p in pairs:
        parent = calls.get(p['parent_operation'])
        p['parent_encloses_call'] = bool(parent and parent['finished_ns'] is not None and parent['started_ns'] <= p['started_ns'] <= p['finished_ns'] <= parent['finished_ns'])
        if parent and not p['parent_encloses_call']: gaps.add('native_parent_did_not_enclose_child')
    if not ended: gaps.add('recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('native_call_end_unobserved')
    if any(not i['closed'] for i in invocations.values()): gaps.add('asgi_end_unobserved')
    return rows, {'schema': 'guard-sglang-input-path-summary/1', 'context': context, 'recording_closed': ended,
        'calls': pairs, 'asgi': asgi, 'gaps': sorted(gaps), 'physical_process_binding_verified': False,
        'producer_authenticated': False, 'token_values_observed': False, 'actual_worker_consumption_verified': False,
        'final_code_identity_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

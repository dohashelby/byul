"""Closed candidate wire: auth decisions do not imply final model lineage."""
import re

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context, _integer
from .sglang_initialization_recording import canonical
from .sglang_model_selection_preparation import validate_session
from .sglang_model_selection_sources import release
from . import sglang_model_selection_sensor as sensor

IDENTITY = {'point', 'source_module', 'operation', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
    'assignment_scope_matched', 'native_request_hmac_sha256', 'submitted_model', 'configured_model_hmac_sha256',
    'owner_hmac_sha256', 'tp_rank', 'pp_rank'}
RESULT = {'phase', 'source_verified', 'auth_allowed', 'selected_base_model', 'selected_adapter',
    'principal_identity_verified', 'final_model_identity_verified', 'worker_request_lineage_verified', 'gpu_execution_verified'}


def _hash(v):
    return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None


def _selection(v):
    if type(v) is not dict or set(v) != {'kind', 'hmac_sha256'} or type(v['kind']) is not str: return False
    values = v['hmac_sha256']
    return (type(values) is list and len(values) <= 64
        and (v['kind'] in {'unknown', 'none'} and values == []
            or v['kind'] == 'scalar' and len(values) == 1 and _hash(values[0])
            or v['kind'] == 'list' and all(x is None or _hash(x) for x in values)))


def parse_recording(raw, prepared):
    validate_session(prepared)
    sources = release(prepared['version'])
    modules = {p.removesuffix('.py').replace('/', '.'): v['sha256'] for p, v in sources['sources'].items()}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_MODEL_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_MODEL_RECORDING_BOUND')
    previous, timestamp, ended, context = '0' * 64, -1, False, None
    ready, gaps, rows, calls, pairs, invocations, asgi = set(), set(), [], {}, [], {}, []
    for seq, line in enumerate(lines):
        r = strict_json(line, limit=16384)
        if (type(r) is not dict or set(r) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(r['seq']) is not int or r['seq'] != seq or not _integer(r['monotonic_ns'])
                or r['monotonic_ns'] < timestamp or r['previous_sha256'] != previous
                or canonical(r) != line or type(r['event']) is not str or type(r['payload']) is not dict or ended):
            raise ValueError('SGLANG_MODEL_RECORDING_ROW_INVALID')
        previous, timestamp = sha256_hex(line), r['monotonic_ns']
        event, p = r['event'], r['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'context', 'producer_authenticated', 'key_sha256', 'catalog_sha256'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE
                    or p['commit'] != sources['source_commit'] or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets']['model-selection-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_model_selection_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][sensor.KEY_FILE]['sha256']
                    or p['catalog_sha256'] != sensor.CATALOG_SHA256 or p['producer_authenticated'] is not False
                    or not _context(p['context'])):
                raise ValueError('SGLANG_MODEL_RECORDING_BINDING_INVALID')
            context = p['context']
        elif event == 'MODULE':
            name, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(name) is not str or name not in modules or type(verified) is not bool
                    or verified and (set(p) not in (keys, keys | {'inherited'}) or p['source_sha256'] != modules[name]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_MODEL_MODULE_INVALID')
            if verified: ready.add(name)
            else: ready.discard(name); gaps.add('native_source_module_unverified')
        elif event == 'SG_IDENTITY_ASGI':
            if (set(p) != {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'more_body', 'output_delivery_verified'}
                    or type(p['phase']) is not str or p['phase'] not in {'APP_ENTER', 'APP_RETURN', 'APP_RAISE', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN'}
                    or p['asgi_request_hmac_sha256'] is not None and not _hash(p['asgi_request_hmac_sha256'])
                    or not _hash(p['asgi_invocation_hmac_sha256']) or p['output_delivery_verified'] is not False
                    or (p['more_body'] is not None and type(p['more_body']) is not bool)
                    or p['phase'] != 'BODY_SEND_RETURN' and p['more_body'] is not None):
                raise ValueError('SGLANG_MODEL_ASGI_INVALID')
            i, phase = p['asgi_invocation_hmac_sha256'], p['phase']
            if phase == 'APP_ENTER':
                if i in invocations: raise ValueError('SGLANG_MODEL_ASGI_REUSED')
                invocations[i] = {'rid': p['asgi_request_hmac_sha256'], 'closed': False}
            else:
                state = invocations.get(i)
                if not state or state['closed'] or state['rid'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_MODEL_ASGI_UNPAIRED')
                if phase in {'APP_RETURN', 'APP_RAISE'}: state['closed'] = True
            asgi.append({**p, 'seq': seq, 'monotonic_ns': timestamp})
        elif event == 'SG_MODEL_CALL':
            if (set(p) != IDENTITY | RESULT or type(p['point']) is not str or p['point'] not in sensor.POINT_MODULES
                    or p['source_module'] != sensor.POINT_MODULES[p['point']] or not _integer(p['operation'], 1)
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or type(p['source_verified']) is not bool or type(p['assignment_scope_matched']) is not bool
                    or any(p[k] is not False for k in ('principal_identity_verified', 'final_model_identity_verified',
                        'worker_request_lineage_verified', 'gpu_execution_verified'))
                    or any(p[k] is not None and not _hash(p[k]) for k in ('asgi_request_hmac_sha256',
                        'asgi_invocation_hmac_sha256', 'configured_model_hmac_sha256', 'owner_hmac_sha256'))
                    or any(p[k] is not None and (type(p[k]) is not int or not 0 <= p[k] <= 63) for k in ('tp_rank', 'pp_rank'))
                    or type(p['native_request_hmac_sha256']) is not list or len(p['native_request_hmac_sha256']) > 64
                    or any(not _hash(x) for x in p['native_request_hmac_sha256'])
                    or any(p[k] is not None and not _selection(p[k]) for k in ('submitted_model', 'selected_base_model', 'selected_adapter'))
                    or p['auth_allowed'] is not None and type(p['auth_allowed']) is not bool):
                raise ValueError('SGLANG_MODEL_CALL_INVALID')
            point, phase = p['point'], p['phase']
            selector = p['source_module'] == sensor.SELECTOR
            assignment = p['source_module'] == sensor.TOKENIZER
            if (not selector and p['submitted_model'] is not None
                    or (not selector or phase != 'RETURN') and p['selected_adapter'] is not None
                    or (point != 'OpenAIServingBase._parse_model_parameter' or phase != 'RETURN') and p['selected_base_model'] is not None
                    or (point != 'auth.decide_request_auth' or phase != 'RETURN') and p['auth_allowed'] is not None
                    or not assignment and (p['assignment_scope_matched'] or p['native_request_hmac_sha256'])
                    or p['assignment_scope_matched'] and (p['asgi_request_hmac_sha256'] is None or p['asgi_invocation_hmac_sha256'] is None)
                    or p['asgi_invocation_hmac_sha256'] is None and p['asgi_request_hmac_sha256'] is not None):
                raise ValueError('SGLANG_MODEL_POINT_FIELDS_INVALID')
            invocation = p['asgi_invocation_hmac_sha256']
            if invocation is not None:
                state = invocations.get(invocation)
                if not state or state['closed'] or state['rid'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_MODEL_CALL_ASGI_UNBOUND')
            identity = {k: p[k] for k in IDENTITY}
            qualified = p['source_verified'] and p['source_module'] in ready and (not assignment or sensor.IO in ready)
            if not qualified: gaps.add('native_call_source_unverified')
            if phase == 'CALL':
                if p['operation'] in calls: raise ValueError('SGLANG_MODEL_CALL_REUSED')
                calls[p['operation']] = {'identity': identity, 'closed': False, 'source': qualified, 'seq': seq, 'stamp': timestamp}
            else:
                c = calls.get(p['operation'])
                if not c or c['closed'] or c['identity'] != identity: raise ValueError('SGLANG_MODEL_CALL_UNPAIRED')
                c['closed'] = True
                pairs.append({**p, 'started_ns': c['stamp'], 'finished_ns': timestamp,
                    'call_seq': c['seq'], 'return_seq': seq, 'source_pair_verified': c['source'] and qualified})
                if phase != 'RETURN': gaps.add('native_call_raised')
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_MODEL_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else: raise ValueError('SGLANG_MODEL_EVENT_UNSUPPORTED')
        rows.append(r)
    if not ended: gaps.add('recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('native_call_end_unobserved')
    if any(not i['closed'] for i in invocations.values()): gaps.add('asgi_end_unobserved')
    return rows, {'schema': 'guard-sglang-model-selection-summary/1', 'context': context,
        'recording_closed': ended, 'calls': pairs, 'asgi': asgi, 'gaps': sorted(gaps),
        'physical_process_binding_verified': False, 'producer_authenticated': False,
        'principal_identity_verified': False, 'final_model_identity_verified': False,
        'worker_request_lineage_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

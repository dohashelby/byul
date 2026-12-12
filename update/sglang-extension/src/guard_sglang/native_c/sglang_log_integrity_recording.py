"""Closed log observer transcript; handler return never establishes stdout."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from . import sglang_log_integrity_sensor as sensor
from .sglang_log_integrity_preparation import validate_session
from .sglang_serving_sources import source_profile

_JSON = {'operation', 'rid_hmac_sha256', 'source_verified', 'stdout_delivery_verified'}
_HANDLER = _JSON | {'emission', 'process', 'level', 'native_source_matched', 'native_logger_matched'}


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def parse_recording(raw, prepared):
    validate_session(prepared)
    release = source_profile(prepared['version'])
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (sensor.LOG_MODULE, sensor.REQUEST_MODULE)}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_LOG_INTEGRITY_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048:
        raise ValueError('SGLANG_LOG_INTEGRITY_RECORDING_BOUND')
    previous, timestamp, ended, context = '0' * 64, -1, False, None
    ready, gaps, calls, emissions, rows, returned = set(), set(), {}, {}, [], []
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < timestamp or row['previous_sha256'] != previous
                or canonical(row) != line or type(row['event']) is not str
                or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_LOG_INTEGRITY_RECORDING_ROW_INVALID')
        previous, timestamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        event, p = row['event'], row['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'request_key_sha256', 'context', 'producer_authenticated'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE
                    or p['commit'] != release['source_commit'] or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets']['log-integrity-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_log_integrity_sensor.py']['sha256']
                    or p['request_key_sha256'] != prepared['private_files'][sensor.KEY_FILE]['sha256']
                    or p['producer_authenticated'] is not False):
                raise ValueError('SGLANG_LOG_INTEGRITY_RECORDING_BINDING_INVALID')
            context = p['context']
            if (type(context) is not dict or set(context) != {'pid', 'start_ticks', 'uid', 'boot_sha256',
                    'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
                    or any(not _integer(context[k], 0 if k == 'uid' else 1) for k in
                           ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
                    or any(not _hash(context[k]) for k in ('boot_sha256', 'time_offsets_sha256'))):
                raise ValueError('SGLANG_LOG_INTEGRITY_CONTEXT_INVALID')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            required = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (required, required | {'inherited'})
                        or p['source_sha256'] != sources[module] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_LOG_INTEGRITY_MODULE_INVALID')
            if verified:
                ready.add(module)
            else:
                ready.discard(module)
                gaps.add('source_module_unverified')
        elif event in {'SG_LOG_JSON', 'SG_LOG_HANDLER'}:
            fields = _JSON if event == 'SG_LOG_JSON' else _HANDLER
            if (set(p) != fields | {'phase'} or not _integer(p['operation'], 1)
                    or not _hash(p['rid_hmac_sha256']) or type(p['source_verified']) is not bool
                    or p['stdout_delivery_verified'] is not False or type(p['phase']) is not str
                    or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}):
                raise ValueError('SGLANG_LOG_INTEGRITY_EVENT_INVALID')
            bound = p['source_verified'] and ready == set(sources)
            if not bound:
                gaps.add('log_source_unverified')
            identity = {k: p[k] for k in fields}
            operation = p['operation']
            if event == 'SG_LOG_JSON':
                if p['phase'] == 'CALL':
                    if operation in calls:
                        raise ValueError('SGLANG_LOG_INTEGRITY_OPERATION_REUSED')
                    calls[operation] = {'identity': identity, 'seq': seq, 'closed': False,
                                        'qualified': bound, 'handlers': []}
                else:
                    call = calls.get(operation)
                    if (call is None or call['closed'] or call['identity'] != identity
                            or any(not emissions[e]['closed'] for e in call['handlers'])):
                        raise ValueError('SGLANG_LOG_INTEGRITY_OPERATION_INVALID')
                    call['closed'] = True
                    if p['phase'] == 'RETURN' and call['qualified'] and bound:
                        complete = [emissions[e] for e in call['handlers'] if emissions[e]['returned']]
                        returned.append({'operation': operation, 'rid_hmac_sha256': p['rid_hmac_sha256'],
                            'call_seq': call['seq'], 'return_seq': seq,
                            'returned_handler_count': len(complete),
                            'handler_metadata': [entry['identity'] for entry in complete]})
                        if not complete:
                            gaps.add('stdout_handler_return_unobserved')
                    else:
                        gaps.add('json_log_call_raised_or_unbound')
            else:
                if (not _integer(p['emission'], 1)
                        or p['process'] is not None and not _integer(p['process'], 1)
                        or p['level'] is not None and (type(p['level']) is not str
                            or p['level'] not in {'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'})
                        or any(type(p[k]) is not bool for k in ('native_source_matched', 'native_logger_matched'))):
                    raise ValueError('SGLANG_LOG_INTEGRITY_HANDLER_INVALID')
                call = calls.get(operation)
                if (call is None or call['closed'] or call['identity']['rid_hmac_sha256'] != p['rid_hmac_sha256']):
                    raise ValueError('SGLANG_LOG_INTEGRITY_HANDLER_SCOPE_INVALID')
                emission = p['emission']
                if p['phase'] == 'CALL':
                    if emission in emissions:
                        raise ValueError('SGLANG_LOG_INTEGRITY_EMISSION_REUSED')
                    emissions[emission] = {'identity': identity, 'closed': False,
                        'qualified': bound, 'returned': False}
                    call['handlers'].append(emission)
                else:
                    entry = emissions.get(emission)
                    if entry is None or entry['closed'] or entry['identity'] != identity:
                        raise ValueError('SGLANG_LOG_INTEGRITY_EMISSION_INVALID')
                    entry['closed'] = True
                    entry['returned'] = p['phase'] == 'RETURN' and entry['qualified'] and bound
                    if not entry['returned']:
                        gaps.add('stdout_handler_raised_or_unbound')
                if (p['process'] != context['pid'] or p['level'] != 'INFO'
                        or not p['native_source_matched'] or not p['native_logger_matched']):
                    gaps.add('native_handler_metadata_unconfirmed')
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_LOG_INTEGRITY_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED':
                gaps.add('sealed_cutoff_unverified')
        else:
            raise ValueError('SGLANG_LOG_INTEGRITY_EVENT_UNSUPPORTED')
        rows.append(row)
    if not ended:
        gaps.add('recording_end_unobserved')
    if any(not call['closed'] for call in calls.values()) or any(not e['closed'] for e in emissions.values()):
        gaps.add('log_operation_end_unobserved')
    if ready != set(sources):
        gaps.add('source_modules_incomplete')
    if not returned:
        gaps.add('json_log_return_unobserved')
    requests = []
    for entry in returned:
        metadata = entry['handler_metadata']
        trusted = bool(metadata) and all(item.get('process') == context['pid']
            and item.get('level') == 'INFO' and item.get('native_source_matched') is True
            and item.get('native_logger_matched') is True for item in metadata)
        requests.append({'operation': entry['operation'], 'rid_hmac_sha256': entry['rid_hmac_sha256'],
            'json_log_return_seq': entry['return_seq'], 'returned_handler_count': entry['returned_handler_count'],
            'handler_trusted_fields_verified': trusted,
            'same_request_json_log_and_handler_join_verified': trusted and entry['returned_handler_count'] == 1,
            'stdout_delivery_verified': False, 'display_join_verified': False,
            'gaps': ['stdout_delivery_unavailable', 'display_artifact_unlinked']})
    request_join = {'schema': 'guard-sglang-log-integrity-request-join/1', 'requests': requests,
        'join_count': len(requests), 'original_request_identity_verified': False,
        'stdout_delivery_verified': False, 'display_join_verified': False,
        'whole_check_complete': False,
        'required_inputs': ['actual stdout bytes for the same logged request',
            'actual display artifact for the same request',
            'approved request-ID field and trusted-field policy authority']}
    return rows, {'schema': 'guard-sglang-log-integrity-candidate-summary/1', 'context': context,
        'recording_closed': ended, 'returned_json_calls': returned, 'same_request_join': request_join,
        'gaps': sorted(gaps), 'producer_authenticated': False, 'physical_process_binding_verified': False,
        'stdout_delivery_verified': False, 'log_boundaries_preserved': None,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

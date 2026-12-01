"""Closed candidate profiler wire parser. A hash chain is not producer trust."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from .sglang_profiler_preparation import validate_session
from .sglang_serving_sources import source_profile
from . import sglang_profiler_sensor as sensor

_STATE = frozenset({'profile_in_progress', 'torch_profiler_present', 'delegated_manager_present',
                   'result_success', 'actual_collection_ended_verified', 'gpu_resource_release_verified'})
_FIELDS = frozenset({'point', 'source_module', 'source_verified', 'operation', 'parent_operation', 'phase', 'state'})


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _integer(value, low=0):
    return type(value) is int and low <= value < 2**63


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def parse_recording(raw, prepared):
    validate_session(prepared)
    release = source_profile(prepared['version'])
    sources = {path.removesuffix('.py').replace('/', '.'): release['sources'][path]['sha256']
               for path in release['groups']['profiler_control']}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_PROFILER_RECORDING_BYTES_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048:
        raise ValueError('SGLANG_PROFILER_RECORDING_ROW_BOUND')
    previous, stamp, ready, active, seen, pairs, gaps = '0' * 64, -1, set(), {}, set(), [], set()
    rows = []
    context = None
    ended = None
    for seq, line in enumerate(lines):
        if len(line) > 16384:
            raise ValueError('SGLANG_PROFILER_RECORDING_LINE_BOUND')
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < stamp or row['previous_sha256'] != previous or canonical(row) != line
                or type(row['payload']) is not dict or type(row['event']) is not str):
            raise ValueError('SGLANG_PROFILER_RECORDING_ROW_INVALID')
        previous, stamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        p, event = row['payload'], row['event']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'context', 'producer_authenticated'} or p['schema'] != sensor.SCHEMA
                    or p['profile'] != sensor.PROFILE or p['commit'] != release['source_commit']
                    or p['session'] != prepared['session'] or p['producer_authenticated'] is not False
                    or p['settings_sha256'] != prepared['assets']['profiler-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_lifecycle_sensor.py']['sha256']):
                raise ValueError('SGLANG_PROFILER_RECORDING_PREPARED_MISMATCH')
            context = p['context']
            if (type(context) is not dict or set(context) != {'pid', 'start_ticks', 'uid', 'boot_sha256',
                    'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
                    or any(not _integer(context[key], 0 if key == 'uid' else 1)
                           for key in ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
                    or any(not _hash(context[key]) for key in ('boot_sha256', 'time_offsets_sha256'))):
                raise ValueError('SGLANG_PROFILER_RECORDING_CONTEXT_INVALID')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or (verified and (set(p) not in (keys, keys | {'inherited'})
                        or p['source_sha256'] != sources[module] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True))
                    or (not verified and set(p) != {'module', 'verified'})):
                raise ValueError('SGLANG_PROFILER_RECORDING_MODULE_INVALID')
            if verified:
                ready.add(module)
            else:
                ready.discard(module)
                gaps.add('source_module_unverified')
        elif event == 'SG_PROFILER':
            module, point, state = p.get('source_module'), p.get('point'), p.get('state')
            points = {cls + '.' + method for cls, methods in sensor.POINTS.get(module, {}).items() for method in methods} if type(module) is str else set()
            if (set(p) != _FIELDS or type(point) is not str or point not in points or type(p['source_verified']) is not bool
                    or not _integer(p['operation'], 1) or p['parent_operation'] is not None
                        and (not _integer(p['parent_operation'], 1) or p['parent_operation'] >= p['operation'])
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'} or type(state) is not dict or set(state) != _STATE
                    or any(state[key] is not None and type(state[key]) is not bool for key in _STATE)
                    or state['actual_collection_ended_verified'] is not False or state['gpu_resource_release_verified'] is not False
                    or p['source_verified'] and module not in ready):
                raise ValueError('SGLANG_PROFILER_RECORDING_SAMPLE_INVALID')
            if p['phase'] == 'CALL':
                if p['operation'] in seen or state['result_success'] is not None:
                    raise ValueError('SGLANG_PROFILER_RECORDING_CALL_INVALID')
                active[p['operation']] = row
                seen.add(p['operation'])
            else:
                before = active.pop(p['operation'], None)
                if (before is None or any(before['payload'][key] != p[key] for key in (
                        'point', 'source_module', 'source_verified', 'parent_operation'))
                        or p['phase'] == 'RAISE' and state['result_success'] is not None):
                    raise ValueError('SGLANG_PROFILER_RECORDING_CALL_INVALID')
                pairs.append({'point': point, 'source_module': module, 'source_verified': p['source_verified'],
                    'operation': p['operation'], 'parent_operation': p['parent_operation'], 'phase': p['phase'],
                    'started_ns': before['monotonic_ns'], 'finished_ns': stamp,
                    'state_before': before['payload']['state'], 'state_after': state})
            if not p['source_verified']:
                gaps.add('call_source_unverified')
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}
                    or seq != len(lines) - 1):
                raise ValueError('SGLANG_PROFILER_RECORDING_END_INVALID')
            ended = p['reason']
        else:
            raise ValueError('SGLANG_PROFILER_RECORDING_EVENT_INVALID')
        rows.append(row)
    if ended != 'SEALED':
        gaps.add('explicit_seal_unavailable')
    if active:
        gaps.add('call_return_unavailable')
    if not pairs:
        gaps.add('profiler_call_pair_unavailable')
    return rows, {'schema': 'guard-sglang-profiler-recording-summary/1', 'context': context,
        'wire_integrity_verified': True, 'recording_closed': ended is not None, 'recording_end': ended,
        'source_profile_modules': sorted(ready), 'calls': pairs, 'gaps': sorted(gaps),
        'physical_process_binding_verified': False, 'producer_authenticated': False,
        'runtime_qualified': False, 'actual_collection_ended_verified': False, 'gpu_resource_release_verified': False}

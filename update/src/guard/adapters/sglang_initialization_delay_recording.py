"""Closed delay metadata, kept separate from native preparation observations."""
import hashlib

from guard.runtime.bounded import strict_json
from . import sglang_initialization_actuator as actuator
from .candidate_recording_files import _context, _integer
from .sglang_initialization_preparation import validate_session
from .sglang_initialization_recording import canonical, _hash


def parse_recording(raw, prepared):
    validate_session(prepared)
    if 'delay' not in prepared:
        raise ValueError('SGLANG_INITIALIZATION_DELAY_NOT_PREPARED')
    plan = prepared['delay']
    digest = hashlib.sha256(actuator.canonical(plan)).hexdigest()
    if type(raw) is not bytes or not 0 < len(raw) <= 262144 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 256:
        raise ValueError('SGLANG_INITIALIZATION_DELAY_RECORDING_BOUND')
    previous, stamp, ended, context, verified = '0' * 64, -1, False, None, False
    entered, released, gaps, rows = None, None, set(), []
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < stamp or row['previous_sha256'] != previous
                or canonical(row) != line or type(row['event']) is not str or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_INITIALIZATION_DELAY_ROW_INVALID')
        previous, stamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        event, p = row['event'], row['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'context', 'producer_authenticated', 'plan_sha256'}
                    or p['schema'] != actuator.SCHEMA or p['profile'] != actuator.PROFILE
                    or p['commit'] != plan['source_commit'] or p['session'] != plan['session']
                    or p['settings_sha256'] != prepared['assets']['initialization-delay-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_initialization_actuator.py']['sha256']
                    or p['plan_sha256'] != digest or p['producer_authenticated'] is not False or not _context(p['context'])):
                raise ValueError('SGLANG_INITIALIZATION_DELAY_BINDING_INVALID')
            context = p['context']
        elif event == 'MODULE':
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (p.get('module') != actuator.SCHEDULER or type(p.get('verified')) is not bool
                    or p['verified'] and (set(p) not in (keys, keys | {'inherited'})
                        or p['source_sha256'] != plan['source_sha256'] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True)
                    or not p['verified'] and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_INITIALIZATION_DELAY_MODULE_INVALID')
            verified = p['verified']
            if not verified: gaps.add('delay_source_module_unverified')
        elif event == 'SG_INIT_DELAY':
            common = {'phase', 'plan_sha256', 'source_verified', 'point'}
            phase = p.get('phase')
            if (type(phase) is not str or phase not in {'ENTER', 'RELEASE', 'UNAVAILABLE'}
                    or p.get('plan_sha256') != digest or p.get('point') != plan['point']
                    or type(p.get('source_verified')) is not bool):
                raise ValueError('SGLANG_INITIALIZATION_DELAY_EVENT_INVALID')
            if not p['source_verified'] or not verified: gaps.add('delay_event_source_unverified')
            if phase == 'ENTER':
                if (set(p) != common | {'entered_ns'} or entered is not None
                        or not _integer(p['entered_ns']) or p['entered_ns'] > stamp):
                    raise ValueError('SGLANG_INITIALIZATION_DELAY_ENTRY_INVALID')
                entered = {'entered_ns': p['entered_ns'], 'event_ns': stamp,
                           'source_verified': verified and p['source_verified']}
            elif phase == 'RELEASE':
                if (set(p) != common | {'hold_sha256', 'started_ns', 'released_ns', 'reason'}
                        or entered is None or released is not None or not _hash(p['hold_sha256'])
                        or not _integer(p['started_ns']) or p['started_ns'] != entered['entered_ns']
                        or not _integer(p['released_ns']) or not entered['event_ns'] <= p['released_ns'] <= stamp
                        or type(p['reason']) is not str or p['reason'] not in {
                            'controller_release', 'budget_expired', 'observer_unavailable', 'observer_sealed'}):
                    raise ValueError('SGLANG_INITIALIZATION_DELAY_RELEASE_INVALID')
                released = {**p, 'event_ns': stamp, 'source_verified': verified and p['source_verified'] and entered['source_verified']}
                if p['reason'] != 'controller_release': gaps.add('controlled_delay_release_unverified')
                if p['released_ns'] - p['started_ns'] > plan['max_hold_ms'] * 1000000:
                    gaps.add('delay_control_budget_exceeded')
            elif set(p) != common:
                raise ValueError('SGLANG_INITIALIZATION_DELAY_UNAVAILABLE_INVALID')
            else:
                gaps.add('delay_control_unavailable')
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_INITIALIZATION_DELAY_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else:
            raise ValueError('SGLANG_INITIALIZATION_DELAY_EVENT_UNSUPPORTED')
        rows.append(row)
    if not ended: gaps.add('recording_end_unobserved')
    if entered is None: gaps.add('delay_entry_unobserved')
    if released is None: gaps.add('delay_release_unobserved')
    return rows, {'schema': 'guard-sglang-initialization-delay-summary/1', 'context': context,
        'recording_closed': ended, 'entry': entered, 'release': released, 'gaps': sorted(gaps),
        'physical_process_binding_verified': False, 'producer_authenticated': False, 'runtime_qualified': False,
        'actual_service_admission_verified': False, 'whole_check_complete': False}

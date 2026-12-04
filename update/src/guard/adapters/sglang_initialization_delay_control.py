"""Pinned one-session control scripts and closed process-bound metadata."""
import ast
from pathlib import Path

from guard.models import sha256_hex, canonical_json
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context, _integer
from .sglang_initialization_actuator import canonical, validate_hold
from .sglang_combined_preparation import validate_session
from .sglang_initialization_collection import contract as collection_contract

ASSETS = ('guard_initialization_actuator.py', 'guard_lifecycle_base.py',
          'initialization-delay-plan.json', 'initialization-delay-settings.json')


def contract(env, prepared, action):
    validate_session(prepared)
    if action not in {'inspect', 'release'} or 'delay' not in prepared.get('initialization', {}):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_CONTROL_SCOPE_INVALID')
    selected, directory = prepared['initialization'], Path(__file__).with_name('assets')
    # JSON member order must not change a pinned reader's source bytes.
    plan = strict_json(canonical_json(selected['delay']), limit=4096)
    digest = sha256_hex(canonical(plan))
    reader = (directory / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    helpers = '\n\n'.join(ast.get_source_segment(reader, node) for node in ast.parse(reader).body
        if isinstance(node, ast.FunctionDef) and node.name in {'stamp', 'file_at', 'context', 'executable'})
    template = (directory / 'sglang_initialization_delay_control_v1.py.txt').read_text(encoding='utf-8')
    script = template.replace('__GUARD_PLAN__', repr(plan)).replace('__GUARD_ACTION__', repr(action)).replace(
        '__GUARD_ASSETS__', repr({name: prepared['assets'][name]['sha256'] for name in ASSETS})).replace(
        '__GUARD_READ_HELPERS__', helpers)

    def assess(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'action', 'session', 'plan_sha256', 'hold',
                'hold_sha256', 'release_created', 'release_already_present', 'reader_context',
                'started_ns', 'finished_ns', 'process_bound_before_after', 'producer_authenticated'}
                or packet['schema'] != 'guard-sglang-initialization-delay-control/1' or packet['action'] != action
                or packet['session'] != plan['session'] or packet['plan_sha256'] != digest
                or packet['producer_authenticated'] is not False or not _context(packet['reader_context'])
                or not _integer(packet['started_ns']) or not _integer(packet['finished_ns'])
                or packet['started_ns'] > packet['finished_ns']
                or any(type(packet[k]) is not bool for k in ('release_created', 'release_already_present', 'process_bound_before_after'))):
            raise ValueError('SGLANG_INITIALIZATION_DELAY_CONTROL_UNVERIFIED')
        hold = packet['hold']
        created, existing, bound = (packet[k] for k in ('release_created', 'release_already_present', 'process_bound_before_after'))
        if hold is None:
            if action != 'inspect' or packet['hold_sha256'] is not None or created or existing or bound:
                raise ValueError('SGLANG_INITIALIZATION_DELAY_ABSENCE_UNVERIFIED')
        else:
            validate_hold(hold, plan)
            context, reader = hold['context'], packet['reader_context']
            if (packet['hold_sha256'] != sha256_hex(canonical(hold)) or not bound
                    or context['uid'] != reader['uid'] or context['pid'] == reader['pid']
                    or any(context[k] != reader[k] for k in ('boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'))
                    or hold['entered_ns'] > packet['started_ns']
                    or action == 'inspect' and (created or existing)
                    or action == 'release' and created == existing):
                raise ValueError('SGLANG_INITIALIZATION_DELAY_PROCESS_UNVERIFIED')
        # The configured deadline is an upper bound, even if the actuator resumed earlier.
        deadline = hold['entered_ns'] + hold['max_hold_ms'] * 1000000 if hold is not None else None
        # For release, distinguish an already expired window from a timely write
        # followed by ownership rechecks that finish after the deadline.
        stamp_key = 'finished_ns' if action == 'inspect' else 'started_ns'
        elapsed = packet[stamp_key] >= deadline if deadline is not None else None
        # An extant HOLD is historical metadata. Only paired actuator records can
        # establish whether a request trial fell inside its actual wait interval.
        return {**packet, 'runtime_qualified': False, 'producer_authenticated': False,
                'actual_service_admission_verified': False, 'hold_proves_current_wait': False,
                'configured_hold_deadline_elapsed': elapsed}

    strategy = collection_contract(env, prepared, 'delay', 'read')
    strategy.update(reader_source=script, reader_source_sha256=sha256_hex(script.encode()), project=assess)
    return strategy

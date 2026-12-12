"""LIF-07 request-window consumer over the existing lif07 identity key.

The pre-engine observer records the exact ASGI request, the tokenizer
assignment and the actual worker batch receive.  This consumer requires an
explicit approved before/during/after window and actual gate-decision input on
the same boot/worker clock.  Readiness polls are never admission evidence.
"""
import hashlib
from copy import deepcopy

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from . import sglang_reuse_a_identity_sensor as identity

SCHEMA = 'guard-sglang-lif07-request-window-summary/1'
INPUT_SCHEMA = 'guard-sglang-lif07-request-window-input/1'
WINDOW_KEYS = ('before', 'during', 'after')
CLOCK_KEYS = {'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
CONTEXT_KEYS = CLOCK_KEYS | {'pid', 'start_ticks'}
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
WORKER = 'sglang.srt.managers.tp_worker'
RUNNER = 'sglang.srt.model_executor.model_runner'
BATCH = 'sglang.srt.managers.schedule_batch'
POINTS = {'TokenizerManager._init_req_state': TOKENIZER,
          'TpModelWorker.forward_batch_generation': WORKER,
          'ModelRunner.forward': RUNNER}
ASGI_PHASES = {'APP_ENTER', 'APP_RETURN', 'APP_RAISE', 'DISCONNECT_RECEIVED',
               'BODY_SEND_RETURN', 'RESPONSE_START_SEND_RETURN'}
FIELD_INPUTS = ('approved_lif07_before_during_after_request_window_and_gate_decisions',
                'actual_worker_receive_assignment_recordings_on_same_boot_clock',
                'service_gate_original_source_identity')


def _hash(value):
    return (type(value) is str and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _context(value):
    return (type(value) is dict and set(value) == CONTEXT_KEYS
            and all(_integer(value[key], 0 if key == 'uid' else 1) for key in
                    ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            and _hash(value['boot_sha256']) and _hash(value['time_offsets_sha256']))


def _clock(value):
    return {key: value[key] for key in CLOCK_KEYS}


def _source_hashes(prepared):
    from ..native_c.sglang_serving_sources import source_profile
    from ..native_c.sglang_scheduler_flow_sources import release as scheduler_release

    release = source_profile(prepared['version'])
    scheduler = scheduler_release(prepared['version'])
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (TOKENIZER, identity.IO_MODULE)}
    for module in (WORKER, RUNNER, BATCH):
        sources[module] = scheduler['sources'][module.replace('.', '/') + '.py']['sha256']
    return sources


def parse_window_recording(raw, prepared):
    """Strict hash-chain parser; unknown keys or mixed clocks are rejected."""
    from ..native_c.sglang_lif07_window_preparation import validate_session
    from ..native_c.sglang_lif07_window_sensor import SCHEMA as SENSOR_SCHEMA

    validate_session(prepared)
    sources = _source_hashes(prepared)
    settings_name = identity.session_paths('lif07')[0].rsplit('/', 1)[-1]
    key_name = identity.session_paths('lif07')[1]
    if (type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n')):
        raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048:
        raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_BOUND')
    previous, timestamp, ended = '0' * 64, -1, False
    context, ready, gaps = None, set(), set()
    invocations = {}
    asgi, assignments = [], []
    tokenizer_calls, worker_calls, runner_calls = {}, {}, {}
    worker_receives, worker_returns = [], []
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < timestamp or row['previous_sha256'] != previous
                or type(row['event']) is not str or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_ROW_INVALID')
        previous, timestamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        p, event = row['payload'], row['event']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session',
                    'settings_sha256', 'sensor_sha256', 'request_key_sha256', 'context',
                    'producer_authenticated'}
                    or p['schema'] != SENSOR_SCHEMA or p['profile'] != prepared['profile']
                    or p['commit'] != prepared['source_commit_claim']
                    or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets'][settings_name]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_lif07_window_sensor.py']['sha256']
                    or p['request_key_sha256'] != prepared['private_files'][key_name]['sha256']
                    or p['producer_authenticated'] is not False):
                raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_BINDING_INVALID')
            context = p['context']
            if (not _context(context) or 'time_offsets_sha256' not in context):
                raise ValueError('SGLANG_LIF07_WINDOW_CONTEXT_INVALID')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            required = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) != required or p['source_sha256'] != sources[module]
                                     or not _hash(p['code_sha256']))
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_LIF07_WINDOW_MODULE_INVALID')
            if verified:
                ready.add(module)
            else:
                ready.discard(module)
                gaps.add('source_module_unverified')
        elif event == 'SG_IDENTITY_ASGI':
            if (set(p) != {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
                           'more_body', 'output_delivery_verified'}
                    or p['phase'] not in ASGI_PHASES
                    or p['output_delivery_verified'] is not False
                    or any(p[key] is not None and not _hash(p[key]) for key in
                           ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256'))
                    or p['more_body'] is not None and type(p['more_body']) is not bool):
                raise ValueError('SGLANG_LIF07_WINDOW_ASGI_INVALID')
            if p['asgi_invocation_hmac_sha256'] is not None:
                invocation = invocations.setdefault(p['asgi_invocation_hmac_sha256'], {
                    'request': p['asgi_request_hmac_sha256'], 'closed': False})
                if invocation['request'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_LIF07_WINDOW_ASGI_SCOPE_INVALID')
                if p['phase'] in ('APP_RETURN', 'APP_RAISE'):
                    invocation['closed'] = True
            elif p['asgi_request_hmac_sha256'] is not None:
                raise ValueError('SGLANG_LIF07_WINDOW_ASGI_SCOPE_INVALID')
            asgi.append({'seq': seq, 'monotonic_ns': timestamp,
                         'context': deepcopy(context), **p})
        elif event == 'SG_LIF07_WINDOW':
            keys = {'point', 'source_module', 'source_verified', 'operation', 'parent_operation',
                    'scope_identity_matched', 'asgi_request_hmac_sha256',
                    'asgi_invocation_hmac_sha256', 'native_owner_hmac_sha256',
                    'selection_complete', 'ranks', 'worker_connection_verified',
                    'output_delivery_verified', 'gpu_resource_release_verified', 'phase',
                    'requests', 'actual_worker_receive_started', 'actual_worker_receive_returned',
                    'gate_decision_performed', 'readiness_poll_is_not_admission'}
            if (set(p) != keys or p['point'] not in POINTS or p['source_module'] != POINTS[p['point']]
                    or type(p['source_verified']) is not bool or not _integer(p['operation'], 1)
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or type(p['scope_identity_matched']) is not bool
                    or any(p[key] is not None and not _hash(p[key]) for key in
                           ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
                            'native_owner_hmac_sha256'))
                    or type(p['selection_complete']) is not bool
                    or type(p['ranks']) is not dict or set(p['ranks']) != {'tp_rank', 'pp_rank', 'dp_rank', 'gpu_id'}
                    or any(v is not None and (type(v) is not int or not 0 <= v < 1024)
                           for v in p['ranks'].values())
                    or any(p[k] is not False for k in ('worker_connection_verified',
                           'output_delivery_verified', 'gpu_resource_release_verified',
                           'gate_decision_performed'))
                    or p['readiness_poll_is_not_admission'] is not True
                    or p['phase'] not in ('CALL', 'RETURN', 'RAISE')
                    or type(p['requests']) is not list or len(p['requests']) > 32
                    or any(type(item) is not dict or set(item) != {'native_request_hmac_sha256',
                           'state_before', 'state_after'}
                           or not _hash(item['native_request_hmac_sha256'])
                           or any(item[k] is not None and type(item[k]) is not bool
                                  for k in ('state_before', 'state_after')) for item in p['requests'])
                    or any(type(p[k]) is not bool for k in ('actual_worker_receive_started',
                           'actual_worker_receive_returned'))
                    or len({item['native_request_hmac_sha256'] for item in p['requests']})
                       != len(p['requests'])):
                raise ValueError('SGLANG_LIF07_WINDOW_ROW_INVALID')
            qualified = p['source_verified'] and p['source_module'] in ready
            if not qualified:
                gaps.add('window_source_unverified')
            if p['point'] == 'TokenizerManager._init_req_state':
                if (p['parent_operation'] is not None or not p['scope_identity_matched']
                        or p['asgi_request_hmac_sha256'] is None
                        or p['asgi_invocation_hmac_sha256'] is None):
                    gaps.add('assignment_scope_unverified')
                invocation = invocations.get(p['asgi_invocation_hmac_sha256'])
                if (invocation is None or invocation['closed']
                        or invocation['request'] != p['asgi_request_hmac_sha256']):
                    raise ValueError('SGLANG_LIF07_WINDOW_ASSIGNMENT_SCOPE_INVALID')
                operation = p['operation']
                if p['phase'] == 'CALL':
                    if operation in tokenizer_calls:
                        raise ValueError('SGLANG_LIF07_WINDOW_OPERATION_REUSED')
                    tokenizer_calls[operation] = {**p, 'seq': seq, 'started_ns': timestamp,
                                                  'qualified': qualified, 'closed': False}
                else:
                    call = tokenizer_calls.get(operation)
                    if (call is None or call['closed'] or call['phase'] != 'CALL'
                            or [r['native_request_hmac_sha256'] for r in call['requests']]
                               != [r['native_request_hmac_sha256'] for r in p['requests']]):
                        raise ValueError('SGLANG_LIF07_WINDOW_OPERATION_INVALID')
                    call['closed'] = True
                    if (p['phase'] == 'RETURN' and call['qualified'] and qualified
                            and p['selection_complete']):
                        for before, after in zip(call['requests'], p['requests'], strict=True):
                            if before['state_before'] is False and after['state_after'] is True:
                                assignments.append({
                                    'native_request_hmac_sha256': after['native_request_hmac_sha256'],
                                    'asgi_request_hmac_sha256': p['asgi_request_hmac_sha256'],
                                    'asgi_invocation_hmac_sha256': p['asgi_invocation_hmac_sha256'],
                                    'context': deepcopy(context),
                                    'call_seq': call['seq'], 'return_seq': seq,
                                    'started_ns': call['started_ns'], 'finished_ns': timestamp,
                                    'producer_authenticated': False})
            elif p['point'] == 'TpModelWorker.forward_batch_generation':
                if p['scope_identity_matched'] or p['asgi_request_hmac_sha256'] is not None:
                    raise ValueError('SGLANG_LIF07_WINDOW_WORKER_SCOPE_INVALID')
                operation = p['operation']
                if p['phase'] == 'CALL':
                    if operation in worker_calls:
                        raise ValueError('SGLANG_LIF07_WINDOW_OPERATION_REUSED')
                    frame = {**p, 'seq': seq, 'started_ns': timestamp, 'qualified': qualified,
                             'closed': False}
                    worker_calls[operation] = frame
                    if qualified and p['requests'] and p['selection_complete']:
                        worker_receives.append({
                            'worker_operation': operation, 'call_seq': seq,
                            'monotonic_ns': timestamp, 'ranks': dict(p['ranks']),
                            'context': deepcopy(context),
                            'native_request_hmac_sha256': [r['native_request_hmac_sha256'] for r in p['requests']],
                            'selection_complete': p['selection_complete'],
                            'producer_authenticated': False})
                else:
                    call = worker_calls.get(operation)
                    if (call is None or call['closed']
                            or [r['native_request_hmac_sha256'] for r in call['requests']]
                               != [r['native_request_hmac_sha256'] for r in p['requests']]):
                        raise ValueError('SGLANG_LIF07_WINDOW_OPERATION_INVALID')
                    call['closed'] = True
                    if p['phase'] == 'RETURN' and call['qualified'] and qualified:
                        worker_returns.append({'worker_operation': operation,
                            'call_seq': call['seq'], 'return_seq': seq,
                            'started_ns': call['started_ns'], 'finished_ns': timestamp,
                            'native_request_hmac_sha256': [r['native_request_hmac_sha256'] for r in p['requests']],
                            'producer_authenticated': False})
            else:
                if (p['scope_identity_matched'] or p['asgi_request_hmac_sha256'] is not None
                        or p['parent_operation'] is None):
                    raise ValueError('SGLANG_LIF07_WINDOW_RUNNER_SCOPE_INVALID')
                parent = worker_calls.get(p['parent_operation'])
                parent_qualified = bool(parent and not parent['closed'] and parent['qualified']
                                        and parent['started_ns'] <= timestamp
                                        and p['requests'] == parent['requests'])
                if not parent_qualified:
                    gaps.add('runner_parent_unverified')
                runner_calls.setdefault(p['operation'], []).append({
                    'runner_operation': p['operation'], 'worker_operation': p['parent_operation'],
                    'phase': p['phase'], 'monotonic_ns': timestamp, 'seq': seq,
                    'parent_encloses_call': parent_qualified,
                    'native_request_hmac_sha256': [r['native_request_hmac_sha256'] for r in p['requests']],
                    'producer_authenticated': False})
        elif event == 'END':
            if (set(p) != {'reason'} or p['reason'] not in
                    ('SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE')):
                raise ValueError('SGLANG_LIF07_WINDOW_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED':
                gaps.add('sealed_cutoff_unverified')
        else:
            raise ValueError('SGLANG_LIF07_WINDOW_EVENT_UNSUPPORTED')
    if context is None or not ended:
        raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_BINDING_INVALID')
    if any(not call['closed'] for call in (*tokenizer_calls.values(), *worker_calls.values())):
        gaps.add('window_call_end_unobserved')
    if not assignments:
        gaps.add('request_assignment_unobserved')
    if not worker_receives:
        gaps.add('actual_worker_receive_unobserved')
    if not any(row['parent_encloses_call'] for row in (row for rows in runner_calls.values() for row in rows)):
        gaps.add('worker_runner_assignment_unobserved')
    if not set(sources) <= ready:
        gaps.add('source_modules_incomplete')
    return [], {
        'schema': SCHEMA, 'context': context, 'clock_group': _clock(context),
        'recording_closed': ended,
        'asgi': asgi, 'assignments': assignments,
        'worker_receives': worker_receives, 'worker_returns': worker_returns,
        'runner_calls': runner_calls, 'gaps': sorted(gaps),
        'observed_assignment_count': len(assignments),
        'observed_worker_receive_count': len(worker_receives),
        'observed_runner_call_count': len(runner_calls),
        'producer_authenticated': False, 'physical_process_binding_verified': False,
        'runtime_qualified': False, 'gate_decision_verified': False,
        'whole_scope_complete': False,
    }


def parse_window_recordings(recordings, prepared):
    """Aggregate tokenizer and worker recordings on one boot/worker clock."""
    if type(recordings) is bytes:
        recordings = [recordings]
    if (type(recordings) not in (list, tuple) or not 1 <= len(recordings) <= 8
            or any(type(raw) is not bytes for raw in recordings)):
        raise ValueError('SGLANG_LIF07_WINDOW_RECORDING_BOUND')
    summaries = [parse_window_recording(raw, prepared)[1] for raw in recordings]
    contexts = [summary['context'] for summary in summaries]
    groups = {tuple(sorted(_clock(context).items())) for context in contexts}
    gaps = set().union(*(set(summary['gaps']) - {
        'actual_worker_receive_unobserved', 'request_assignment_unobserved',
        'worker_runner_assignment_unobserved'} for summary in summaries))
    if len(groups) != 1:
        gaps.add('mixed_boot_or_worker_clock')
    asgi = [{'recording': index, **row} for index, summary in enumerate(summaries)
            for row in summary['asgi']]
    assignments = [{'recording': index, **row} for index, summary in enumerate(summaries)
                   for row in summary['assignments']]
    worker_receives = [{'recording': index, **row} for index, summary in enumerate(summaries)
                       for row in summary['worker_receives']]
    worker_returns = [{'recording': index, **row} for index, summary in enumerate(summaries)
                      for row in summary['worker_returns']]
    runner = {}
    for index, summary in enumerate(summaries):
        for operation, rows in summary['runner_calls'].items():
            runner[(index, operation)] = [{'recording': index, **row} for row in rows]
    asgi_context = next((row['context'] for row in asgi if row['phase'] == 'APP_ENTER'), contexts[0])
    cross_process = any(_clock(row['context']) == _clock(asgi_context)
                        and (row['context']['pid'], row['context']['start_ticks'])
                        != (asgi_context['pid'], asgi_context['start_ticks'])
                        for row in worker_receives)
    if worker_receives and not cross_process:
        gaps.add('cross_process_worker_recording_not_joined')
    return [], {
        'schema': SCHEMA, 'context': asgi_context, 'clock_group': _clock(asgi_context),
        'recordings': [{'index': index, 'context': deepcopy(summary['context']),
                        'recording_closed': summary['recording_closed']}
                       for index, summary in enumerate(summaries)],
        'recording_closed': all(summary['recording_closed'] for summary in summaries),
        'asgi': asgi, 'assignments': assignments,
        'worker_receives': worker_receives, 'worker_returns': worker_returns,
        'runner_calls': runner, 'gaps': sorted(gaps),
        'observed_assignment_count': sum(summary['observed_assignment_count'] for summary in summaries),
        'observed_worker_receive_count': sum(summary['observed_worker_receive_count'] for summary in summaries),
        'observed_runner_call_count': sum(summary['observed_runner_call_count'] for summary in summaries),
        'cross_process_worker_receive_verified': cross_process,
        'producer_authenticated': False, 'physical_process_binding_verified': False,
        'runtime_qualified': False, 'gate_decision_verified': False,
        'whole_scope_complete': False,
    }


def _approved_input(approved, *, prepared, context, environment_sha256=None, target_sha256=None):
    if (type(approved) is not dict
            or set(approved) != {'schema', 'version', 'environment_sha256', 'target_sha256',
                                 'session', 'context', 'approved_by', 'approved_at',
                                 'valid_from_ns', 'valid_to_ns', 'windows', 'gate_decisions',
                                 'producer_authenticated'}
            or approved['schema'] != INPUT_SCHEMA
            or approved['version'] != prepared['version']
            or not _hash(approved['environment_sha256'])
            or environment_sha256 is not None and approved['environment_sha256'] != environment_sha256
            or approved['session'] != prepared['session']
            or not _hash(approved['target_sha256'])
            or target_sha256 is not None and approved['target_sha256'] != target_sha256
            or not _context(approved['context']) or _clock(approved['context']) != _clock(context)
            or type(approved['approved_by']) is not str or not 0 < len(approved['approved_by']) <= 256
            or type(approved['approved_at']) is not str or not 0 < len(approved['approved_at']) <= 64
            or not _integer(approved['valid_from_ns']) or not _integer(approved['valid_to_ns'])
            or approved['valid_from_ns'] > approved['valid_to_ns']
            or approved['producer_authenticated'] is not False):
        raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
    windows = approved['windows']
    if type(windows) is not dict or set(windows) != set(WINDOW_KEYS):
        raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
    prior = approved['valid_from_ns']
    for key in WINDOW_KEYS:
        window = windows[key]
        if (type(window) is not list or len(window) != 2
                or any(not _integer(value) for value in window)
                or not prior <= window[0] < window[1] <= approved['valid_to_ns']):
            raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
        prior = window[1]
    decisions = approved['gate_decisions']
    if type(decisions) is not list or not 1 <= len(decisions) <= 64:
        raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
    rows, seen = [], set()
    for row in decisions:
        if (type(row) is not dict
                or set(row) != {'asgi_request_hmac_sha256', 'window', 'decision', 'observed_ns',
                                'source_module', 'source_sha256', 'kind',
                                'native_request_hmac_sha256'}
                or not _hash(row['asgi_request_hmac_sha256']) or row['window'] not in WINDOW_KEYS
                or row['decision'] not in ('ALLOW', 'REJECT')
                or row['native_request_hmac_sha256'] is not None
                   and not _hash(row['native_request_hmac_sha256'])
                or not _integer(row['observed_ns'])
                or not windows[row['window']][0] <= row['observed_ns'] <= windows[row['window']][1]
                or type(row['source_module']) is not str or not row['source_module']
                or not _hash(row['source_sha256'])
                or row['kind'] not in ('http_gate', 'readiness_poll')
                or (row['asgi_request_hmac_sha256'], row['window'], row['kind']) in seen):
            raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
        seen.add((row['asgi_request_hmac_sha256'], row['window'], row['kind']))
        rows.append({**row, 'readiness_poll_is_not_admission': row['kind'] == 'readiness_poll'})
    if not any(row['kind'] == 'http_gate' for row in rows):
        raise ValueError('SGLANG_LIF07_WINDOW_INPUT_INVALID')
    return rows


def review_request_window(summary, prepared, approved, *, environment_sha256=None,
                          target_sha256=None):
    """Gate-decision/admission correspondence on the same boot/worker clock."""
    gaps = set(summary['gaps'])
    rows = _approved_input(approved, prepared=prepared, context=summary['context'],
                           environment_sha256=environment_sha256, target_sha256=target_sha256)
    gate = [row for row in rows if row['kind'] == 'http_gate']
    polls = [row for row in rows if row['kind'] == 'readiness_poll']
    asgi_entries = {row['asgi_request_hmac_sha256']: row for row in summary['asgi']
                    if row['phase'] == 'APP_ENTER' and row['asgi_request_hmac_sha256'] is not None}
    by_request = {}
    for assignment in summary['assignments']:
        by_request.setdefault(assignment['asgi_request_hmac_sha256'], []).append(assignment)
    worker_by_native = {}
    for receive in summary['worker_receives']:
        for native in receive['native_request_hmac_sha256']:
            worker_by_native.setdefault(native, []).append(receive)
    windows = approved['windows']
    steps, violations, missing = [], [], set(gaps)
    if environment_sha256 is None or target_sha256 is None:
        missing.add('environment_or_target_binding')
    same_clock = all(_clock(context) == _clock(approved['context'])
                     for context in [summary['context']]
                     + [row['context'] for row in summary.get('recordings', [])])
    if not same_clock:
        missing.add('same_boot_worker_clock_unverified')
    seen_requests = set()
    for decision in gate:
        request = decision['asgi_request_hmac_sha256']
        seen_requests.add(request)
        entry = asgi_entries.get(request)
        candidates = by_request.get(request, [])
        if decision['native_request_hmac_sha256'] is not None:
            assignments = [row for row in candidates
                           if row['native_request_hmac_sha256'] == decision['native_request_hmac_sha256']]
        else:
            assignments = candidates
        if entry is None:
            missing.add('gate_decision_without_asgi_entry')
            continue
        if len(assignments) != 1:
            missing.add('unique_native_assignment_unavailable')
            continue
        assignment, = assignments
        all_receives = worker_by_native.get(assignment['native_request_hmac_sha256'], [])
        receives = [row for row in all_receives
                    if _clock(row['context']) == _clock(summary['context'])]
        if len(receives) != len(all_receives):
            missing.add('worker_receive_clock_unverified')
        unique_receives = {row['worker_operation']: row for row in receives}
        receive = next(iter(unique_receives.values())) if len(unique_receives) == 1 else None
        window = decision['window']
        step = {
            'window': window,
            'asgi_request_hmac_sha256': request,
            'asgi_entry_ns': entry['monotonic_ns'],
            'gate_decision': decision['decision'],
            'gate_observed_ns': decision['observed_ns'],
            'gate_source_module': decision['source_module'],
            'gate_source_sha256': decision['source_sha256'],
            'native_request_hmac_sha256': assignment['native_request_hmac_sha256'],
            'assignment_observed': True,
            'actual_worker_receive_observed': receive is not None,
            'worker_operation': receive['worker_operation'] if receive else None,
            'worker_ranks': dict(receive['ranks']) if receive else None,
            'same_boot_and_worker_clock_verified': _clock(approved['context']) == _clock(summary['context']),
            'gate_decision_is_not_readiness_poll': True,
            'producer_authenticated': False,
        }
        steps.append(step)
        if receive is None:
            missing.add('actual_worker_receive_assignment_consumer')
        if window == 'before' and receive is not None:
            violations.append({'reason': 'request_reached_worker_before_ready_window',
                               'asgi_request_hmac_sha256': request,
                               'worker_operation': receive['worker_operation']})
        if window == 'after' and receive is not None:
            violations.append({'reason': 'request_reached_worker_after_approved_window',
                               'asgi_request_hmac_sha256': request,
                               'worker_operation': receive['worker_operation']})
        if window == 'during' and decision['decision'] != 'ALLOW':
            missing.add('approved_during_request_not_allowed')
    during_requests = {request for request, entry in asgi_entries.items()
                       if windows['during'][0] <= entry['monotonic_ns'] <= windows['during'][1]}
    if during_requests:
        bound = [step for step in steps if step['window'] == 'during'
                 and step['asgi_request_hmac_sha256'] in during_requests]
        if not bound:
            missing.add('approved_during_request_gate_input_missing')
        if any(not step['actual_worker_receive_observed'] for step in bound):
            missing.add('approved_during_request_worker_receive_unobserved')
    else:
        missing.add('approved_during_request_unobserved')
    if polls:
        missing.add('readiness_poll_is_not_admission')
    missing.update({'actual_engine_receive_and_rank0_assignment',
                    'gate_decision_effect_application_verified',
                    'service_gate_original_source_authentication'})
    during_steps = [step for step in steps if step['window'] == 'during']
    return {
        'schema': 'guard-sglang-lif07-request-window-review/1',
        'summary': summary, 'approved_input': approved,
        'request_window_steps': steps,
        'readiness_poll_rows': polls,
        'violations': violations,
        'missing': sorted(missing),
        'same_boot_and_worker_clock_verified': same_clock,
        'gate_decision_correspondence_observed': bool(during_steps) and not violations and all(
            step['actual_worker_receive_observed'] for step in during_steps),
        'gate_decision_source_authenticated': False,
        'readiness_poll_is_not_admission': True,
        'producer_authenticated': False, 'whole_scope_complete': False,
    }


def request_window_evidence_inputs(raw, prepared, approved, *, environment_ref=None,
                                   target_sha256=None, required_readiness_items=()):
    summary = parse_window_recordings(raw, prepared)[1]
    environment_sha256 = (sha256_hex(canonical_json(environment_ref))
                          if environment_ref is not None else None)
    review = review_request_window(summary, prepared, approved,
                                   environment_sha256=environment_sha256,
                                   target_sha256=target_sha256)
    items = [value for value in required_readiness_items if type(value) is str]
    return {
        'schema': 'guard-sglang-lif07-request-window-evidence/1',
        'review': review,
        'observations': {
            'activation_steps': {'value': review['request_window_steps'] or None,
                                 'collected': bool(review['request_window_steps'])},
            'activation_violations': {'value': review['violations'] or None,
                                      'collected': bool(review['violations'])},
            'activation_missing': {'value': review['missing'], 'collected': True},
            'activation_scope_complete': {'value': False, 'collected': True},
            'init_required_readiness_items': {'value': items, 'collected': True},
            'init_unverified_readiness_items': {'value': items, 'collected': True},
            'init_service_gate_verified': {'value': False, 'collected': True},
            'init_all_preparation_verified': {'value': False, 'collected': True},
            'init_scope_complete': {'value': False, 'collected': True},
        },
        'whole_scope_complete': False,
    }


__all__ = ['SCHEMA', 'INPUT_SCHEMA', 'WINDOW_KEYS', 'POINTS', 'FIELD_INPUTS',
           'parse_window_recording', 'parse_window_recordings', 'review_request_window',
           'request_window_evidence_inputs']

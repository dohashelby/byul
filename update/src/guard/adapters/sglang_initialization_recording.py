"""Closed startup metadata; preparation/admission causality is not inferred."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from . import sglang_initialization_sensor as sensor
from .sglang_initialization_preparation import validate_session
from .sglang_serving_sources import source_profile

_FIELDS = {'point', 'source_module', 'source_verified', 'operation', 'parent_operation', 'process_operation',
    'tp_rank', 'pp_rank', 'dp_rank', 'owner_hmac_sha256'}
_BOOL_STATE = {'tp_worker_present', 'model_worker_present', 'model_present', 'startup_weight_load_pending',
    'readiness_result', 'scheduler_declares_ready', 'actual_gpu_ready_verified', 'actual_service_admission_verified'}
_INPUT_HASHES = {'model_class_module_sha256', 'model_class_qualname_sha256',
                 'config_architectures_sha256', 'tokenizer_template_sha256'}
_FLAG_LIMITS = {'optimize': (0, 1, 2), 'isolated': (0, 1), 'ignore_environment': (0, 1),
                'no_site': (0, 1), 'no_user_site': (0, 1)}


def _integer(value, low=0):
    return type(value) is int and low <= value < 2**63


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _rank(value):
    return value is None or type(value) is int and 0 <= value <= 63


def sglang_reuse_b_resources(value):
    return value is None or (type(value) is dict and set(value) == {
        'rss_bytes','process_peak_rss_bytes','process_user_cpu_ns',
        'process_system_cpu_ns','peak_scope','gpu_memory_verified','cleanup_verified'}
        and all(value[k] is None or _integer(value[k]) for k in
            ('rss_bytes','process_peak_rss_bytes','process_user_cpu_ns','process_system_cpu_ns'))
        and value['peak_scope'] == 'process_lifetime' and value['gpu_memory_verified'] is False
        and value['cleanup_verified'] is False)


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def parse_recording(raw, prepared):
    validate_session(prepared)
    release = source_profile(prepared['version'])
    sources = {p.removesuffix('.py').replace('/', '.'): release['sources'][p]['sha256']
               for p in release['groups']['initialization']}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_INITIALIZATION_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_INITIALIZATION_RECORDING_BOUND')
    previous, stamp, ended, context = '0' * 64, -1, False, None
    ready, gaps, processes, calls, pairs, rows = set(), set(), {}, {}, [], []
    installations, rejected = {}, set()
    inputs = []
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < stamp or row['previous_sha256'] != previous
                or canonical(row) != line or type(row['event']) is not str or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_INITIALIZATION_RECORDING_ROW_INVALID')
        previous, stamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        event, p = row['event'], row['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'context', 'producer_authenticated'} or p['schema'] != sensor.SCHEMA
                    or p['profile'] != sensor.PROFILE or p['commit'] != release['source_commit']
                    or p['session'] != prepared['session'] or p['producer_authenticated'] is not False
                    or p['settings_sha256'] != prepared['assets']['initialization-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_initialization_sensor.py']['sha256']):
                raise ValueError('SGLANG_INITIALIZATION_RECORDING_BINDING_INVALID')
            context = p['context']
            if (type(context) is not dict or set(context) != {'pid', 'start_ticks', 'uid', 'boot_sha256',
                    'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
                    or any(not _integer(context[k], 0 if k == 'uid' else 1) for k in
                           ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
                    or any(not _hash(context[k]) for k in ('boot_sha256', 'time_offsets_sha256'))):
                raise ValueError('SGLANG_INITIALIZATION_CONTEXT_INVALID')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys, keys | {'inherited'})
                        or p['source_sha256'] != sources[module] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_INITIALIZATION_MODULE_INVALID')
            if verified: ready.add(module)
            else:
                ready.discard(module)
                rejected.add(module)
                gaps.add('source_module_unverified')
        elif event == 'SG_INIT_INSTALL':
            if (set(p) != {'module', 'installed'} or type(p['module']) is not str
                    or p['module'] not in sources or type(p['installed']) is not bool):
                raise ValueError('SGLANG_INITIALIZATION_INSTALL_INVALID')
            installations[p['module']] = p['installed']
            if not p['installed']: gaps.add('initialization_observer_installation_failed')
        elif event == 'SG_INIT_PROCESS':
            if (set(p) != {'point', 'source_module', 'source_verified', 'operation', 'gpu_id', 'tp_rank', 'pp_rank', 'dp_rank'}
                    or p['point'] != 'scheduler.run_scheduler_process' or p['source_module'] != sensor.SCHEDULER
                    or type(p['source_verified']) is not bool or not _integer(p['operation'], 1)
                    or any(not _rank(p[k]) for k in ('gpu_id', 'tp_rank', 'pp_rank', 'dp_rank'))
                    or p['operation'] in processes or p['operation'] in calls):
                raise ValueError('SGLANG_INITIALIZATION_PROCESS_INVALID')
            processes[p['operation']] = dict(p)
            if not p['source_verified'] or sensor.SCHEDULER not in ready or p['tp_rank'] is None or p['pp_rank'] is None:
                gaps.add('scheduler_rank_context_unverified')
        elif event == 'SG_INIT_CALL':
            module, point, state = p.get('source_module'), p.get('point'), p.get('state')
            supported = {cls + '.' + method for cls, methods in sensor.POINTS.get(module, {}).items() for method in methods} if type(module) is str else set()
            if module == sensor.ENGINE: supported.add('engine._wait_for_scheduler_ready')
            if (set(p) not in (_FIELDS | {'phase', 'state'}, _FIELDS | {'phase', 'state','host_resources'})
                    or not sglang_reuse_b_resources(p.get('host_resources'))
                    or type(point) is not str or point not in supported
                    or type(p['source_verified']) is not bool or not _integer(p['operation'], 1)
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or p['process_operation'] is not None and not _integer(p['process_operation'], 1)
                    or any(not _rank(p[k]) for k in ('tp_rank', 'pp_rank', 'dp_rank'))
                    or p['owner_hmac_sha256'] is not None and not _hash(p['owner_hmac_sha256'])
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or type(state) is not dict or set(state) != _BOOL_STATE | {'scheduler_ready_count'}
                    or any(state[k] is not None and type(state[k]) is not bool for k in _BOOL_STATE)
                    or state['scheduler_ready_count'] is not None and not (type(state['scheduler_ready_count']) is int and 1 <= state['scheduler_ready_count'] <= 64)
                    or state['actual_gpu_ready_verified'] is not False or state['actual_service_admission_verified'] is not False):
                raise ValueError('SGLANG_INITIALIZATION_CALL_INVALID')
            returns = {'readiness_result': 'TokenizerManager.is_ready',
                'scheduler_ready_count': 'engine._wait_for_scheduler_ready', 'scheduler_declares_ready': 'Scheduler.get_init_info'}
            if any(state[key] is not None and (p['phase'] != 'RETURN' or point != expected) for key, expected in returns.items()):
                raise ValueError('SGLANG_INITIALIZATION_RESULT_POINT_INVALID')
            process = processes.get(p['process_operation'])
            if (p['process_operation'] is not None and (process is None
                    or any(p[k] != process[k] for k in ('tp_rank', 'pp_rank', 'dp_rank')))
                    or p['process_operation'] is None and any(p[k] is not None for k in ('tp_rank', 'pp_rank', 'dp_rank'))):
                raise ValueError('SGLANG_INITIALIZATION_CALL_RANK_INVALID')
            qualified = p['source_verified'] and module in ready
            if not qualified: gaps.add('initialization_call_source_unverified')
            if module in {sensor.SCHEDULER, 'sglang.srt.model_executor.model_runner'} and process is None:
                gaps.add('initialization_worker_rank_unobserved')
            if module in sensor.POINTS and p['owner_hmac_sha256'] is None:
                gaps.add('initialization_owner_unobserved')
            identity = {k: p[k] for k in _FIELDS}
            operation = p['operation']
            if p['phase'] == 'CALL':
                parent = calls.get(p['parent_operation'])
                if (operation in calls or operation in processes
                        or p['parent_operation'] is not None and (parent is None or parent['closed']
                            or parent['identity']['process_operation'] != p['process_operation'])
                        or any(state[k] is not None for k in ('readiness_result', 'scheduler_ready_count', 'scheduler_declares_ready'))):
                    raise ValueError('SGLANG_INITIALIZATION_CALL_ENTRY_INVALID')
                calls[operation] = {'identity': identity, 'state': state, 'seq': seq, 'started_ns': stamp,
                                    'host_resources':p.get('host_resources'),
                                    'closed': False, 'qualified': qualified}
            else:
                call = calls.get(operation)
                if (call is None or call['closed'] or call['identity'] != identity
                        or any(not child['closed'] and child['identity']['parent_operation'] == operation for child in calls.values())
                        or p['phase'] == 'RAISE' and any(state[k] is not None for k in ('readiness_result', 'scheduler_ready_count', 'scheduler_declares_ready'))):
                    raise ValueError('SGLANG_INITIALIZATION_CALL_EXIT_INVALID')
                call['closed'] = True
                pairs.append({**identity, 'phase': p['phase'], 'call_seq': call['seq'], 'return_seq': seq,
                    'started_ns': call['started_ns'], 'finished_ns': stamp, 'state_before': call['state'],
                    'state_after': state, 'source_pair_verified': call['qualified'] and qualified,
                    'host_resources_before':call['host_resources'], 'host_resources_after':p.get('host_resources')})
                if p['phase'] != 'RETURN': gaps.add('initialization_call_raised')
        elif event == 'SG_INIT_INPUTS':
            expected = {'point', 'source_module', 'source_verified', 'operation', 'python_flags',
                        'config_trust_remote_code', *_INPUT_HASHES}
            flags = p.get('python_flags')
            call = calls.get(p.get('operation')) if _integer(p.get('operation'), 1) else None
            if (set(p) != expected or call is None or not call['closed']
                    or not pairs or pairs[-1]['operation'] != p['operation'] or pairs[-1]['phase'] != 'RETURN'
                    or type(p['point']) is not str or type(p['source_module']) is not str
                    or type(p['source_verified']) is not bool
                    or p['point'] not in {'ModelRunner.load_model', 'TokenizerManager.is_ready'}
                    or any(call['identity'][key] != p[key] for key in ('point', 'source_module', 'source_verified'))
                    or type(flags) is not dict or set(flags) != {*_FLAG_LIMITS, 'safe_path'}
                    or type(flags['safe_path']) is not bool
                    or any(type(flags[k]) is not int or flags[k] not in allowed for k, allowed in _FLAG_LIMITS.items())
                    or any(p[key] is not None and not _hash(p[key]) for key in _INPUT_HASHES)
                    or p['config_trust_remote_code'] is not None and type(p['config_trust_remote_code']) is not bool
                    or any(row['operation'] == p['operation'] for row in inputs)):
                raise ValueError('SGLANG_INITIALIZATION_INPUTS_INVALID')
            inputs.append({**p, 'source_pair_verified': pairs[-1]['source_pair_verified'],
                'event_ns': stamp, 'call_return_seq': pairs[-1]['return_seq'],
                'config_file_consumption_verified': False, 'template_rendering_verified': False,
                'dynamic_import_enforcement_verified': False})
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_INITIALIZATION_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else:
            raise ValueError('SGLANG_INITIALIZATION_EVENT_UNSUPPORTED')
        rows.append(row)
    if not ended: gaps.add('recording_end_unobserved')
    if any(not call['closed'] for call in calls.values()): gaps.add('initialization_call_end_unobserved')
    if not pairs: gaps.add('initialization_call_pair_unobserved')
    return rows, {'schema': 'guard-sglang-initialization-candidate-summary/1', 'context': context,
        'recording_closed': ended, 'process_contexts': list(processes.values()), 'calls': pairs,
        'source_modules_observed': sorted(ready), 'gaps': sorted(gaps),
        'observer_installations': dict(sorted(installations.items())),
        'source_modules_rejected': sorted(rejected),
        'live_input_metadata': inputs,
        'physical_process_binding_verified': False, 'producer_authenticated': False, 'runtime_qualified': False,
        'actual_gpu_ready_verified': False, 'actual_service_admission_verified': False, 'whole_check_complete': False}

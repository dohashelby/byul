"""Closed startup metadata; preparation/admission causality is not inferred."""
import hashlib
import json
import math
import re

from guard.runtime.bounded import strict_json
from . import initialization_sensor as sensor
from .initialization import validate_initialization_receipt as validate_session
from .initialization import source_profile
from . import initialization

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
    cause_mode=prepared['schema']==initialization.CAUSE_SCHEMA
    release = initialization.cause_source_profile(prepared['version']) if cause_mode else source_profile(prepared['version'])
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
    cause_open,cause_pairs,process_ends={},{},{}
    memory_setup,memory_open,memory_pairs,memory_summaries,memory_gaps=None,{},[],[],set()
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
                    'sensor_sha256', 'context', 'producer_authenticated'}
                    or p['profile'] != prepared['profile'] or p['commit'] != release['source_commit']
                    or p['session'] != prepared['session'] or p['producer_authenticated'] is not False
                    or p['settings_sha256'] != prepared['assets']['initialization-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets'][initialization.active_sensor_asset(prepared)]['sha256']
                    or p['schema'] != ('guard-sglang-startup-cause-events/1' if cause_mode else sensor.SCHEMA)):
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
                    or p['operation'] in processes or p['operation'] in calls or p['operation'] in memory_open or p['operation'] in cause_open):
                raise ValueError('SGLANG_INITIALIZATION_PROCESS_INVALID')
            processes[p['operation']] = dict(p)
            if not p['source_verified'] or sensor.SCHEDULER not in ready or p['tp_rank'] is None or p['pp_rank'] is None:
                gaps.add('scheduler_rank_context_unverified')
        elif event == 'SG_INIT_CALL':
            module, point, state = p.get('source_module'), p.get('point'), p.get('state')
            supported = {cls + '.' + method for cls, methods in sensor.POINTS.get(module, {}).items() for method in methods} if type(module) is str else set()
            if module == sensor.ENGINE: supported.add('engine._wait_for_scheduler_ready')
            if (set(p) not in (_FIELDS | {'phase', 'state'}, _FIELDS | {'phase', 'state','host_resources'},
                    _FIELDS | {'phase', 'state','host_resources','exception_object_hmac_sha256'})
                    or not sglang_reuse_b_resources(p.get('host_resources'))
                    or type(point) is not str or point not in supported
                    or type(p['source_verified']) is not bool or not _integer(p['operation'], 1)
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or p['process_operation'] is not None and not _integer(p['process_operation'], 1)
                    or any(not _rank(p[k]) for k in ('tp_rank', 'pp_rank', 'dp_rank'))
                    or p['owner_hmac_sha256'] is not None and not _hash(p['owner_hmac_sha256'])
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or 'exception_object_hmac_sha256' in p and (p['phase']!='RAISE' or not _hash(p['exception_object_hmac_sha256']))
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
                if (operation in calls or operation in processes or operation in memory_open or operation in cause_open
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
                    **({'exception_object_hmac_sha256':p['exception_object_hmac_sha256']}
                        if 'exception_object_hmac_sha256' in p else {}),
                    'started_ns': call['started_ns'], 'finished_ns': stamp, 'state_before': call['state'],
                    'state_after': state, 'source_pair_verified': call['qualified'] and qualified,
                    'host_resources_before':call['host_resources'], 'host_resources_after':p.get('host_resources')})
                if p['phase'] != 'RETURN': gaps.add('initialization_call_raised')
        elif event == 'SG_INIT_CAUSE':
            identity_fields={'point','source_module','source_verified','source_sha256','operation','process_operation',
                'thread_id','cause_key_sha256','caller_source_verified','exception_present','exception_object_hmac_sha256'}
            if (not cause_mode or set(p)!=identity_fields|{'phase','formatter_result_available','formatter_result_bytes','formatted_message_hmac_sha256'}
                    or p['point']!='utils.get_exception_traceback' or p['source_module']!='sglang.utils'
                    or p['source_sha256']!=sources['sglang.utils'] or p['source_verified'] is not True or p['caller_source_verified'] is not True
                    or p['cause_key_sha256']!=prepared['private_files']['startup-cause-key.json']['sha256']
                    or any(not _integer(p[k],1) for k in ('operation','process_operation','thread_id'))
                    or type(p['exception_present']) is not bool
                    or (not _hash(p['exception_object_hmac_sha256']) if p['exception_present'] else p['exception_object_hmac_sha256'] is not None)
                    or type(p['phase']) is not str or p['phase'] not in ('CALL','RETURN','RAISE')
                    or type(p['formatter_result_available']) is not bool
                    or p['formatter_result_available'] and (p['phase']!='RETURN' or not _integer(p['formatter_result_bytes'],1)
                        or p['formatter_result_bytes']>65536 or not _hash(p['formatted_message_hmac_sha256']))
                    or not p['formatter_result_available'] and (p['formatter_result_bytes'] is not None or p['formatted_message_hmac_sha256'] is not None)
                    or p['process_operation'] not in processes or p['process_operation'] in process_ends):
                raise ValueError('SGLANG_STARTUP_CAUSE_EVENT_INVALID')
            identity={key:p[key] for key in identity_fields};operation=p['operation']
            qualified=('sglang.utils' in ready and sensor.SCHEDULER in ready
                and processes[p['process_operation']]['source_verified'] is True)
            if p['phase']=='CALL':
                if operation in cause_open or operation in calls or operation in processes or operation in memory_open:
                    raise ValueError('SGLANG_STARTUP_CAUSE_ENTRY_INVALID')
                cause_open[operation]={'identity':identity,'seq':seq,'started_ns':stamp,'closed':False,'qualified':qualified}
            else:
                start=cause_open.get(operation)
                if start is None or start['closed'] or start['identity']!=identity:
                    raise ValueError('SGLANG_STARTUP_CAUSE_PAIR_INVALID')
                start['closed']=True
                cause_pairs[operation]={**p,'call_seq':start['seq'],'return_seq':seq,'started_ns':start['started_ns'],
                    'finished_ns':stamp,'source_pair_verified':start['qualified'] and qualified}
                if not p['formatter_result_available']:gaps.add('startup_cause_formatter_result_unobserved')
                if not p['exception_present']:gaps.add('startup_cause_handled_exception_unobserved')
                if not qualified:gaps.add('startup_cause_source_unverified')
        elif event=='SG_INIT_PROCESS_END':
            process=processes.get(p.get('process_operation')) if _integer(p.get('process_operation'),1) else None
            if (not cause_mode or set(p)!={'process_operation','source_module','source_verified','phase','cause_calls','detail_calls',
                    'omitted_calls','cause_operations','counter_saturated','normal_exit_verified','process_termination_verified','cleanup_verified'}
                    or process is None or p['process_operation'] in process_ends or p['source_module']!=sensor.SCHEDULER
                    or type(p['source_verified']) is not bool or p['source_verified']!=process['source_verified']
                    or type(p['phase']) is not str or p['phase'] not in ('RETURN','RAISE')
                    or any(not _integer(p[k]) for k in ('cause_calls','detail_calls','omitted_calls'))
                    or p['cause_calls']>2**62-1 or p['detail_calls']!=min(16,p['cause_calls'])
                    or p['cause_calls']!=p['detail_calls']+p['omitted_calls'] or type(p['cause_operations']) is not list
                    or len(p['cause_operations'])!=p['detail_calls'] or any(not _integer(v,1) for v in p['cause_operations'])
                    or len(set(p['cause_operations']))!=len(p['cause_operations'])
                    or set(p['cause_operations'])!={op for op,row in cause_open.items() if row['identity']['process_operation']==p['process_operation']}
                    or any(op not in cause_pairs for op in p['cause_operations'])
                    or type(p['counter_saturated']) is not bool or p['counter_saturated']!=(p['cause_calls']==2**62-1)
                    or any(p[k] is not False for k in ('normal_exit_verified','process_termination_verified','cleanup_verified'))):
                raise ValueError('SGLANG_STARTUP_PROCESS_END_INVALID')
            process_ends[p['process_operation']]={**p,'event_ns':stamp,'source_pair_verified':p['source_verified'] and sensor.SCHEDULER in ready}
            if p['omitted_calls']:gaps.add('startup_cause_detail_omitted')
            if p['counter_saturated']:gaps.add('startup_cause_counter_saturated')
        elif event == 'SG_INIT_MEMORY_SETUP':
            if (memory_setup is not None or set(p)!={'source_module','source_sha256','code_sha256','installed','reason'}
                    or p['source_module']!=sensor.MEMORY_MODULE
                    or p['source_sha256']!=sensor._MEMORY_SOURCE_SHA256.get(release['source_commit'])
                    or type(p['installed']) is not bool
                    or p['installed'] and (not _hash(p['code_sha256']) or p['reason']!='source_and_function_code_verified')
                    or not p['installed'] and (p['code_sha256'] is not None or p['reason']!='source_or_code_unverified')):
                raise ValueError('SGLANG_INITIALIZATION_MEMORY_SETUP_INVALID')
            memory_setup=dict(p)
            if not p['installed']:memory_gaps.add('initialization_memory_alias_unverified')
        elif event == 'SG_INIT_MEMORY':
            fields={'source_module','source_sha256','code_sha256','load_operation','operation','device','gpu_id',
                'distributed','empty_cache_requested','unit','measurement_scope','gpu_completion_verified',
                'stage_peak_verified','native_dependency_verified','phase','value'}
            if (set(p)!=fields or memory_setup is None or memory_setup['installed'] is not True
                    or any(p[k]!=memory_setup[k] for k in ('source_module','source_sha256','code_sha256'))
                    or any(not _integer(p[k],1) for k in ('load_operation','operation'))
                    or p['device'] is not None and (type(p['device']) is not str or p['device'] not in ('cuda','cpu','xpu','hpu','npu','musa','mps'))
                    or not _rank(p['gpu_id']) or any(p[k] is not None and type(p[k]) is not bool for k in ('distributed','empty_cache_requested'))
                    or p['unit']!='GiB' or p['measurement_scope']!='available_memory_helper_return'
                    or any(p[k] is not False for k in ('gpu_completion_verified','stage_peak_verified','native_dependency_verified'))
                    or type(p['phase']) is not str or p['phase'] not in ('CALL','RETURN','RAISE')
                    or p['value'] is not None and (p['phase']!='RETURN' or type(p['value']) not in (int,float)
                        or not 0<=p['value']<2**40 or not math.isfinite(p['value']))):
                raise ValueError('SGLANG_INITIALIZATION_MEMORY_INVALID')
            load=calls.get(p['load_operation'])
            if load is None or load['closed'] or load['identity']['point']!='ModelRunner.load_model':
                raise ValueError('SGLANG_INITIALIZATION_MEMORY_LOAD_INVALID')
            identity={k:v for k,v in p.items() if k not in ('phase','value')}; op=p['operation']
            if p['phase']=='CALL':
                if op in memory_open or op in calls or op in processes or op in cause_open or p['value'] is not None:
                    raise ValueError('SGLANG_INITIALIZATION_MEMORY_CALL_INVALID')
                memory_open[op]={'identity':identity,'seq':seq,'started_ns':stamp,'closed':False}
            else:
                start=memory_open.get(op)
                if start is None or start['closed'] or start['identity']!=identity:
                    raise ValueError('SGLANG_INITIALIZATION_MEMORY_PAIR_INVALID')
                start['closed']=True
                memory_pairs.append({**p,'call_seq':start['seq'],'return_seq':seq,'started_ns':start['started_ns'],
                    'finished_ns':stamp,'source_pair_verified':load['qualified']})
                if p['phase']=='RAISE':memory_gaps.add('initialization_memory_query_raised')
                elif p['value'] is None:memory_gaps.add('initialization_memory_value_unobserved')
        elif event == 'SG_INIT_MEMORY_SUMMARY':
            if (set(p)!={'load_operation','calls','detail_calls','omitted_calls','counter_saturated'}
                    or not _integer(p['load_operation'],1) or any(not _integer(p[k]) for k in ('calls','detail_calls','omitted_calls'))
                    or type(p['counter_saturated']) is not bool or p['calls']>2**62-1
                    or p['counter_saturated']!=(p['calls']==2**62-1)
                    or p['detail_calls']!=min(p['calls'],16)
                    or p['calls']!=p['detail_calls']+p['omitted_calls']
                    or any(s['load_operation']==p['load_operation'] for s in memory_summaries)):
                raise ValueError('SGLANG_INITIALIZATION_MEMORY_SUMMARY_INVALID')
            load=calls.get(p['load_operation'])
            selected=[v for v in memory_open.values() if v['identity']['load_operation']==p['load_operation']]
            if (load is None or not load['closed'] or load['identity']['point']!='ModelRunner.load_model'
                    or len(selected)!=p['detail_calls'] or any(not v['closed'] for v in selected)):
                raise ValueError('SGLANG_INITIALIZATION_MEMORY_SUMMARY_PAIR_INVALID')
            memory_summaries.append(dict(p))
            if p['omitted_calls']:memory_gaps.add('initialization_memory_query_detail_omitted')
            if p['counter_saturated']:memory_gaps.add('initialization_memory_counter_saturated')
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
    if any(not entry['closed'] for entry in cause_open.values()):gaps.add('startup_cause_formatter_end_unobserved')
    if any(not row['closed'] for row in memory_open.values()):memory_gaps.add('initialization_memory_query_end_unobserved')
    if any(not any(s['load_operation']==p['load_operation'] for s in memory_summaries) for p in memory_pairs):
        memory_gaps.add('initialization_memory_summary_unobserved')
    return rows, {'schema': 'guard-sglang-initialization-candidate-summary/1', 'context': context,
        'recording_closed': ended, 'process_contexts': list(processes.values()), 'calls': pairs,
        'source_modules_observed': sorted(ready), 'gaps': sorted(gaps),
        'observer_installations': dict(sorted(installations.items())),
        'source_modules_rejected': sorted(rejected),
        'live_input_metadata': inputs,
        **({'startup_cause_calls':list(cause_pairs.values()),'startup_process_ends':list(process_ends.values())} if cause_mode else {}),
        **({'memory_query_observations':{'setup':memory_setup,'calls':memory_pairs,'summaries':memory_summaries,
            'gaps':sorted(memory_gaps),'gpu_completion_verified':False,'stage_peak_verified':False}}
            if memory_setup is not None or memory_pairs or memory_summaries else {}),
        'physical_process_binding_verified': False, 'producer_authenticated': False, 'runtime_qualified': False,
        'actual_gpu_ready_verified': False, 'actual_service_admission_verified': False, 'whole_check_complete': False}

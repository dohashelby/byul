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


def sglang_reuse_b_backend(value, *, methods=('stop','__exit__','export_chrome_trace','_disable_profiler'), owner_counts=False):
    if value is None: return True
    flags = {'dependency_source_verified','gpu_completion_verified','trace_finalization_verified',
             'device_allocator_release_verified'}
    ordered=type(value) is dict and bool({'dispatch_order','dispatch_order_bound_reached'} & value.keys())
    if (type(value) is not dict or set(value) != flags | {'profile_hook_installed','profile_hook_restored',
            'dispatches','unfinished_python_entries','unfinished_native_entries'} | (
                {'per_owner_dispatches','owner_observation_bound_reached'} if owner_counts else set()) | (
                {'dispatch_order','dispatch_order_bound_reached'} if ordered else set())
            or any(value[k] is not False for k in flags)
            or any(type(value[k]) is not bool for k in ('profile_hook_installed','profile_hook_restored'))
            or any(not _integer(value[k]) for k in ('unfinished_python_entries','unfinished_native_entries'))
            or type(value['dispatches']) is not dict
            or set(value['dispatches']) != set(methods)):
        return False
    maps=[value['dispatches']]
    if owner_counts:
        owners=value['per_owner_dispatches']
        if (type(value['owner_observation_bound_reached']) is not bool or type(owners) is not dict
                or len(owners)>16 or any(not _hash(key) for key in owners)):return False
        maps.extend(owners.values())
    for mapping in maps:
        if type(mapping) is not dict or set(mapping)!=set(methods):return False
        for counts in mapping.values():
            if (type(counts) is not dict or set(counts) != {'python_entries','python_exits','native_c_entries',
                    'native_c_returns','native_c_errors'} or any(not _integer(n) for n in counts.values())
                    or counts['python_exits'] > counts['python_entries']
                    or counts['native_c_returns'] + counts['native_c_errors'] > counts['native_c_entries']):
                return False
    if ordered and not sglang_reuse_b_dispatch_order(value):return False
    return True


def sglang_reuse_b_dispatch_order(value):
    """Validate a bounded prefix against the original aggregate counters."""
    rows,limited=value['dispatch_order'],value['dispatch_order_bound_reached']
    if type(rows) is not list or len(rows)>32 or type(limited) is not bool or limited and len(rows)!=32:return False
    if rows and not value['profile_hook_installed']:return False
    keys={'python_entry':'python_entries','python_exit':'python_exits','native_c_entry':'native_c_entries',
          'native_c_return':'native_c_returns','native_c_error':'native_c_errors'}
    counts={method:{key:0 for key in keys.values()} for method in value['dispatches']}
    opened={};last_id=0
    for row in rows:
        if (type(row) is not dict or set(row)!={'dispatch_id','method','event','owner_hmac_sha256'}
                or not _integer(row['dispatch_id'],1) or type(row['method']) is not str or row['method'] not in counts
                or type(row['event']) is not str or row['event'] not in keys
                or row['owner_hmac_sha256'] is not None and not _hash(row['owner_hmac_sha256'])):return False
        serial,method,event,owner=(row[k] for k in ('dispatch_id','method','event','owner_hmac_sha256'))
        family='python' if event.startswith('python_') else 'native'
        if event.endswith('_entry'):
            if serial!=last_id+1:return False
            last_id=serial;opened[serial]=(method,family,owner)
        elif opened.pop(serial,None)!=(method,family,owner):return False
        counts[method][keys[event]]+=1
    if any((count>value['dispatches'][method][key] if limited else count!=value['dispatches'][method][key])
            for method,items in counts.items() for key,count in items.items()):return False
    if not limited and any(sum(family==wanted for _,family,_ in opened.values())!=value[key]
            for wanted,key in (('python','unfinished_python_entries'),('native','unfinished_native_entries'))):return False
    return True


def sglang_reuse_b_profiler_backend(value):
    methods=('stop','__exit__','export_chrome_trace','_disable_profiler')
    if type(value) is dict and type(value.get('dispatches')) is dict and 'manual_stop' in value['dispatches']:
        methods+=('manual_stop',)
    return sglang_reuse_b_backend(value,methods=methods)


def sglang_reuse_b_subjects(value):
    if value is None:return True
    if type(value) is not list or len(value)>4:return False
    roles=set()
    for row in value:
        if (type(row) is not dict or set(row)!={'role','owner_hmac_sha256'} or type(row['role']) is not str
                or row['role'] not in {'torch_profiler','nested_profiler','delegated_manager','native_disable_function'}
                or row['role'] in roles or not _hash(row['owner_hmac_sha256'])):return False
        roles.add(row['role'])
    return True


def sglang_reuse_b_dispatch_correspondence(backend,owner,method):
    """Original receiver dispatch only. Python exit does not imply success."""
    ordered=type(backend) is dict and 'dispatch_order' in backend
    rows=backend['dispatch_order'] if ordered else []
    selected=[r for r in rows if r['owner_hmac_sha256']==owner and owner is not None and r['method']==method]
    completed={r['dispatch_id'] for r in selected if r['event'] in {'python_exit','native_c_return','native_c_error'}}
    return {'owner_hmac_sha256':owner,'method':method,'dispatch_order_available':ordered,
        'events':selected,'dispatch_order_bound_reached':backend['dispatch_order_bound_reached'] if ordered else False,
        'original_python_dispatch_entered':any(r['event']=='python_entry' for r in selected),
        'original_python_dispatch_exited':any(r['event']=='python_exit' for r in selected),
        'original_c_dispatch_returned':any(r['event']=='native_c_return' for r in selected),
        'original_c_dispatch_raised':any(r['event']=='native_c_error' for r in selected),
        'observed_dispatches_without_exit':sum(r['event'].endswith('_entry') and r['dispatch_id'] not in completed for r in selected),
        'thread_hook_scope_complete':bool(ordered and backend['profile_hook_installed'] and backend['profile_hook_restored']
            and not backend['dispatch_order_bound_reached'] and not backend['unfinished_python_entries']
            and not backend['unfinished_native_entries']),
        'dependency_source_verified':False,'gpu_completion_verified':False,'trace_finalization_verified':False}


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
            if (not _FIELDS<=set(p) or set(p)-_FIELDS-{'owner_hmac_sha256','backend_dispatch','backend_subjects'}
                    or 'owner_hmac_sha256' in p and p['owner_hmac_sha256'] is not None and not _hash(p['owner_hmac_sha256'])
                    or not sglang_reuse_b_profiler_backend(p.get('backend_dispatch'))
                    or not sglang_reuse_b_subjects(p.get('backend_subjects'))
                    or p.get('backend_subjects') is not None and (p.get('backend_dispatch') is None
                        or point!='SchedulerProfilerManager._stop_profile' or p.get('phase')=='CALL')
                    or p.get('backend_dispatch') is not None and (point != 'SchedulerProfilerManager._stop_profile'
                        or p.get('phase') == 'CALL')
                    or type(point) is not str or point not in points or type(p['source_verified']) is not bool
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
                        or before['payload'].get('owner_hmac_sha256') != p.get('owner_hmac_sha256')
                        or p['phase'] == 'RAISE' and state['result_success'] is not None):
                    raise ValueError('SGLANG_PROFILER_RECORDING_CALL_INVALID')
                pairs.append({'point': point, 'source_module': module, 'source_verified': p['source_verified'],
                    'operation': p['operation'], 'parent_operation': p['parent_operation'], 'phase': p['phase'],
                    'owner_hmac_sha256': p.get('owner_hmac_sha256'),
                    'backend_dispatch': p.get('backend_dispatch'),
                    'backend_subjects': p.get('backend_subjects'),
                    'started_ns': before['monotonic_ns'], 'finished_ns': stamp,
                    'state_before': before['payload']['state'], 'state_after': state})
                backend=p.get('backend_dispatch')
                if backend is not None and 'dispatch_order' in backend:
                    if not backend['profile_hook_installed']:gaps.add('profiler_backend_hook_unavailable')
                    if not backend['profile_hook_restored']:gaps.add('profiler_backend_hook_replaced')
                    if backend['dispatch_order_bound_reached']:gaps.add('profiler_backend_dispatch_order_bound_reached')
                    if p['source_verified'] and not any(row['event'].endswith('_entry') and row['method'] in {'stop','__exit__','_disable_profiler','manual_stop'}
                            for row in backend['dispatch_order']):gaps.add('profiler_backend_stop_dispatch_unobserved')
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


def sglang_reuse_b_profiler_sequences(recordings):
    """Show same-process manager calls; API causality and GPU cessation stay open."""
    owners = []
    for record in recordings:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        grouped = {}
        for call in summary['calls']:
            owner = call.get('owner_hmac_sha256')
            if not owner or not call['source_verified'] or call['phase'] != 'RETURN':
                continue
            if not call['point'].startswith('SchedulerProfilerManager.'):
                continue
            grouped.setdefault(owner, []).append(call)
        for owner, calls in sorted(grouped.items()):
            ordered = sorted(calls, key=lambda c: (c['started_ns'], c['operation']))
            stops = [c for c in ordered if c['point'].endswith('._stop_profile')]
            owners.append({'context': summary['context'], 'recording_sha256': record['sha256'],
                'owner_hmac_sha256': owner, 'owner_identity_scope': 'process_local_object_id_hmac',
                'calls': [{'point': c['point'], 'operation': c['operation'],
                    'started_ns': c['started_ns'], 'finished_ns': c['finished_ns'],
                    'state_after': c['state_after'], 'backend_dispatch': c.get('backend_dispatch'),
                    'backend_subjects': c.get('backend_subjects')} for c in ordered],
                'stop_followups': [{'stop_operation': stop['operation'],
                    'backend_receiver_dispatches':[{**sglang_reuse_b_dispatch_correspondence(
                        stop.get('backend_dispatch'),subject['owner_hmac_sha256'],method),'role':subject['role']}
                        for subject in (stop.get('backend_subjects') or []) for method in {
                            'torch_profiler':('stop','export_chrome_trace'),'nested_profiler':('stop','__exit__'),
                            'delegated_manager':('manual_stop',),'native_disable_function':('_disable_profiler',)}[subject['role']]],
                    'profile_in_progress_after_return': stop['state_after']['profile_in_progress'],
                    'later_start_operations': [c['operation'] for c in ordered
                        if c['point'].endswith('._start_profile') and stop['finished_ns'] <= c['started_ns']],
                    'later_profile_operations': [c['operation'] for c in ordered
                        if c['point'].endswith('._profile') and stop['finished_ns'] <= c['started_ns']]}
                    for stop in stops],
                'actual_collection_ended_verified': False, 'gpu_resource_release_verified': False,
                'api_to_worker_causality_verified': False, 'object_lifetime_verified': False})
    return owners

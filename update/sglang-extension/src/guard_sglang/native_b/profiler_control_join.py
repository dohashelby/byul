"""Join approved profiler controls with backend/export/resource originals.

A normal HTTP 200, a Python return or a native C return is never a backend
stop, an exact trace-export close or a device-resource release.  Those facts
need separately produced originals.  This module only checks correspondence
between already-produced originals; it never calls a control endpoint,
imports the engine or treats a return value as a physical effect.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex

from . import profiler, profiler_control

CONTROL_SCHEMA = 'guard-sglang-profiler-control-originals/1'
FAILURE_SCHEMA = 'guard-sglang-profiler-stop-failure-original/1'
RECOVERY_SCHEMA = 'guard-sglang-profiler-recovery-original/1'
BACKEND_SCHEMA = 'guard-sglang-profiler-backend-end-original/1'
EXPORT_SCHEMA = 'guard-sglang-profiler-export-close-original/1'
RESOURCE_SCHEMA = 'guard-sglang-profiler-resource-release-original/1'
JOIN_SCHEMA = 'guard-sglang-profiler-control-join/1'

CONTEXT_KEYS = {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace',
                'time_namespace', 'time_offsets_sha256'}
CLOCK_KEYS = {'monotonic_ns', 'wall_ns'}
SUBSTITUTED_SOURCES = frozenset({'api_response', 'http_response', 'python_return',
                                 'native_c_return', 'manager_return', 'state_flag'})
BACKEND_SOURCES = frozenset({'external-process-probe', 'backend-manager-signal',
                             'external-container-state'})
EXPORT_SOURCES = frozenset({'external-file-probe', 'trace-exporter-close'})
RESOURCE_SOURCES = frozenset({'external-device-probe', 'external-allocator-probe'})
FAILURE_KINDS = frozenset({'native_exception', 'worker_exception', 'backend_stop_timeout',
                           'manager_error', 'response_error'})
SLOTS = ('start', 'stop', 'next-start', 'next-stop')
FIELD_INPUTS = ('approved_original_start_stop_control_responses',
                'approved_original_safe_stop_failure',
                'approved_original_recovery_next_start',
                'actual_backend_end_external_probe_or_backend_original',
                'exact_trace_export_close_original',
                'actual_gpu_resource_release_original')
UNVERIFIED_INPUTS = ('authenticated_profiler_control_and_backend_originals_producer',
                     'independent_clock_and_same_attempt_correspondence',
                     'actual_backend_collection_ended_verified',
                     'actual_trace_finalization_verified',
                     'gpu_resource_release_verified')
EXPECTED_RESPONSE = {'start': b'Start profiling.\n', 'next-start': b'Start profiling.\n',
                     'stop': b'Stop profiling. This will take some time.\n',
                     'next-stop': b'Stop profiling. This will take some time.\n'}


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
    return (type(value) is dict and set(value) == CLOCK_KEYS
            and _integer(value['monotonic_ns']) and _integer(value['wall_ns']))


def _window(value):
    return (type(value) is dict and set(value) == {'started_ns', 'finished_ns'}
            and _integer(value['started_ns']) and _integer(value['finished_ns'])
            and value['started_ns'] <= value['finished_ns'])


def _scope(original, *, schema, receipt, environment_sha256, target_sha256,
           capture_attempt_sha256):
    return (type(original) is dict and original.get('schema') == schema
            and original.get('version') == receipt['version']
            and original.get('session') == receipt['session']
            and original.get('environment_sha256') == environment_sha256
            and original.get('target_sha256') == target_sha256
            and original.get('capture_attempt_sha256') == capture_attempt_sha256
            and original.get('producer_authenticated') is False)


def _request_digest(request):
    return sha256_hex(canonical_json({'method': request['method'], 'path': request['path'],
                                      'body': request['body']}))


def _response_body(slot):
    return EXPECTED_RESPONSE[slot]


def _normal_response(slot, value):
    if (type(value) is not dict
            or set(value) != {'request_sha256', 'status', 'response_body_sha256',
                              'response_bytes', 'response_complete', 'started_ns', 'finished_ns'}):
        raise ValueError('SGLANG_PROFILER_CONTROL_SLOT_INVALID')
    body = _response_body(slot)
    normal = bool(value['status'] == 200 and value['response_complete'] is True
                  and value['response_body_sha256'] == sha256_hex(body)
                  and value['response_bytes'] == len(body)
                  and _integer(value['started_ns']) and _integer(value['finished_ns'])
                  and value['started_ns'] <= value['finished_ns'])
    return {'slot': slot, 'request_sha256': value['request_sha256'],
            'status': value['status'] if _integer(value['status'], 100) and value['status'] <= 599 else None,
            'response_complete': value['response_complete'] is True,
            'started_ns': value['started_ns'], 'finished_ns': value['finished_ns'],
            'normal_control_response_observed': normal,
            'api_200_to_backend_stop_verified': False,
            'backend_collection_ended_verified': False,
            'trace_finalization_verified': False,
            'gpu_resource_release_verified': False}


def _control_link(original, *, receipt, recipe, environment_sha256, target_sha256,
                  capture_attempt_sha256):
    keys = {'schema', 'version', 'session', 'environment_sha256', 'target_sha256',
            'capture_attempt_sha256', 'preflight', 'slots', 'normal_workloads',
            'producer_authenticated'}
    if (not _scope(original, schema=CONTROL_SCHEMA, receipt=receipt,
                   environment_sha256=environment_sha256, target_sha256=target_sha256,
                   capture_attempt_sha256=capture_attempt_sha256)
            or set(original) != keys):
        raise ValueError('SGLANG_PROFILER_CONTROL_ORIGINAL_INVALID')
    preflight = recipe['validate_preflight'](original['preflight'])
    slots = original['slots']
    if type(slots) is not dict or set(slots) != set(SLOTS):
        raise ValueError('SGLANG_PROFILER_CONTROL_SLOT_INVALID')
    rows = {}
    for slot in SLOTS:
        value = _normal_response(slot, slots[slot])
        if value['request_sha256'] != _request_digest(recipe['request'](slot)):
            raise ValueError('SGLANG_PROFILER_CONTROL_REQUEST_CHANGED')
        rows[slot] = value
    if not all(row['normal_control_response_observed'] for row in rows.values()):
        raise ValueError('SGLANG_PROFILER_CONTROL_RESPONSE_UNVERIFIED')
    workloads = original['normal_workloads']
    if type(workloads) is not dict or set(workloads) != {'first', 'next'}:
        raise ValueError('SGLANG_PROFILER_NORMAL_WORKLOAD_INVALID')
    normal = {}
    for name in ('first', 'next'):
        value = workloads[name]
        if (type(value) is not dict
                or set(value) != {'status', 'request_body_sha256', 'started_ns', 'finished_ns'}
                or value['status'] != 200 or not _hash(value['request_body_sha256'])
                or not _integer(value['started_ns']) or not _integer(value['finished_ns'])
                or value['started_ns'] > value['finished_ns']):
            raise ValueError('SGLANG_PROFILER_NORMAL_WORKLOAD_INVALID')
        normal[name] = deepcopy(value)
    ordered = bool(rows['start']['finished_ns'] <= normal['first']['started_ns']
                   and normal['first']['finished_ns'] <= rows['stop']['started_ns']
                   and rows['stop']['finished_ns'] <= rows['next-start']['started_ns']
                   and rows['next-start']['finished_ns'] <= normal['next']['started_ns']
                   and normal['next']['finished_ns'] <= rows['next-stop']['started_ns'])
    if not ordered:
        raise ValueError('SGLANG_PROFILER_CONTROL_ORDER_UNVERIFIED')
    return {'private_preflight': preflight, 'slot_responses': rows,
            'normal_workloads': normal, 'normal_order_observed': True,
            'api_to_worker_causality_verified': False,
            'backend_collection_ended_verified': False,
            'trace_finalization_verified': False,
            'gpu_resource_release_verified': False}


def _failure_link(original, *, receipt, recipe, environment_sha256, target_sha256,
                  capture_attempt_sha256):
    keys = {'schema', 'version', 'session', 'environment_sha256', 'target_sha256',
            'capture_attempt_sha256', 'approved_safe_failure', 'request', 'response',
            'started_ns', 'finished_ns', 'producer_authenticated'}
    if (not _scope(original, schema=FAILURE_SCHEMA, receipt=receipt,
                   environment_sha256=environment_sha256, target_sha256=target_sha256,
                   capture_attempt_sha256=capture_attempt_sha256)
            or set(original) != keys):
        raise ValueError('SGLANG_PROFILER_STOP_FAILURE_ORIGINAL_INVALID')
    approval = original['approved_safe_failure']
    if (type(approval) is not dict
            or set(approval) != {'approval_ref', 'case', 'injection'}
            or type(approval['approval_ref']) is not str or not 1 <= len(approval['approval_ref']) <= 512
            or approval['case'] not in FAILURE_KINDS
            or type(approval['injection']) is not dict
            or set(approval['injection']) != {'kind', 'source_module', 'source_sha256', 'point'}
            or approval['injection']['kind'] != approval['case']
            or type(approval['injection']['source_module']) is not str
            or not approval['injection']['source_module']
            or not _hash(approval['injection']['source_sha256'])
            or type(approval['injection']['point']) is not str or not approval['injection']['point']):
        raise ValueError('SGLANG_PROFILER_SAFE_FAILURE_APPROVAL_INVALID')
    request = original['request']
    if (type(request) is not dict or set(request) != {'request_sha256'}
            or request['request_sha256'] != _request_digest(recipe['request']('stop'))):
        raise ValueError('SGLANG_PROFILER_STOP_FAILURE_REQUEST_CHANGED')
    response = original['response']
    if (type(response) is not dict
            or set(response) != {'status', 'error_kind', 'response_body_sha256',
                                 'response_bytes', 'response_complete',
                                 'actual_stop_error_observed',
                                 'normal_control_success_claimed'}
            or not (response['status'] is None
                    or _integer(response['status'], 100) and response['status'] <= 599)
            or response['error_kind'] not in FAILURE_KINDS | {'none'}
            or not _hash(response['response_body_sha256'])
            or not _integer(response['response_bytes'])
            or type(response['response_complete']) is not bool
            or response['actual_stop_error_observed'] is not True
            or response['normal_control_success_claimed'] is not False
            or (response['status'] == 200 and response['error_kind'] == 'none')):
        raise ValueError('SGLANG_PROFILER_STOP_FAILURE_RESPONSE_INVALID')
    if (not _integer(original['started_ns']) or not _integer(original['finished_ns'])
            or original['started_ns'] > original['finished_ns']):
        raise ValueError('SGLANG_PROFILER_STOP_FAILURE_TIME_INVALID')
    return {'approved_safe_failure': deepcopy(approval), 'request_sha256': request['request_sha256'],
            'response': deepcopy(response), 'started_ns': original['started_ns'],
            'finished_ns': original['finished_ns'], 'normal_control_success_claimed': False,
            'actual_failure_effect_verified': False,
            'api_200_or_python_return_is_not_failure_absence': False}


def _recovery_link(original, *, receipt, recipe, failure_original_sha256, failure_link,
                   environment_sha256, target_sha256, capture_attempt_sha256):
    keys = {'schema', 'version', 'session', 'environment_sha256', 'target_sha256',
            'capture_attempt_sha256', 'failed_stop_original_sha256',
            'failed_stop_finished_ns', 'next_start', 'normal_workload', 'next_stop',
            'residual_state', 'producer_authenticated'}
    if (not _scope(original, schema=RECOVERY_SCHEMA, receipt=receipt,
                   environment_sha256=environment_sha256, target_sha256=target_sha256,
                   capture_attempt_sha256=capture_attempt_sha256)
            or set(original) != keys):
        raise ValueError('SGLANG_PROFILER_RECOVERY_ORIGINAL_INVALID')
    if (original['failed_stop_original_sha256'] != failure_original_sha256
            or original['failed_stop_finished_ns'] != failure_link['finished_ns']):
        raise ValueError('SGLANG_PROFILER_RECOVERY_FAILED_STOP_CHANGED')
    next_start = _normal_response('next-start', original['next_start'])
    next_stop = _normal_response('next-stop', original['next_stop'])
    if (next_start['request_sha256'] != _request_digest(recipe['request']('next-start'))
            or next_stop['request_sha256'] != _request_digest(recipe['request']('next-stop'))
            or not next_start['normal_control_response_observed']
            or not next_stop['normal_control_response_observed']):
        raise ValueError('SGLANG_PROFILER_RECOVERY_CONTROL_UNVERIFIED')
    workload = original['normal_workload']
    if (type(workload) is not dict
            or set(workload) != {'status', 'request_body_sha256', 'started_ns', 'finished_ns'}
            or workload['status'] != 200 or not _hash(workload['request_body_sha256'])
            or not _integer(workload['started_ns']) or not _integer(workload['finished_ns'])
            or workload['started_ns'] > workload['finished_ns']):
        raise ValueError('SGLANG_PROFILER_RECOVERY_WORKLOAD_INVALID')
    state = original['residual_state']
    if (type(state) is not dict
            or set(state) != {'profile_in_progress', 'active_writer_fds',
                              'trace_session_present', 'next_start_state'}
            or state['profile_in_progress'] is not False
            or not _integer(state['active_writer_fds'])
            or state['active_writer_fds'] != 0
            or type(state['trace_session_present']) is not bool
            or state['next_start_state'] != 'started'):
        raise ValueError('SGLANG_PROFILER_RECOVERY_RESIDUAL_STATE_INVALID')
    ordered = bool(failure_link['finished_ns'] <= next_start['started_ns']
                   and next_start['finished_ns'] <= workload['started_ns']
                   and workload['finished_ns'] <= next_stop['started_ns'])
    if not ordered:
        raise ValueError('SGLANG_PROFILER_RECOVERY_ORDER_UNVERIFIED')
    return {'next_start': next_start, 'normal_workload': deepcopy(workload),
            'next_stop': next_stop, 'residual_state': deepcopy(state),
            'next_start_after_failed_stop_observed': True,
            'normal_workload_after_recovery_observed': True,
            'next_stop_normal_response_observed': True,
            'actual_recovery_effect_verified': False,
            'actual_cleanup_effect_verified': False}


def _physical_link(original, *, schema, sources, observed_keys, receipt,
                   environment_sha256, target_sha256, capture_attempt_sha256):
    keys = {'schema', 'version', 'session', 'environment_sha256', 'target_sha256',
            'capture_attempt_sha256', 'source_kind', 'source_module', 'source_sha256',
            'context', 'clock', 'observed', 'api_or_return_substitution',
            'producer_authenticated'}
    if (not _scope(original, schema=schema, receipt=receipt,
                   environment_sha256=environment_sha256, target_sha256=target_sha256,
                   capture_attempt_sha256=capture_attempt_sha256)
            or set(original) != keys):
        raise ValueError('SGLANG_PROFILER_PHYSICAL_ORIGINAL_INVALID')
    if (original['source_kind'] in SUBSTITUTED_SOURCES or original['source_kind'] not in sources
            or original['api_or_return_substitution'] is not False
            or type(original['source_module']) is not str or not original['source_module']
            or not _hash(original['source_sha256']) or not _context(original['context'])
            or not _clock(original['clock'])
            or type(original['observed']) is not dict
            or set(original['observed']) != observed_keys):
        raise ValueError('SGLANG_PROFILER_PHYSICAL_ORIGINAL_INVALID')
    return {'source_kind': original['source_kind'], 'source_module': original['source_module'],
            'source_sha256': original['source_sha256'],
            'context': deepcopy(original['context']), 'clock': deepcopy(original['clock']),
            'observed': deepcopy(original['observed']),
            'api_or_python_c_return_substituted': False,
            'observed_original': True, 'physical_effect_verified': False,
            'producer_authenticated': False}


def _backend_link(original, **kwargs):
    link = _physical_link(original, schema=BACKEND_SCHEMA, sources=BACKEND_SOURCES,
                          observed_keys={'collection_ended', 'profile_in_progress',
                                         'process_alive', 'exit_code'}, **kwargs)
    observed = link['observed']
    if (observed['collection_ended'] is not True
            or observed['profile_in_progress'] is not False
            or type(observed['process_alive']) is not bool
            or not (observed['exit_code'] is None or type(observed['exit_code']) is int
                    and -2**31 <= observed['exit_code'] < 2**31)):
        raise ValueError('SGLANG_PROFILER_BACKEND_END_OBSERVATION_INVALID')
    return link


def _export_link(original, **kwargs):
    link = _physical_link(original, schema=EXPORT_SCHEMA, sources=EXPORT_SOURCES,
                          observed_keys={'file_closed', 'final_bytes', 'final_sha256',
                                         'active_writer_fds', 'export_complete'}, **kwargs)
    observed = link['observed']
    if (observed['file_closed'] is not True or not _integer(observed['final_bytes'], 1)
            or not _hash(observed['final_sha256'])
            or observed['active_writer_fds'] != 0
            or observed['export_complete'] is not True):
        raise ValueError('SGLANG_PROFILER_EXPORT_CLOSE_OBSERVATION_INVALID')
    return link


def _resource_link(original, **kwargs):
    link = _physical_link(original, schema=RESOURCE_SCHEMA, sources=RESOURCE_SOURCES,
                          observed_keys={'device_memory_released_bytes',
                                         'allocator_release_observed',
                                         'active_profiler_references',
                                         'process_exit_observed'}, **kwargs)
    observed = link['observed']
    if (not _integer(observed['device_memory_released_bytes'])
            or type(observed['allocator_release_observed']) is not bool
            or not _integer(observed['active_profiler_references'])
            or type(observed['process_exit_observed']) is not bool):
        raise ValueError('SGLANG_PROFILER_RESOURCE_RELEASE_OBSERVATION_INVALID')
    return link


def profiler_control_join(receipt, *, control=None, stop_failure=None, recovery=None,
                          backend_end=None, export_close=None, resource_release=None,
                          environment_sha256, target_sha256, capture_attempt_sha256):
    """Consume already-produced originals; never execute a profiler control.

    The safe stop-failure and recovery originals are a pair from one isolated
    approved trial.  A normal control original cannot stand in for them.
    """
    profiler.validate_profiler_receipt(receipt)
    if (not _hash(environment_sha256) or not _hash(target_sha256)
            or not _hash(capture_attempt_sha256)):
        raise ValueError('SGLANG_PROFILER_CONTROL_JOIN_SCOPE_INVALID')
    recipe = profiler_control.normal_profiler_control_contract(receipt)
    control_link = failure_link = recovery_link = None
    backend_link = export_link = resource_link = None
    missing = set()
    if control is None:
        missing.add(FIELD_INPUTS[0])
    else:
        control_link = _control_link(control, receipt=receipt, recipe=recipe,
                                     environment_sha256=environment_sha256,
                                     target_sha256=target_sha256,
                                     capture_attempt_sha256=capture_attempt_sha256)
    if stop_failure is None or recovery is None:
        if type(stop_failure) is bool or type(recovery) is bool:
            raise ValueError('SGLANG_PROFILER_RECOVERY_PAIR_REQUIRED')
        missing.add(FIELD_INPUTS[1])
        missing.add(FIELD_INPUTS[2])
    else:
        failure_link = _failure_link(stop_failure, receipt=receipt, recipe=recipe,
                                     environment_sha256=environment_sha256,
                                     target_sha256=target_sha256,
                                     capture_attempt_sha256=capture_attempt_sha256)
        failure_sha = sha256_hex(canonical_json(stop_failure))
        recovery_link = _recovery_link(recovery, receipt=receipt, recipe=recipe,
                                       failure_original_sha256=failure_sha,
                                       failure_link=failure_link,
                                       environment_sha256=environment_sha256,
                                       target_sha256=target_sha256,
                                       capture_attempt_sha256=capture_attempt_sha256)
    common = {'receipt': receipt, 'environment_sha256': environment_sha256,
              'target_sha256': target_sha256, 'capture_attempt_sha256': capture_attempt_sha256}
    if backend_end is None:
        missing.add(FIELD_INPUTS[3])
    else:
        backend_link = _backend_link(backend_end, **common)
    if export_close is None:
        missing.add(FIELD_INPUTS[4])
    else:
        export_link = _export_link(export_close, **common)
    if resource_release is None:
        missing.add(FIELD_INPUTS[5])
    else:
        resource_link = _resource_link(resource_release, **common)
    missing.update(UNVERIFIED_INPUTS)
    steps = []
    if control_link is not None:
        steps.append({'step': 'approved-normal-profiler-controls',
                      'session': receipt['session'],
                      'slot_responses': deepcopy(control_link['slot_responses']),
                      'normal_order_observed': True,
                      'api_200_to_backend_stop_verified': False})
    if failure_link is not None:
        steps.append({'step': 'approved-safe-stop-failure',
                      'approved_safe_failure': failure_link['approved_safe_failure'],
                      'response': failure_link['response'],
                      'normal_control_success_claimed': False,
                      'actual_failure_effect_verified': False})
    if recovery_link is not None:
        steps.append({'step': 'recovery-next-start',
                      'next_start': recovery_link['next_start'],
                      'normal_workload': recovery_link['normal_workload'],
                      'next_stop': recovery_link['next_stop'],
                      'residual_state': recovery_link['residual_state'],
                      'next_start_after_failed_stop_observed': True,
                      'actual_recovery_effect_verified': False})
    for name, link in (('actual-backend-end-original', backend_link),
                       ('exact-trace-export-close-original', export_link),
                       ('actual-gpu-resource-release-original', resource_link)):
        if link is not None:
            steps.append({'step': name, **deepcopy(link)})
    return {'schema': JOIN_SCHEMA, 'version': receipt['version'],
            'session': receipt['session'],
            'environment_sha256': environment_sha256, 'target_sha256': target_sha256,
            'capture_attempt_sha256': capture_attempt_sha256,
            'receipt_sha256': sha256_hex(canonical_json(receipt)),
            'normal_control_recipe_sha256': sha256_hex(canonical_json({
                'session': receipt['session'],
                'preflight_source_sha256': recipe['preflight_source_sha256'],
                'normal_order': recipe['normal_order']})),
            'control_link': control_link, 'stop_failure_link': failure_link,
            'recovery_link': recovery_link, 'backend_end_link': backend_link,
            'export_close_link': export_link, 'resource_release_link': resource_link,
            'normal_control_responses_correspond': control_link is not None,
            'approved_safe_stop_failure_observed': failure_link is not None,
            'recovery_next_start_observed': recovery_link is not None,
            'actual_backend_end_original_observed': backend_link is not None,
            'exact_trace_export_close_original_observed': export_link is not None,
            'actual_gpu_resource_release_original_observed': resource_link is not None,
            'api_200_or_python_c_return_is_backend_stop': False,
            'actual_backend_collection_ended_verified': False,
            'actual_trace_finalization_verified': False,
            'gpu_resource_release_verified': False,
            'producer_authenticated': False, 'runtime_qualified': False,
            'whole_scope_complete': False,
            'missing': sorted(missing),
            'observations': {
                'activation_steps': {'value': steps or None, 'collected': bool(steps)},
                'activation_violations': {'value': None, 'collected': False},
                'activation_missing': {'value': sorted(missing), 'collected': True},
                'activation_scope_complete': {'value': False, 'collected': True}}}


def profiler_control_join_evidence_inputs(*args, **kwargs):
    return profiler_control_join(*args, **kwargs)


__all__ = ['CONTROL_SCHEMA', 'FAILURE_SCHEMA', 'RECOVERY_SCHEMA', 'BACKEND_SCHEMA',
           'EXPORT_SCHEMA', 'RESOURCE_SCHEMA', 'JOIN_SCHEMA', 'FIELD_INPUTS',
           'UNVERIFIED_INPUTS', 'profiler_control_join',
           'profiler_control_join_evidence_inputs']

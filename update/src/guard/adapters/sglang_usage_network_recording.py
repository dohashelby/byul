"""Closed trace/input-field and socket-attempt metadata, never usage/sink proof."""
import hashlib

from guard.runtime.bounded import strict_json
from . import sglang_usage_network_sensor as sensor
from .candidate_recording_files import _context, _integer
from .sglang_initialization_recording import canonical, _hash
from .sglang_usage_network_preparation import validate_session
from .sglang_usage_network_sources import source_profile

STATE = {'opentelemetry_imported', 'opentelemetry_initialized', 'tracer_present', 'owner_tracing_enabled'}
CALL = {'operation', 'point', 'source_verified', 'endpoint_hmac_sha256', 'field_hmac_sha256', 'field_keys_complete'}
POINTS = {'trace.' + p for p in sensor.FUNCTIONS[sensor.TRACE]} | {
    'TraceReqContext.' + p for p in sensor.POINTS[sensor.TRACE]['TraceReqContext']}


def state(value):
    return (type(value) is dict and set(value) == STATE
            and all(v is None or type(v) is bool for v in value.values()))


def parse_recording(raw, prepared):
    validate_session(prepared)
    profile = source_profile(prepared['version'])
    settings, filename = sensor.session_paths(prepared['slot'])
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_USAGE_NETWORK_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_USAGE_NETWORK_RECORDING_BOUND')
    previous, timestamp, ended, context, source = '0' * 64, -1, False, None, False
    calls, operations, returned, states, networks, audit, gaps, rows = {}, set(), [], [], [], [], set(), []
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=32768)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < timestamp or row['previous_sha256'] != previous or canonical(row) != line
                or type(row['event']) is not str or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_USAGE_NETWORK_ROW_INVALID')
        previous, timestamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        event, p = row['event'], row['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256', 'sensor_sha256',
                    'context', 'producer_authenticated', 'slot', 'key_sha256', 'catalog_sha256'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE or p['commit'] != profile['source_commit']
                    or p['session'] != prepared['session'] or p['slot'] != prepared['slot']
                    or p['settings_sha256'] != prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_usage_network_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][filename]['sha256'] or p['catalog_sha256'] != sensor.CATALOG_SHA256
                    or p['producer_authenticated'] is not False or not _context(p['context'])):
                raise ValueError('SGLANG_USAGE_NETWORK_BINDING_INVALID')
            context = p['context']
        elif event == 'MODULE':
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (p.get('module') != sensor.TRACE or type(p.get('verified')) is not bool
                    or p['verified'] and (set(p) not in (keys, keys | {'inherited'})
                        or p['source_sha256'] != profile['sources'][sensor.TRACE.replace('.', '/') + '.py']['sha256']
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not p['verified'] and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_USAGE_NETWORK_MODULE_INVALID')
            source = p['verified']
            if not source: gaps.add('trace_source_unverified')
        elif event == 'SG_USAGE_MODULE_STATE':
            if (set(p) != {'source_verified', 'state'} or type(p['source_verified']) is not bool
                    or not state(p['state']) or p['state']['owner_tracing_enabled'] is not None):
                raise ValueError('SGLANG_USAGE_NETWORK_MODULE_STATE_INVALID')
            states.append({**p, 'source_verified': source and p['source_verified'], 'monotonic_ns': timestamp})
            if not source or not p['source_verified']: gaps.add('trace_module_state_source_unverified')
        elif event == 'SG_USAGE_CALL':
            if (set(p) != CALL | {'phase', 'state', 'fastapi_telemetry', 'exporter_object_returned', 'payload_fields_verified', 'send_or_receipt_verified'}
                    or not _integer(p['operation'], 1) or type(p['point']) is not str or p['point'] not in POINTS
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or type(p['source_verified']) is not bool or not state(p['state'])
                    or p['endpoint_hmac_sha256'] is not None and not _hash(p['endpoint_hmac_sha256'])
                    or type(p['field_keys_complete']) is not bool or type(p['field_hmac_sha256']) is not list
                    or len(p['field_hmac_sha256']) > 128 or any(not _hash(v) for v in p['field_hmac_sha256'])
                    or len(set(p['field_hmac_sha256'])) != len(p['field_hmac_sha256'])
                    or p['field_hmac_sha256'] != sorted(p['field_hmac_sha256'])
                    or not p['field_keys_complete'] and p['field_hmac_sha256']
                    or p['payload_fields_verified'] is not False or p['send_or_receipt_verified'] is not False):
                raise ValueError('SGLANG_USAGE_NETWORK_CALL_INVALID')
            attribute_call = p['point'].startswith('TraceReqContext.')
            if (not attribute_call and (p['field_hmac_sha256'] or p['field_keys_complete'] is not True)
                    or attribute_call and p['endpoint_hmac_sha256'] is not None
                    or not attribute_call and p['state']['owner_tracing_enabled'] is not None
                    or p['point'] == 'trace.fastapi_telemetry_disabled_kwargs' and p['endpoint_hmac_sha256'] is not None):
                raise ValueError('SGLANG_USAGE_NETWORK_POINT_FIELDS_INVALID')
            telemetry = p['fastapi_telemetry']
            if p['point'] == 'trace.fastapi_telemetry_disabled_kwargs' and p['phase'] == 'RETURN':
                if (type(telemetry) is not dict or set(telemetry) != {'tracing', 'metrics', 'logs'}
                        or any(v is not None and type(v) is not bool for v in telemetry.values())):
                    raise ValueError('SGLANG_USAGE_NETWORK_TELEMETRY_INVALID')
            elif telemetry is not None: raise ValueError('SGLANG_USAGE_NETWORK_TELEMETRY_POINT_INVALID')
            if p['point'] == 'trace.get_otlp_span_exporter' and p['phase'] == 'RETURN':
                if type(p['exporter_object_returned']) is not bool: raise ValueError('SGLANG_USAGE_NETWORK_EXPORTER_INVALID')
            elif p['exporter_object_returned'] is not None: raise ValueError('SGLANG_USAGE_NETWORK_EXPORTER_POINT_INVALID')
            identity = {k: p[k] for k in CALL if k != 'source_verified'}
            qualified = source and p['source_verified']
            if not qualified: gaps.add('trace_call_source_unverified')
            if p['phase'] == 'CALL':
                if p['operation'] in operations: raise ValueError('SGLANG_USAGE_NETWORK_OPERATION_REUSED')
                operations.add(p['operation'])
                calls[p['operation']] = {'identity': identity, 'closed': False, 'qualified': qualified,
                                        'seq': seq, 'started_ns': timestamp, 'state_before': p['state']}
            else:
                call = calls.get(p['operation'])
                if call is None or call['closed'] or call['identity'] != identity:
                    raise ValueError('SGLANG_USAGE_NETWORK_UNPAIRED_CALL')
                call['closed'] = True
                returned.append({**p, 'call_seq': call['seq'], 'return_seq': seq, 'started_ns': call['started_ns'],
                    'finished_ns': timestamp, 'state_before': call['state_before'], 'source_pair_verified': call['qualified'] and qualified})
                if p['phase'] != 'RETURN': gaps.add('trace_call_raised')
                if not p['field_keys_complete']: gaps.add('trace_input_field_names_incomplete')
        elif event == 'SG_NETWORK_CONTEXT':
            if (set(p) != {'callback_self_tested', 'network_namespace', 'uid', 'gid', 'groups', 'python', 'implementation',
                    'all_network_traffic_observed', 'producer_authenticated'} or p['callback_self_tested'] is not True
                    or not _integer(p['network_namespace'], 1) or not _integer(p['uid']) or p['uid'] != context['uid']
                    or not _integer(p['gid']) or type(p['groups']) is not list or len(p['groups']) > 128
                    or any(not _integer(v) for v in p['groups']) or p['groups'] != sorted(set(p['groups']))
                    or type(p['python']) is not list or len(p['python']) != 3 or any(not _integer(v) for v in p['python'])
                    or p['python'][0] != 3 or not 8 <= p['python'][1] <= 99
                    or p['implementation'] != 'cpython' or p['all_network_traffic_observed'] is not False
                    or p['producer_authenticated'] is not False):
                raise ValueError('SGLANG_USAGE_NETWORK_CONTEXT_INVALID')
            audit.append(p)
        elif event == 'SG_NETWORK_ATTEMPT':
            if (set(p) != {'operation', 'audit_event', 'network_namespace', 'endpoint', 'attempt_notification_only',
                    'connection_succeeded_verified', 'report_purpose_verified', 'payload_fields_verified'}
                    or not _integer(p['operation'], 1) or p['operation'] in operations
                    or type(p['audit_event']) is not str or p['audit_event'] not in sensor.AUDIT_EVENTS
                    or not _integer(p['network_namespace'], 1) or not audit or p['attempt_notification_only'] is not True
                    or any(p[k] is not False for k in ('connection_succeeded_verified', 'report_purpose_verified', 'payload_fields_verified'))):
                raise ValueError('SGLANG_USAGE_NETWORK_ATTEMPT_INVALID')
            e = p['endpoint']
            if (type(e) is not dict or set(e) != {'kind', 'host_hmac_sha256', 'port', 'unix_hmac_sha256'}
                    or type(e['kind']) is not str or e['kind'] not in {'internet', 'unix', 'unknown'}
                    or e['kind'] == 'internet' and (not _hash(e['host_hmac_sha256']) or type(e['port']) is not int
                        or not 0 <= e['port'] <= 65535 or e['unix_hmac_sha256'] is not None)
                    or e['kind'] == 'unix' and (not _hash(e['unix_hmac_sha256']) or e['host_hmac_sha256'] is not None or e['port'] is not None)
                    or e['kind'] == 'unknown' and any(e[k] is not None for k in ('host_hmac_sha256', 'port', 'unix_hmac_sha256'))):
                raise ValueError('SGLANG_USAGE_NETWORK_ENDPOINT_INVALID')
            operations.add(p['operation'])
            if p['network_namespace'] != audit[-1]['network_namespace']: gaps.add('network_namespace_changed_during_recording')
            if e['kind'] == 'unknown': gaps.add('network_endpoint_unobserved')
            networks.append({**p, 'seq': seq, 'monotonic_ns': timestamp})
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_USAGE_NETWORK_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else: raise ValueError('SGLANG_USAGE_NETWORK_EVENT_UNSUPPORTED')
        rows.append(row)
    if not ended: gaps.add('recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('trace_call_end_unobserved')
    if not audit: gaps.add('python_socket_audit_selftest_unobserved')
    if not states: gaps.add('trace_module_baseline_unobserved')
    return rows, {'schema': 'guard-sglang-usage-network-candidate-summary/1', 'context': context,
        'recording_closed': ended, 'trace_module_states': states, 'trace_calls': returned,
        'network_contexts': audit, 'network_attempts': networks, 'gaps': sorted(gaps),
        'producer_authenticated': False, 'physical_process_binding_verified': False,
        'all_network_traffic_observed': False, 'socket_operation_success_verified': False,
        'usage_feature_absence_proven': False, 'actual_report_payload_fields_verified': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

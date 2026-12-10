"""Closed unqualified wire parser; metadata counts do not prove nonoccurrence."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from guard.models import canonical_json as _cohort_canonical,sha256_hex as _cohort_hash
from . import sglang_reuse_a_identity_sensor as sensor
from .sglang_reuse_a_identity_preparation import validate_session
from .sglang_reuse_a_identity_preparation import source_profile

_BINDING = {'point', 'source_module', 'source_verified', 'operation', 'scope_identity_matched',
    'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'native_owner_hmac_sha256',
    'worker_connection_verified', 'output_delivery_verified', 'gpu_resource_release_verified'}
_FLOW_BINDING = {'point', 'source_module', 'source_verified', 'operation', 'parent_operation',
    'native_owner_hmac_sha256', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
    'abort_all', 'selection_complete', 'worker_connection_verified', 'output_delivery_verified', 'gpu_resource_release_verified'}
_FLOW_POINTS = {'TokenizerManager.abort_request', 'TokenizerManager._dispatch_to_scheduler', 'TokenizerManager._handle_batch_output'}


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def parse_recording(raw, prepared):
    validate_session(prepared)
    cohort=prepared.get('cohort_selection_scopes')
    selections={_cohort_hash(_cohort_canonical(value)):value for value in (cohort or {}).values()}
    observed_scopes=set();observed_requests=set()
    flow_enabled = prepared.get('native_flow_enabled') is True
    scheduler_enabled = prepared.get('native_scheduler_flow_enabled') is True
    release = source_profile(prepared['version'])
    settings_path, key_filename = sensor.session_paths(prepared['slot'])
    settings_name = settings_path.rsplit('/', 1)[-1]
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (sensor.SOURCE_MODULE, sensor.IO_MODULE)}
    tokenizer_sources = set(sources)
    if scheduler_enabled:
        from .sglang_reuse_a_factory import source_release as scheduler_release
        sources.update({name.removesuffix('.py').replace('/', '.'): data['sha256']
            for name, data in scheduler_release(prepared['version'])['sources'].items()})
    if prepared['request_options_enabled']:
        from .sglang_reuse_a_request_options_sensor import source_release as options_release
        for name,data in options_release(prepared['version'])['sources'].items():
            module=name.removesuffix('.py').replace('/','.')
            if module in sources and sources[module]!=data['sha256']:
                raise ValueError('SGLANG_OPTIONS_CAPTURE_SOURCE_CONFLICT')
            sources[module]=data['sha256']
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_REQUEST_IDENTITY_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048:
        raise ValueError('SGLANG_REQUEST_IDENTITY_RECORDING_BOUND')
    previous, timestamp, ended = '0' * 64, -1, False
    ready, gaps, operations, invocations, assignments, rows, asgi = set(), set(), {}, {}, [], [], []
    flow_calls, flows = {}, []
    send_parsers,send_event_rows = {},[]
    options_parser,options_event_rows,options_source_calls = None,[],{}
    scheduler_parser, used_sources = None, set()
    if scheduler_enabled:
        from .sglang_reuse_a_scheduler_recording import Parser
        scheduler_parser = Parser(ready)
    context = None
    for seq, line in enumerate(lines):
        row = strict_json(line, limit=16384)
        if (type(row) is not dict or set(row) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(row['seq']) is not int or row['seq'] != seq or not _integer(row['monotonic_ns'])
                or row['monotonic_ns'] < timestamp or row['previous_sha256'] != previous
                or canonical(row) != line or type(row['event']) is not str or type(row['payload']) is not dict or ended):
            raise ValueError('SGLANG_REQUEST_IDENTITY_RECORDING_ROW_INVALID')
        previous, timestamp = hashlib.sha256(line).hexdigest(), row['monotonic_ns']
        p, event = row['payload'], row['event']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'request_key_sha256', 'context', 'producer_authenticated'}
                    or p['schema'] != (sensor.SCHEDULER_SCHEMA if scheduler_enabled else sensor.FLOW_SCHEMA if flow_enabled else sensor.SCHEMA)
                    or p['profile'] != prepared['profile']
                    or p['commit'] != release['source_commit'] or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets'][settings_name]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['owned_a/sglang_reuse_a_identity_sensor.py']['sha256']
                    or p['request_key_sha256'] != prepared['private_files'][key_filename]['sha256']
                    or p['producer_authenticated'] is not False):
                raise ValueError('SGLANG_REQUEST_IDENTITY_RECORDING_BINDING_INVALID')
            context = p['context']
            if (type(context) is not dict or set(context) != {'pid', 'start_ticks', 'uid', 'boot_sha256',
                    'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
                    or any(not _integer(context[k], 0 if k == 'uid' else 1) for k in
                           ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
                    or any(not _hash(context[k]) for k in ('boot_sha256', 'time_offsets_sha256'))):
                raise ValueError('SGLANG_REQUEST_IDENTITY_CONTEXT_INVALID')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            required = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (required, required | {'inherited'})
                        or p['source_sha256'] != sources[module] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_REQUEST_IDENTITY_MODULE_INVALID')
            if verified:
                ready.add(module)
            else:
                ready.discard(module)
                gaps.add('source_module_unverified')
        elif event == 'SG_IDENTITY_ASGI':
            attempt_key = 'asgi_attempt_hmac_sha256'
            status_phase = p.get('phase') == 'RESPONSE_START_SEND_RETURN'
            scope_key='selection_scope_sha256'
            extra={scope_key} if cohort is not None and p.get('phase')=='APP_ENTER' else set()
            if (set(p) - {attempt_key, 'http_status'} - extra != {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
                    'more_body', 'output_delivery_verified'} or type(p['phase']) is not str
                    or status_phase and (prepared['slot'] not in {'lif10', 'lif12', 'req12'}
                        or type(p.get('http_status')) is not int or not 100 <= p['http_status'] <= 599)
                    or not status_phase and 'http_status' in p
                    or attempt_key in p and (prepared['slot'] not in {'lif12', 'req12'} or p['phase'] != 'APP_ENTER'
                                             or not _hash(p[attempt_key]) or p['asgi_request_hmac_sha256'] is None)
                    or p['phase'] not in {'APP_ENTER', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN', 'APP_RETURN', 'APP_RAISE', 'RESPONSE_START_SEND_RETURN'}
                    or not _hash(p['asgi_invocation_hmac_sha256'])
                    or p['asgi_request_hmac_sha256'] is not None and not _hash(p['asgi_request_hmac_sha256'])
                    or p['more_body'] is not None and type(p['more_body']) is not bool
                    or p['phase'] != 'BODY_SEND_RETURN' and p['more_body'] is not None
                    or p['output_delivery_verified'] is not False):
                raise ValueError('SGLANG_REQUEST_IDENTITY_ASGI_INVALID')
            invocation = p['asgi_invocation_hmac_sha256']
            if p['phase'] == 'APP_ENTER':
                if cohort is not None:
                    selected=selections.get(p.get(scope_key)) if _hash(p.get(scope_key)) else None
                    if (selected is None or p[scope_key] in observed_scopes
                            or not _hash(p['asgi_request_hmac_sha256']) or p['asgi_request_hmac_sha256'] in observed_requests):
                        raise ValueError('SGLANG_IDENTITY_COHORT_SCOPE_UNMATCHED')
                    if _cohort_hash(_cohort_canonical(context))!=selected['context_sha256']:
                        raise ValueError('SGLANG_IDENTITY_COHORT_CONTEXT_UNMATCHED')
                    if not selected['window_ns']['start_ns']<=timestamp<=selected['window_ns']['end_ns']:
                        raise ValueError('SGLANG_IDENTITY_COHORT_WINDOW_UNMATCHED')
                    observed_scopes.add(p[scope_key]);observed_requests.add(p['asgi_request_hmac_sha256'])
                if invocation in invocations:
                    raise ValueError('SGLANG_REQUEST_IDENTITY_ASGI_SEQUENCE_INVALID')
                invocations[invocation] = {'request': p['asgi_request_hmac_sha256'], 'closed': False,
                    'attempt':p.get('asgi_attempt_hmac_sha256')}
            else:
                entry = invocations.get(invocation)
                if entry is None or entry['closed'] or entry['request'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_REQUEST_IDENTITY_ASGI_SEQUENCE_INVALID')
                if p['phase'] in {'APP_RETURN', 'APP_RAISE'}:
                    entry['closed'] = True
            asgi.append({**p, 'seq': seq, 'monotonic_ns': timestamp})
        elif event in {'SG_REQUEST_OPTIONS','SG_REQUEST_OPTIONS_GAP'}:
            from .sglang_reuse_a_request_options_recording import RequestOptionsParser
            from .sglang_reuse_a_send_wait import canonical_json
            selection=prepared['exact_selection_scope']
            invocation=p.get('asgi_invocation_hmac_sha256')
            entry=invocations.get(invocation) if type(invocation) is str else None
            if (prepared['request_options_enabled'] is not True or type(selection) is not dict
                    or entry is None or entry['closed'] or not _hash(entry['request'])
                    or hashlib.sha256(canonical_json(context)).hexdigest()!=selection['context_sha256']
                    or event=='SG_REQUEST_OPTIONS' and (p.get('external_request_hmac_sha256')!=entry['request']
                        or p.get('attempt_hmac_sha256')!=entry['attempt'])):
                raise ValueError('SGLANG_A_OPTIONS_NOT_BOUND')
            if options_parser is None:
                options_parser=RequestOptionsParser(version=prepared['version'],
                    scope_sha256=hashlib.sha256(canonical_json(selection)).hexdigest(),context=context)
            options_parser.consume(event,p,timestamp,seq)
            if event=='SG_REQUEST_OPTIONS':
                qualified=p['source_module'] in ready
                used_sources.add(p['source_module'])
                if p['state']['kind']=='input_boundary' and p['state']['returned_class_verified']:
                    from .sglang_reuse_a_request_options_sensor import IO as options_io
                    used_sources.add(options_io)
                    qualified=qualified and options_io in ready
                if not qualified:gaps.add('request_options_source_unverified')
                if p['phase']=='CALL':options_source_calls[p['operation_hmac_sha256']]=qualified
                else:options_parser.pairs[-1]['source_pair_verified']=qualified and options_source_calls.get(p['operation_hmac_sha256'],False)
            options_event_rows.append({'event':event,'payload':p,'monotonic_ns':timestamp,'seq':seq})
        elif event in {'SG_ASGI_SEND_WAIT','SG_ASGI_SEND_WAIT_GAP'}:
            from .sglang_reuse_a_send_wait import SglangReuseASendBinding,SglangReuseASendWaitParser,canonical_json
            selection=prepared.get('exact_selection_scope')
            invocation=p.get('asgi_invocation_hmac_sha256')
            entry=invocations.get(invocation) if type(invocation) is str else None
            if (prepared.get('asgi_send_wait_enabled') is not True or type(selection) is not dict
                    or entry is None or not _hash(entry['request'])
                    or hashlib.sha256(canonical_json(context)).hexdigest()!=selection['context_sha256']):
                raise ValueError('SGLANG_A_ASGI_SEND_WAIT_NOT_BOUND')
            if invocation not in send_parsers:
                binding=SglangReuseASendBinding(hashlib.sha256(canonical_json(selection)).hexdigest(),
                    entry['request'],invocation,entry['attempt'],selection['context_sha256'])
                send_parsers[invocation]=SglangReuseASendWaitParser(binding,context=context,window_ns=selection['window_ns'])
            send_parsers[invocation].consume(event,p,timestamp,seq)
            send_event_rows.append({'event':event,'payload':p,'monotonic_ns':timestamp,'seq':seq})
        elif event == 'SG_ASSIGNMENT':
            if (set(p) != _BINDING | {'phase', 'requests'} or p['point'] != sensor.POINT
                    or p['source_module'] != sensor.SOURCE_MODULE or type(p['source_verified']) is not bool
                    or not _integer(p['operation'], 1) or type(p['scope_identity_matched']) is not bool
                    or any(p[k] is not None and not _hash(p[k]) for k in
                           ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256'))
                    or not _hash(p['native_owner_hmac_sha256'])
                    or any(p[k] is not False for k in ('worker_connection_verified', 'output_delivery_verified', 'gpu_resource_release_verified'))
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or type(p['requests']) is not list or len(p['requests']) > 32
                    or any(type(item) is not dict or set(item) != {'native_request_hmac_sha256', 'state_present'}
                        or not _hash(item['native_request_hmac_sha256'])
                        or item['state_present'] is not None and type(item['state_present']) is not bool for item in p['requests'])):
                raise ValueError('SGLANG_REQUEST_IDENTITY_ASSIGNMENT_INVALID')
            if len({item['native_request_hmac_sha256'] for item in p['requests']}) != len(p['requests']):
                raise ValueError('SGLANG_REQUEST_IDENTITY_DUPLICATE_NATIVE_ID')
            binding = {k: p[k] for k in _BINDING}
            invocation = invocations.get(p['asgi_invocation_hmac_sha256'])
            if (not p['scope_identity_matched'] and any(p[k] is not None for k in
                    ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256'))
                    or p['scope_identity_matched'] and (invocation is None or invocation['closed']
                        or invocation['request'] != p['asgi_request_hmac_sha256'])):
                raise ValueError('SGLANG_REQUEST_IDENTITY_SCOPE_INVALID')
            used_sources.update(tokenizer_sources)
            qualified = p['source_verified'] and tokenizer_sources <= ready and p['scope_identity_matched'] and p['asgi_request_hmac_sha256'] is not None
            if not qualified:
                gaps.add('assignment_source_or_scope_unverified')
            operation = p['operation']
            if p['phase'] == 'CALL':
                if (operation in operations or operation in flow_calls or scheduler_parser
                        and (operation in scheduler_parser.calls or operation in scheduler_parser.copy_calls)):
                    raise ValueError('SGLANG_REQUEST_IDENTITY_OPERATION_REUSED')
                operations[operation] = {'binding': binding, 'requests': p['requests'], 'closed': False,
                                         'qualified': qualified, 'seq': seq, 'started_ns': timestamp}
            else:
                call = operations.get(operation)
                if (call is None or call['closed'] or call['binding'] != binding
                        or [r['native_request_hmac_sha256'] for r in call['requests']] !=
                           [r['native_request_hmac_sha256'] for r in p['requests']]):
                    raise ValueError('SGLANG_REQUEST_IDENTITY_OPERATION_INVALID')
                call['closed'] = True
                if p['phase'] == 'RETURN' and call['qualified'] and qualified:
                    for before, after in zip(call['requests'], p['requests'], strict=True):
                        if before['state_present'] is False and after['state_present'] is True:
                            assignments.append({**binding, 'native_request_hmac_sha256': after['native_request_hmac_sha256'],
                                'call_seq': call['seq'], 'return_seq': seq,
                                'started_ns': call['started_ns'], 'finished_ns': timestamp})
                        else:
                            gaps.add('new_state_transition_unverified')
                else:
                    gaps.add('assignment_call_raised_or_unbound')
                if not p['requests']:
                    gaps.add('native_request_identity_unobserved')
        elif event == 'SG_REQUEST_FLOW':
            if (not flow_enabled or set(p) != _FLOW_BINDING | {'phase', 'requests', 'asgi_context_closed'}
                    or type(p['point']) is not str or p['point'] not in _FLOW_POINTS or p['source_module'] != sensor.SOURCE_MODULE
                    or type(p['source_verified']) is not bool or not _integer(p['operation'], 1)
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or not _hash(p['native_owner_hmac_sha256'])
                    or any(p[k] is not None and not _hash(p[k]) for k in ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256'))
                    or any(p[k] is not None and type(p[k]) is not bool for k in ('abort_all', 'asgi_context_closed'))
                    or type(p['selection_complete']) is not bool or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or any(p[k] is not False for k in ('worker_connection_verified', 'output_delivery_verified', 'gpu_resource_release_verified'))
                    or type(p['requests']) is not list or len(p['requests']) > 32):
                raise ValueError('SGLANG_REQUEST_FLOW_ROW_INVALID')
            for item in p['requests']:
                if (type(item) is not dict or set(item) != {'native_request_hmac_sha256', 'state_present',
                        'native_state_hmac_sha256', 'abort_sent', 'output_finished'}
                        or not _hash(item['native_request_hmac_sha256'])
                        or any(item[k] is not None and type(item[k]) is not bool for k in ('state_present', 'abort_sent', 'output_finished'))
                        or (not _hash(item['native_state_hmac_sha256']) if item['state_present'] is True else item['native_state_hmac_sha256'] is not None)):
                    raise ValueError('SGLANG_REQUEST_FLOW_STATE_INVALID')
            invocation = invocations.get(p['asgi_invocation_hmac_sha256'])
            if p['asgi_invocation_hmac_sha256'] is None:
                if p['asgi_request_hmac_sha256'] is not None or p['asgi_context_closed'] is not None:
                    raise ValueError('SGLANG_REQUEST_FLOW_SCOPE_INVALID')
            elif (invocation is None or invocation['request'] != p['asgi_request_hmac_sha256']
                    or invocation['closed'] != p['asgi_context_closed']):
                raise ValueError('SGLANG_REQUEST_FLOW_SCOPE_INVALID')
            used_sources.update(tokenizer_sources)
            qualified = p['source_verified'] and tokenizer_sources <= ready
            if not qualified: gaps.add('request_flow_source_unverified')
            if not p['selection_complete'] or not p['requests']: gaps.add('request_flow_selection_incomplete')
            binding = {k: p[k] for k in _FLOW_BINDING}
            op = p['operation']
            if p['phase'] == 'CALL':
                parent = flow_calls.get(p['parent_operation'])
                if (op in operations or op in flow_calls or scheduler_parser
                        and (op in scheduler_parser.calls or op in scheduler_parser.copy_calls or op in scheduler_parser.budget_calls)
                        or p['parent_operation'] is not None and (not parent or parent['closed'])):
                    raise ValueError('SGLANG_REQUEST_FLOW_OPERATION_INVALID')
                flow_calls[op] = {'binding': binding, 'closed': False, 'requests': p['requests'],
                    'qualified': qualified, 'started_ns': timestamp, 'finished_ns': None, 'seq': seq}
            else:
                call = flow_calls.get(op)
                if (not call or call['closed'] or call['binding'] != binding or
                        [r['native_request_hmac_sha256'] for r in call['requests']] != [r['native_request_hmac_sha256'] for r in p['requests']]):
                    raise ValueError('SGLANG_REQUEST_FLOW_OPERATION_INVALID')
                call['closed'], call['finished_ns'] = True, timestamp
                flows.append({**p, 'requests_before': call['requests'], 'started_ns': call['started_ns'],
                    'finished_ns': timestamp, 'call_seq': call['seq'], 'return_seq': seq,
                    'source_pair_verified': qualified and call['qualified']})
                if p['phase'] == 'RAISE': gaps.add('request_flow_call_raised')
        elif event == 'SG_BUDGET_SOURCE':
            if scheduler_parser is None:raise ValueError('SGLANG_BUDGET_NOT_SELECTED')
            scheduler_parser.consume_budget(p,timestamp,seq,set(operations)|set(flow_calls),context)
        elif event == 'SG_BUDGET_GAP':
            from .sglang_reuse_a_scheduler_sensor import BUDGET_POINTS, REQUIRED as BUDGET_FLOW_POINTS
            if (scheduler_parser is None or set(p)!={'code','scope_sha256','point','operation'}
                    or p['code']!='BUDGET_SOURCE_INPUT_UNAVAILABLE' or not _hash(p['scope_sha256'])
                    or type(p['point']) is not str or p['point'] not in BUDGET_POINTS|BUDGET_FLOW_POINTS.keys() or not _integer(p['operation'],1)):
                raise ValueError('SGLANG_BUDGET_GAP_INVALID')
            gaps.add('budget_source_input_unavailable')
        elif event == 'SG_COPY_RECORD':
            if scheduler_parser is None: raise ValueError('SGLANG_COPY_RECORD_NOT_SELECTED')
            scheduler_parser.consume_copy_record(p, timestamp, seq, set(operations) | set(flow_calls))
        elif event == 'SG_SCHEDULER_FLOW':
            if scheduler_parser is None: raise ValueError('SGLANG_SCHEDULER_FLOW_NOT_SELECTED')
            scheduler_parser.consume(p, timestamp, seq, operations.keys() | flow_calls.keys())
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_REQUEST_IDENTITY_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED':
                gaps.add('sealed_cutoff_unverified')
        else:
            raise ValueError('SGLANG_REQUEST_IDENTITY_EVENT_UNSUPPORTED')
        rows.append(row)
    if not ended:
        gaps.add('recording_end_unobserved')
    if any(not entry['closed'] for entry in operations.values()):
        gaps.add('assignment_end_unobserved')
    if any(not entry['closed'] for entry in invocations.values()):
        gaps.add('asgi_end_unobserved')
    if any(not entry['closed'] for entry in flow_calls.values()): gaps.add('request_flow_end_unobserved')
    scheduler_pairs = []
    if scheduler_parser is not None:
        scheduler_pairs, scheduler_gaps = scheduler_parser.finish()
        gaps.update(scheduler_gaps)
        used_sources.update(scheduler_parser.used_sources)
    if not assignments and not scheduler_pairs:
        gaps.add('request_assignment_unobserved')
    if (not scheduler_enabled and ready != set(sources)) or scheduler_enabled and not used_sources <= ready:
        gaps.add('source_modules_incomplete')
    summary = {'schema': 'guard-sglang-request-identity-candidate-summary/2',
        'context': context, 'recording_closed': ended, 'assignments': assignments, 'asgi': asgi,
        'observed_assignment_count': len(assignments), 'gaps': sorted(gaps),
        'producer_authenticated': False, 'physical_process_binding_verified': False,
        'runtime_qualified': False, 'automatic_retry_verified': False, 'output_delivery_verified': False,
        'gpu_resource_release_verified': False, 'whole_check_complete': False}
    if flow_enabled:
        for row in flows:
            parent = flow_calls.get(row['parent_operation'])
            row['parent_encloses_call'] = bool(parent and parent['finished_ns'] is not None
                and parent['started_ns'] <= row['started_ns'] <= row['finished_ns'] <= parent['finished_ns'])
            if parent and not row['parent_encloses_call']: gaps.add('request_flow_parent_unverified')
        if not flows and not scheduler_pairs: gaps.add('request_native_flow_unobserved')
        summary.update(schema='guard-sglang-request-identity-candidate-summary/3', native_flow=flows,
            observed_native_flow_count=len(flows), gaps=sorted(gaps))
    if scheduler_enabled:
        summary.update(schema='guard-sglang-request-identity-candidate-summary/4',
            scheduler_copy_records=scheduler_parser.copy_records,
            scheduler_flow=scheduler_pairs, observed_scheduler_flow_count=len(scheduler_pairs),
            actual_worker_consumption_verified=False, gpu_completion_verified=False)
    if scheduler_parser is not None and scheduler_parser.budget_pairs:
        summary['budget_observations']=scheduler_parser.budget_pairs
    if send_event_rows:
        send_summaries={invocation:parser.finish() for invocation,parser in send_parsers.items()}
        for parsed in send_summaries.values():gaps.update(parsed['gaps'])
        summary['asgi_send_wait']=send_summaries
        summary['asgi_send_wait_events']=send_event_rows
        summary['gaps']=sorted(gaps)
    if options_parser is not None:
        summary['request_options']=options_parser.finish()
        summary['request_options_events']=options_event_rows
        gaps.update(summary['request_options']['gaps']);summary['gaps']=sorted(gaps)
    # This private parser's preparation/asset closure is distinct from legacy
    # host adapters; do not make an old common schema silently accept it.
    summary['schema']='guard-sglang-owned-a-request-identity-summary/1'
    if cohort is not None:
        if asgi and observed_scopes!=set(selections):gaps.add('selected_identity_cohort_asgi_unobserved')
        summary.update(cohort_observed_scope_sha256=sorted(observed_scopes),
            cohort_prepared_sha256=_cohort_hash(_cohort_canonical(prepared)),gaps=sorted(gaps))
    return rows, summary

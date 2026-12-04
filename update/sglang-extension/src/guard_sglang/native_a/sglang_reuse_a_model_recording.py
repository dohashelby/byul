"""Closed candidate wire: auth decisions do not imply final model lineage."""
import re

from guard.models import sha256_hex, canonical_json
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context, _integer
from .sglang_reuse_a_identity_recording import canonical
from .sglang_reuse_a_model_preparation import validate_session
from .sglang_reuse_a_model_sources import release
from . import sglang_reuse_a_model_selection_sensor as sensor

IDENTITY = {'point', 'source_module', 'operation', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
    'assignment_scope_matched', 'native_request_hmac_sha256', 'submitted_model', 'configured_model_hmac_sha256',
    'owner_hmac_sha256', 'tp_rank', 'pp_rank'}
RESULT = {'phase', 'source_verified', 'auth_allowed', 'selected_base_model', 'selected_adapter',
    'principal_identity_verified', 'final_model_identity_verified', 'worker_request_lineage_verified', 'gpu_execution_verified'}


def _hash(v):
    return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None


def _selection(v):
    if type(v) is not dict or set(v) != {'kind', 'hmac_sha256'} or type(v['kind']) is not str: return False
    values = v['hmac_sha256']
    return (type(values) is list and len(values) <= 64
        and (v['kind'] in {'unknown', 'none'} and values == []
            or v['kind'] == 'scalar' and len(values) == 1 and _hash(values[0])
            or v['kind'] == 'list' and all(x is None or _hash(x) for x in values)))


def _configuration_revision(value):
    if value is None:
        return True
    if (type(value) is not dict or set(value) != {'schema','observed_ns','model_config_revision',
            'hf_config_commit','hf_config_reference','approved_revision_binding_verified',
            'actual_weight_revision_verified','device_execution_verified'}
            or value['schema'] != 'guard-sglang-request-configuration-revision-candidate/1'
            or not _integer(value['observed_ns'])
            or value['hf_config_reference'] is not None and not _hash(value['hf_config_reference'])
            or any(value[k] is not False for k in ('approved_revision_binding_verified',
                'actual_weight_revision_verified','device_execution_verified'))):
        return False
    for name in ('model_config_revision','hf_config_commit'):
        item = value[name]
        if type(item) is not dict or set(item) != {'kind','hmac_sha256','git_commit'}:
            return False
        if type(item['kind']) is not str or item['kind'] not in {'absent','none','empty','unknown','opaque','git_commit'}:
            return False
        if item['kind'] in {'opaque','git_commit'}:
            if not _hash(item['hmac_sha256']):
                return False
        elif item['hmac_sha256'] is not None:
            return False
        if item['kind'] == 'git_commit':
            if type(item['git_commit']) is not str or re.fullmatch('[0-9a-f]{40}',item['git_commit']) is None:
                return False
        elif item['git_commit'] is not None:
            return False
    return True


def _supply_references(value):
    if type(value) is not dict or set(value) != {'before', 'after'}:
        return False
    keys = {'producer_asset_sha256','producer_session','slot','observed_ns',
        'status','model_reference','config_reference','model_object_hmac_sha256','read_only_lookup'}
    for v in value.values():
        if (type(v) is not dict or set(v) not in (keys, keys | {'configuration_revision'})
                or 'configuration_revision' in v and not _configuration_revision(v['configuration_revision'])
                or not _hash(v['producer_asset_sha256']) or type(v['producer_session']) is not str
                or re.fullmatch('[0-9a-f]{32}', v['producer_session']) is None
                or v['slot'] != 'supconsumption' or not _integer(v['observed_ns'])
                or v['read_only_lookup'] is not True
                or type(v['status']) is not str or v['status'] not in {
                    'producer_unobserved','reference_unobserved','reference_observed'}
                or any(v[k] is not None and not _hash(v[k]) for k in (
                    'model_reference','config_reference','model_object_hmac_sha256'))
                or (v['status'] == 'reference_observed') != (v['model_reference'] is not None)
                or v['status'] == 'producer_unobserved' and v['config_reference'] is not None):
            return False
    return (value['before']['observed_ns'] <= value['after']['observed_ns']
        and ('configuration_revision' in value['before']) == ('configuration_revision' in value['after']))


def parse_recording(raw, prepared):
    validate_session(prepared)
    sources = release(prepared['version'])
    modules = {p.removesuffix('.py').replace('/', '.'): v['sha256'] for p, v in sources['sources'].items()}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_MODEL_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_MODEL_RECORDING_BOUND')
    previous, timestamp, ended, context = '0' * 64, -1, False, None
    ready, gaps, rows, calls, pairs, invocations, asgi = set(), set(), [], {}, [], {}, []
    inventory_bound = None
    for seq, line in enumerate(lines):
        r = strict_json(line, limit=16384)
        if (type(r) is not dict or set(r) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(r['seq']) is not int or r['seq'] != seq or not _integer(r['monotonic_ns'])
                or r['monotonic_ns'] < timestamp or r['previous_sha256'] != previous
                or canonical(r) != line or type(r['event']) is not str or type(r['payload']) is not dict or ended):
            raise ValueError('SGLANG_MODEL_RECORDING_ROW_INVALID')
        previous, timestamp = sha256_hex(line), r['monotonic_ns']
        event, p = r['event'], r['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256',
                    'sensor_sha256', 'context', 'producer_authenticated', 'key_sha256', 'catalog_sha256'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE
                    or p['commit'] != sources['source_commit'] or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets']['model-selection-settings.json']['sha256']
                    or p['sensor_sha256'] != prepared['assets']['owned_a/sglang_reuse_a_model_selection_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][sensor.KEY_FILE]['sha256']
                    or p['catalog_sha256'] != sensor.CATALOG_SHA256 or p['producer_authenticated'] is not False
                    or not _context(p['context'])):
                raise ValueError('SGLANG_MODEL_RECORDING_BINDING_INVALID')
            context = p['context']
            selected = prepared['exact_selection_scope']
            if selected is not None and sha256_hex(canonical_json(context)) != selected['context_sha256']:
                raise ValueError('SGLANG_MODEL_EXACT_CONTEXT_UNMATCHED')
        elif event == 'MODULE':
            name, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(name) is not str or name not in modules or type(verified) is not bool
                    or verified and (set(p) not in (keys, keys | {'inherited'}) or p['source_sha256'] != modules[name]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}):
                raise ValueError('SGLANG_MODEL_MODULE_INVALID')
            if verified: ready.add(name)
            else: ready.discard(name); gaps.add('native_source_module_unverified')
        elif event == 'SG_MODEL_INVENTORY_BOUND':
            if (set(p) != {'point', 'source_module', 'source_verified', 'retained_call_limit',
                    'scope', 'auth_global_coverage_verified'} or p['point'] != 'auth.decide_request_auth'
                    or p['source_module'] != sensor.AUTH or type(p['source_verified']) is not bool
                    or type(p['retained_call_limit']) is not int or p['retained_call_limit'] != sensor.AUTH_INVENTORY_LIMIT
                    or p['scope'] != 'outside_selected_asgi' or p['auth_global_coverage_verified'] is not False
                    or inventory_bound is not None):
                raise ValueError('SGLANG_MODEL_INVENTORY_BOUND_INVALID')
            inventory_bound = {**p, 'seq': seq, 'monotonic_ns': timestamp,
                'source_module_verified': p['source_verified'] is True and sensor.AUTH in ready}
            gaps.add('unselected_auth_inventory_incomplete')
        elif event == 'SG_IDENTITY_ASGI':
            status_event = p.get('phase') == 'RESPONSE_START_SEND_RETURN'
            keys = {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'more_body', 'output_delivery_verified'}
            attempt_key='asgi_attempt_hmac_sha256'
            if attempt_key in p:
                keys=keys|{attempt_key}
            if (set(p) != keys | ({'http_status'} if status_event else set())
                    or attempt_key in p and (p.get('phase')!='APP_ENTER' or not _hash(p[attempt_key]))
                    or type(p['phase']) is not str or p['phase'] not in {'APP_ENTER', 'APP_RETURN', 'APP_RAISE', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN', 'RESPONSE_START_SEND_RETURN'}
                    or status_event and (type(p['http_status']) is not int or not 100 <= p['http_status'] <= 599)
                    or p['asgi_request_hmac_sha256'] is not None and not _hash(p['asgi_request_hmac_sha256'])
                    or not _hash(p['asgi_invocation_hmac_sha256']) or p['output_delivery_verified'] is not False
                    or (p['more_body'] is not None and type(p['more_body']) is not bool)
                    or p['phase'] != 'BODY_SEND_RETURN' and p['more_body'] is not None):
                raise ValueError('SGLANG_MODEL_ASGI_INVALID')
            i, phase = p['asgi_invocation_hmac_sha256'], p['phase']
            if phase == 'APP_ENTER':
                selected=prepared['exact_selection_scope']
                if selected is not None and not selected['window_ns']['start_ns']<=timestamp<=selected['window_ns']['end_ns']:
                    raise ValueError('SGLANG_MODEL_EXACT_WINDOW_UNMATCHED')
                if i in invocations: raise ValueError('SGLANG_MODEL_ASGI_REUSED')
                invocations[i] = {'rid': p['asgi_request_hmac_sha256'], 'closed': False,
                                  'attempt':p.get(attempt_key)}
            else:
                state = invocations.get(i)
                if not state or state['closed'] or state['rid'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_MODEL_ASGI_UNPAIRED')
                if phase in {'APP_RETURN', 'APP_RAISE'}: state['closed'] = True
            asgi.append({**p, 'seq': seq, 'monotonic_ns': timestamp})
        elif event == 'SG_MODEL_CALL':
            if (set(p) - {'asgi_context_active','worker_request_binding','selected_model_code','supply_model_references'} != IDENTITY | RESULT
                    or 'asgi_context_active' in p and type(p['asgi_context_active']) is not bool
                    or type(p['point']) is not str or p['point'] not in sensor.POINT_MODULES
                    or p['source_module'] != sensor.POINT_MODULES[p['point']] or not _integer(p['operation'], 1)
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or type(p['source_verified']) is not bool or type(p['assignment_scope_matched']) is not bool
                    or any(p[k] is not False for k in ('principal_identity_verified', 'final_model_identity_verified',
                        'worker_request_lineage_verified', 'gpu_execution_verified'))
                    or any(p[k] is not None and not _hash(p[k]) for k in ('asgi_request_hmac_sha256',
                        'asgi_invocation_hmac_sha256', 'configured_model_hmac_sha256', 'owner_hmac_sha256'))
                    or any(p[k] is not None and (type(p[k]) is not int or not 0 <= p[k] <= 63) for k in ('tp_rank', 'pp_rank'))
                    or type(p['native_request_hmac_sha256']) is not list or len(p['native_request_hmac_sha256']) > 64
                    or any(not _hash(x) for x in p['native_request_hmac_sha256'])
                    or any(p[k] is not None and not _selection(p[k]) for k in ('submitted_model', 'selected_base_model', 'selected_adapter'))
                    or p['auth_allowed'] is not None and type(p['auth_allowed']) is not bool):
                raise ValueError('SGLANG_MODEL_CALL_INVALID')
            if 'supply_model_references' in p and (p['source_module'] != sensor.RUNNER
                    or p['phase'] == 'CALL' or 'worker_request_binding' not in p
                    or not _supply_references(p['supply_model_references'])):
                raise ValueError('SGLANG_MODEL_SUPPLY_REFERENCE_INVALID')
            if 'selected_model_code' in p:
                # Import here: the shared validator itself uses this module's
                # hash predicate. No parallel code schema or weaker validation.
                from .sglang_reuse_a_input_recording import _selected_code
                if (p['source_module'] != sensor.RUNNER or p['phase'] == 'CALL'
                        or 'worker_request_binding' not in p or not _selected_code(p['selected_model_code'])):
                    raise ValueError('SGLANG_MODEL_SELECTED_CODE_INVALID')
            if 'worker_request_binding' in p:
                binding = p['worker_request_binding']
                if (p['source_module'] not in {sensor.WORKER,sensor.RUNNER}
                        or type(binding) is not dict or set(binding) != {'schema','worker_operation',
                            'batch_hmac_sha256','native_request_hmac_sha256','model_revision_verified','device_execution_verified'}
                        or binding['schema'] != 'guard-sglang-model-worker-request-boundary/1'
                        or not _integer(binding['worker_operation'],1) or not _hash(binding['batch_hmac_sha256'])
                        or type(binding['native_request_hmac_sha256']) is not list
                        or not 1 <= len(binding['native_request_hmac_sha256']) <= 32
                        or any(not _hash(v) for v in binding['native_request_hmac_sha256'])
                        or len(set(binding['native_request_hmac_sha256'])) != len(binding['native_request_hmac_sha256'])
                        or binding['model_revision_verified'] is not False or binding['device_execution_verified'] is not False
                        or p['source_module'] == sensor.WORKER and binding['worker_operation'] != p['operation']):
                    raise ValueError('SGLANG_MODEL_WORKER_BOUNDARY_INVALID')
            point, phase = p['point'], p['phase']
            selector = p['source_module'] == sensor.SELECTOR
            assignment = p['source_module'] == sensor.TOKENIZER
            if (not selector and p['submitted_model'] is not None
                    or (not selector or phase != 'RETURN') and p['selected_adapter'] is not None
                    or (point != 'OpenAIServingBase._parse_model_parameter' or phase != 'RETURN') and p['selected_base_model'] is not None
                    or (point != 'auth.decide_request_auth' or phase != 'RETURN') and p['auth_allowed'] is not None
                    or not assignment and (p['assignment_scope_matched'] or p['native_request_hmac_sha256'])
                    or p['assignment_scope_matched'] and (p['asgi_request_hmac_sha256'] is None or p['asgi_invocation_hmac_sha256'] is None)
                    or p['asgi_invocation_hmac_sha256'] is None and p['asgi_request_hmac_sha256'] is not None):
                raise ValueError('SGLANG_MODEL_POINT_FIELDS_INVALID')
            invocation = p['asgi_invocation_hmac_sha256']
            active = p.get('asgi_context_active', invocation is not None)
            if invocation is not None:
                state = invocations.get(invocation)
                if not state or state['closed'] and active or state['rid'] != p['asgi_request_hmac_sha256']:
                    raise ValueError('SGLANG_MODEL_CALL_ASGI_UNBOUND')
                if not active: gaps.add('native_call_outlived_active_asgi_context')
            elif active:
                raise ValueError('SGLANG_MODEL_CALL_ASGI_UNBOUND')
            identity = {k: p[k] for k in IDENTITY}
            if 'worker_request_binding' in p: identity['worker_request_binding'] = p['worker_request_binding']
            qualified = p['source_verified'] and p['source_module'] in ready and (not assignment or sensor.IO in ready)
            if 'worker_request_binding' in p: qualified = qualified and {sensor.WORKER,sensor.BATCH,sensor.RUNNER} <= ready
            if not qualified: gaps.add('native_call_source_unverified')
            if phase == 'CALL':
                if p['operation'] in calls: raise ValueError('SGLANG_MODEL_CALL_REUSED')
                calls[p['operation']] = {'identity': identity, 'closed': False, 'source': qualified,
                    'active': active, 'seq': seq, 'stamp': timestamp}
            else:
                c = calls.get(p['operation'])
                if not c or c['closed'] or c['identity'] != identity: raise ValueError('SGLANG_MODEL_CALL_UNPAIRED')
                if 'supply_model_references' in p and not (
                        c['stamp'] <= p['supply_model_references']['before']['observed_ns']
                        <= p['supply_model_references']['after']['observed_ns'] <= timestamp):
                    raise ValueError('SGLANG_MODEL_SUPPLY_REFERENCE_CLOCK_INVALID')
                if 'supply_model_references' in p:
                    revisions = [p['supply_model_references'][name].get('configuration_revision')
                        for name in ('before','after')]
                    if any(v is not None and not c['stamp'] <= v['observed_ns'] <= timestamp for v in revisions):
                        raise ValueError('SGLANG_MODEL_CONFIGURATION_REVISION_CLOCK_INVALID')
                    if all(v is not None for v in revisions) and revisions[0]['observed_ns'] > revisions[1]['observed_ns']:
                        raise ValueError('SGLANG_MODEL_CONFIGURATION_REVISION_CLOCK_INVALID')
                if 'selected_model_code' in p and any(
                        row['entered_ns'] < c['stamp'] or row['entered_ns'] > timestamp
                        or row['return_event_ns'] is not None and row['return_event_ns'] > timestamp
                        for row in p['selected_model_code']['python_calls']):
                    raise ValueError('SGLANG_MODEL_SELECTED_CODE_CLOCK_INVALID')
                c['closed'] = True
                pairs.append({**p, 'started_ns': c['stamp'], 'finished_ns': timestamp,
                    'call_seq': c['seq'], 'return_seq': seq, 'source_pair_verified': c['source'] and qualified,
                    'asgi_active_through_call': c['active'] and active})
                if phase != 'RETURN': gaps.add('native_call_raised')
        elif event == 'END':
            if (set(p) != {'reason'} or type(p['reason']) is not str
                    or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}):
                raise ValueError('SGLANG_MODEL_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else: raise ValueError('SGLANG_MODEL_EVENT_UNSUPPORTED')
        rows.append(r)
    if not ended: gaps.add('recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('native_call_end_unobserved')
    if any(not i['closed'] for i in invocations.values()): gaps.add('asgi_end_unobserved')
    return rows, {'schema': 'guard-sglang-model-selection-summary/1', 'context': context,
        'recording_closed': ended, 'calls': pairs, 'asgi': asgi, 'gaps': sorted(gaps),
        'unselected_auth_inventory_boundary': inventory_bound,
        'physical_process_binding_verified': False, 'producer_authenticated': False,
        'principal_identity_verified': False, 'final_model_identity_verified': False,
        'worker_request_lineage_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

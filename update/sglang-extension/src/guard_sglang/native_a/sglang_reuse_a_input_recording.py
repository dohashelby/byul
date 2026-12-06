"""Closed async input metadata; structural correspondence is not token equality."""
import re
from guard.models import sha256_hex, canonical_json
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context, _integer
from .sglang_reuse_a_identity_recording import canonical
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_input_preparation import validate_session
from .sglang_reuse_a_input_sources import release
from . import sglang_reuse_a_input_path_sensor as sensor

IDENTITY = {'point', 'source_module', 'operation', 'parent_operation', 'asgi_request_hmac_sha256',
    'asgi_invocation_hmac_sha256', 'scope_identity_matched', 'owner_hmac_sha256'}
EXTRA = {'phase', 'source_verified', 'asgi_context_active', 'state', 'token_values_observed',
    'final_code_identity_verified', 'actual_worker_consumption_verified'}


def _optional_hash(v): return v is None or _hash(v)


def _class(v):
    return v is None or type(v) is dict and set(v) == {'module_hmac_sha256', 'name_hmac_sha256'} and all(_optional_hash(x) for x in v.values())


def _selected_code(v):
    wrapper_keys = {'forward_wrapper_depth', 'outer_wrapper_execution_verified'}
    if (type(v) is not dict or set(v) - wrapper_keys - {'model_object_hmac_sha256'} != {'status','module','class_name','source_sha256','source_bytes',
            'code_sha256','loaded_source_code_match','python_calls','profile_hook_added','profile_hook_restored',
            'captured_calls_truncated','actual_gpu_execution_verified','approved_revision_binding_verified'}
            or set(v) & wrapper_keys not in (set(), wrapper_keys)
            or 'forward_wrapper_depth' in v and (v['outer_wrapper_execution_verified'] is not False
                or v['forward_wrapper_depth'] is not None and
                    (type(v['forward_wrapper_depth']) is not int or not 0 <= v['forward_wrapper_depth'] <= 8))
            or type(v['status']) is not str or v['status'] not in {'selected_code_unavailable','loaded_source_code_mismatch',
                'python_forward_unobserved','existing_profile_hook','profile_observer_gap','profile_hook_changed',
                'selected_source_changed','python_forward_observed','profile_finalization_gap'}
            or any(type(v[k]) is not bool for k in ('loaded_source_code_match','profile_hook_added',
                                                  'profile_hook_restored','captured_calls_truncated'))
            or v['actual_gpu_execution_verified'] is not False or v['approved_revision_binding_verified'] is not False
            or any(not _optional_hash(v[k]) for k in ('source_sha256','code_sha256'))
            or 'model_object_hmac_sha256' in v and not _optional_hash(v['model_object_hmac_sha256'])
            or v['module'] is not None and (type(v['module']) is not str or len(v['module'])>256
                or re.fullmatch(r'sglang\.srt\.models(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+',v['module']) is None)
            or v['class_name'] is not None and (type(v['class_name']) is not str or not v['class_name'].isidentifier() or len(v['class_name'])>256)
            or v['source_bytes'] is not None and (not _integer(v['source_bytes'],1) or v['source_bytes']>1024**2)
            or type(v['python_calls']) is not list or len(v['python_calls'])>8):
        return False
    if v['loaded_source_code_match'] and any(v[k] is None for k in ('source_sha256','code_sha256','module','class_name','source_bytes')):
        return False
    for row in v['python_calls']:
        if (type(row) is not dict or set(row) != {'entered_ns','return_event_ns','input_object_hmac_sha256','forward_batch_hmac_sha256'}
                or not _integer(row['entered_ns']) or row['return_event_ns'] is not None and
                    (not _integer(row['return_event_ns']) or row['return_event_ns'] < row['entered_ns'])
                or not _optional_hash(row['input_object_hmac_sha256']) or not _optional_hash(row['forward_batch_hmac_sha256'])):
            return False
    return True


def _state(s):
    if (type(s) is not dict or set(s) - {'final_model_input', 'selected_model_code','graph_launch','native_membership_binding'} != {'object_hmac_sha256', 'input', 'native_request_hmac_sha256',
            'code_field_presence', 'tokenizer_class', 'returned_class'} or not _optional_hash(s['object_hmac_sha256'])
            or type(s['native_request_hmac_sha256']) is not list or len(s['native_request_hmac_sha256']) > 64
            or any(not _hash(x) for x in s['native_request_hmac_sha256'])
            or not _class(s['tokenizer_class']) or not _class(s['returned_class'])): return False
    if 'selected_model_code' in s and not _selected_code(s['selected_model_code']): return False
    if 'native_membership_binding' in s:
        m = s['native_membership_binding']
        if (type(m) is not dict or set(m) != {'scope_sha256','record_sha256','producer_authenticated'}
                or not _hash(m['scope_sha256']) or not _hash(m['record_sha256'])
                or m['producer_authenticated'] is not False):return False
    if 'final_model_input' in s:
        f = s['final_model_input']
        if (type(f) is not dict or set(f) != {'forward_batch_hmac_sha256', 'input_object_hmac_sha256',
                'positions_object_hmac_sha256', 'worker_request_object_hmac_sha256', 'boundary',
                'token_values_observed', 'cuda_graph_physical_input_verified', 'device_execution_verified'}
                or not _hash(f['forward_batch_hmac_sha256'])
                or any(not _optional_hash(f[k]) for k in ('input_object_hmac_sha256', 'positions_object_hmac_sha256',
                                                        'worker_request_object_hmac_sha256'))
                or type(f['boundary']) is not str or f['boundary'] not in {'model_runner_argument','graph_runner_argument','graph_backend_argument','eager_load_argument','eager_load_return'}
                or any(f[k] is not False for k in ('token_values_observed', 'cuda_graph_physical_input_verified', 'device_execution_verified'))):
            return False
    if 'graph_launch' in s:
        g=s['graph_launch']
        if (type(g) is not dict or set(g) != {'model_forward_operation','source_forward_batch_hmac_sha256',
                'boundary_kind','graph_buffer_contents_verified','device_execution_verified','token_values_equal_verified'}
                or not _integer(g['model_forward_operation'],1) or not _hash(g['source_forward_batch_hmac_sha256'])
                or type(g['boundary_kind']) is not str or g['boundary_kind'] not in {'runner_execute','full_backend_replay'}
                or any(g[k] is not False for k in ('graph_buffer_contents_verified','device_execution_verified','token_values_equal_verified'))):return False
    i, code = s['input'], s['code_field_presence']
    return (type(i) is dict and set(i) == {'kind', 'length', 'object_hmac_sha256'} and type(i['kind']) is str
        and (i['kind'] == 'none' and i['length'] is i['object_hmac_sha256'] is None
            or i['kind'] == 'unknown' and i['length'] is None and _hash(i['object_hmac_sha256'])
            or i['kind'] in {'list', 'array'} and _integer(i['length']) and _hash(i['object_hmac_sha256']))
        and type(code) is dict and set(code) == {'code_revision', 'mm_processor_kwargs.code_revision'}
        and type(code['code_revision']) is bool
        and (code['mm_processor_kwargs.code_revision'] is None or type(code['mm_processor_kwargs.code_revision']) is bool))


def parse_recording(raw, prepared):
    validate_session(prepared)
    selections={sha256_hex(canonical_json(value)):value
                for value in prepared.get('cohort_selection_scopes',{}).values()}
    if prepared.get('exact_selection_scope') is not None:
        selected=prepared['exact_selection_scope'];selections[sha256_hex(canonical_json(selected))]=selected
    release_row = release(prepared['version'])
    sources = {p.removesuffix('.py').replace('/', '.'): v['sha256'] for p, v in release_row['sources'].items()}
    if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_INPUT_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048: raise ValueError('SGLANG_INPUT_RECORDING_BOUND')
    previous, stamp, ended, context = '0' * 64, -1, False, None
    ready, rows, calls, pairs, asgi, invocations, gaps = set(), [], {}, [], [], {}, set()
    code_schemas=[];module_codes={}
    code_feature_site=None;code_features=[]
    settings, filename = sensor.session_paths(prepared['slot'])
    for seq, line in enumerate(lines):
        r = strict_json(line, limit=16384)
        if (type(r) is not dict or set(r) != {'seq', 'event', 'monotonic_ns', 'previous_sha256', 'payload'}
                or type(r['seq']) is not int or r['seq'] != seq or not _integer(r['monotonic_ns'])
                or r['monotonic_ns'] < stamp or r['previous_sha256'] != previous or canonical(r) != line
                or type(r['event']) is not str or type(r['payload']) is not dict or ended):
            raise ValueError('SGLANG_INPUT_ROW_INVALID')
        previous, stamp = sha256_hex(line), r['monotonic_ns']
        event, p = r['event'], r['payload']
        if seq == 0:
            if (event != 'START' or set(p) != {'schema', 'profile', 'commit', 'session', 'settings_sha256', 'sensor_sha256',
                    'context', 'producer_authenticated', 'slot', 'key_sha256', 'catalog_sha256'}
                    or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE or p['commit'] != release_row['source_commit']
                    or p['session'] != prepared['session'] or p['slot'] != prepared['slot']
                    or p['settings_sha256'] != prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['owned_a/sglang_reuse_a_input_path_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][filename]['sha256'] or p['catalog_sha256'] != sensor.CATALOG_SHA256
                    or p['producer_authenticated'] is not False or not _context(p['context'])):
                raise ValueError('SGLANG_INPUT_BINDING_INVALID')
            context = p['context']
        elif event == 'MODULE':
            name, verified = p.get('module'), p.get('verified')
            keys = {'module', 'verified', 'source_sha256', 'code_sha256'}
            if (type(name) is not str or name not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys, keys | {'inherited'}) or p['source_sha256'] != sources[name]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module', 'verified'}): raise ValueError('SGLANG_INPUT_MODULE_INVALID')
            if verified: ready.add(name);module_codes[name]=p['code_sha256']
            else: ready.discard(name);module_codes.pop(name,None);gaps.add('source_module_unverified')
        elif event=='SG_CODE_SCHEMA':
            from .sglang_reuse_a_code_schema import validate_code_request_schema,CLASSES
            name=p.get('module')
            if (prepared['slot']!='sup08' or type(name) is not str or name not in CLASSES
                    or name not in ready or p.get('code_sha256')!=module_codes.get(name)):
                raise ValueError('SGLANG_CODE_SCHEMA_SOURCE_UNMATCHED')
            validate_code_request_schema(p,version=prepared['version'],source_sha256=sources[name])
            code_schemas.append(p)
        elif event=='SG_CODE_FEATURE_GAP':
            if prepared['slot']!='sup08' or p!={'reason':'source_or_tool_unavailable'}:
                raise ValueError('SGLANG_CODE_FEATURE_GAP_INVALID')
            gaps.add('code_feature_source_or_tool_unavailable')
        elif event=='SG_CODE_FEATURE_SITE':
            from .sglang_reuse_a_code_feature import validate_feature_site_descriptor
            if prepared['slot']!='sup08' or sensor.TOKENIZER not in ready or code_feature_site is not None:
                raise ValueError('SGLANG_CODE_FEATURE_SOURCE_UNMATCHED')
            code_feature_site=validate_feature_site_descriptor(p,version=prepared['version'])
        elif event=='SG_CODE_FEATURE_SNAPSHOT':
            from .sglang_reuse_a_code_feature import review_code_feature_snapshots
            if prepared['slot']!='sup08' or code_feature_site is None or sensor.TOKENIZER not in ready:
                raise ValueError('SGLANG_CODE_FEATURE_SOURCE_UNMATCHED')
            review_code_feature_snapshots([*code_features,p],code_feature_site,version=prepared['version'],scopes={str(n):s for n,s in enumerate(selections.values())})
            call=calls.get(p['operation']);inv=invocations.get(p['asgi_invocation_hmac_sha256'])
            if (p['context']!=context or not call or call['closed'] or not call['source'] or not call['active']
                    or call['identity']['point']!='TokenizerManager._validate_one_request'
                    or call['identity']['asgi_request_hmac_sha256']!=p['asgi_request_hmac_sha256']
                    or call['identity']['asgi_invocation_hmac_sha256']!=p['asgi_invocation_hmac_sha256']
                    or not inv or inv['closed'] or inv['selection_scope_sha256']!=p['scope_sha256']
                    or not call['started_ns']<=p['monotonic_ns']<=stamp):
                raise ValueError('SGLANG_CODE_FEATURE_REQUEST_UNMATCHED')
            code_features.append(p)
        elif event == 'SG_IDENTITY_ASGI':
            status_event = p.get('phase') == 'RESPONSE_START_SEND_RETURN'
            keys = {'phase', 'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'more_body', 'output_delivery_verified'}
            attempt_key = 'asgi_attempt_hmac_sha256'
            scope_key = 'selection_scope_sha256'
            if attempt_key in p:
                keys = keys | {attempt_key}
            if scope_key in p:
                keys = keys | {scope_key}
            if (set(p) != keys | ({'http_status'} if status_event else set())
                    or attempt_key in p and (p.get('phase') != 'APP_ENTER' or not _hash(p[attempt_key]))
                    or scope_key in p and (p.get('phase') != 'APP_ENTER' or not _hash(p[scope_key]))
                    or type(p['phase']) is not str or p['phase'] not in {'APP_ENTER', 'APP_RETURN', 'APP_RAISE', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN', 'RESPONSE_START_SEND_RETURN'}
                    or status_event and (type(p['http_status']) is not int or not 100 <= p['http_status'] <= 599)
                    or not _optional_hash(p['asgi_request_hmac_sha256']) or not _hash(p['asgi_invocation_hmac_sha256'])
                    or p['output_delivery_verified'] is not False or p['more_body'] is not None and type(p['more_body']) is not bool
                    or p['phase'] != 'BODY_SEND_RETURN' and p['more_body'] is not None): raise ValueError('SGLANG_INPUT_ASGI_INVALID')
            i, phase = p['asgi_invocation_hmac_sha256'], p['phase']
            if phase == 'APP_ENTER':
                selected = prepared.get('exact_selection_scope')
                if prepared.get('cohort_selection_scopes') is not None:
                    selected=selections.get(p.get(scope_key))
                    if selected is None:raise ValueError('SGLANG_INPUT_COHORT_SCOPE_UNMATCHED')
                elif scope_key in p:
                    raise ValueError('SGLANG_INPUT_COHORT_SCOPE_UNMATCHED')
                if selected is not None and sha256_hex(canonical_json(context)) != selected['context_sha256']:
                    raise ValueError('SGLANG_INPUT_EXACT_CONTEXT_UNMATCHED')
                if selected is not None and not selected['window_ns']['start_ns'] <= stamp <= selected['window_ns']['end_ns']:
                    raise ValueError('SGLANG_INPUT_EXACT_WINDOW_UNMATCHED')
                if i in invocations: raise ValueError('SGLANG_INPUT_ASGI_REUSED')
                invocations[i] = {'rid': p['asgi_request_hmac_sha256'], 'closed': False,
                                  'selection_scope_sha256':p.get(scope_key)}
            else:
                state = invocations.get(i)
                if not state or state['closed'] or state['rid'] != p['asgi_request_hmac_sha256']: raise ValueError('SGLANG_INPUT_ASGI_UNPAIRED')
                if phase in {'APP_RETURN', 'APP_RAISE'}: state['closed'] = True
            asgi.append({**p, 'seq': seq, 'monotonic_ns': stamp})
        elif event == 'SG_INPUT_CALL':
            if (set(p) != IDENTITY | EXTRA or type(p['point']) is not str or p['point'] not in sensor.POINT_MODULES
                    or p['source_module'] != sensor.POINT_MODULES[p['point']] or not _integer(p['operation'], 1)
                    or p['point'] in sensor.TRANSFER_POINTS and prepared['slot'] not in {'req08', 'sup08'}
                    or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                    or any(type(p[k]) is not bool for k in ('source_verified', 'asgi_context_active', 'scope_identity_matched'))
                    or any(not _optional_hash(p[k]) for k in ('asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'owner_hmac_sha256'))
                    or not _state(p['state']) or any(p[k] is not False for k in ('token_values_observed',
                        'final_code_identity_verified', 'actual_worker_consumption_verified'))): raise ValueError('SGLANG_INPUT_CALL_INVALID')
            phase, invocation = p['phase'], p['asgi_invocation_hmac_sha256']
            membership = p['state'].get('native_membership_binding')
            if membership is not None:
                if (p['point'] not in sensor.TRANSFER_POINTS or membership['scope_sha256'] not in selections):
                    raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SCOPE_UNMATCHED')
                if (invocation is not None and prepared.get('cohort_selection_scopes') is not None
                        and invocations.get(invocation,{}).get('selection_scope_sha256')!=membership['scope_sha256']):
                    raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SCOPE_UNMATCHED')
            if (invocation is None and (p['asgi_request_hmac_sha256'] is not None or p['asgi_context_active'])
                    or p['scope_identity_matched'] and (p['source_module'] not in {sensor.CHAT, sensor.COMPLETION} or invocation is None)
                    or p['point'] in sensor.TRANSFER_POINTS and len(p['state']['native_request_hmac_sha256']) != 1
                    or p['point'] in sensor.SCHEDULER_POINTS and invocation is not None
                    or p['point'] == sensor.SEND and invocation is None
                    or ('final_model_input' in p['state']) != (p['point'] in {sensor.MODEL_FORWARD, sensor.EAGER_LOAD} or p['point'] in sensor.GRAPH_POINTS)
                    or ('graph_launch' in p['state']) != (p['point'] in sensor.GRAPH_POINTS)
                    or p['point'] in sensor.GRAPH_POINTS and prepared['slot'] not in {'req08','sup08'}
                    or 'final_model_input' in p['state'] and p['state']['final_model_input']['boundary'] != (
                        ('eager_load_return' if phase == 'RETURN' else 'eager_load_argument') if p['point']==sensor.EAGER_LOAD else
                        'graph_backend_argument' if p['point']=='FullCudaGraphBackend.replay' else
                        'graph_runner_argument' if p['point'] in sensor.GRAPH_POINTS else 'model_runner_argument')
                    or 'selected_model_code' in p['state'] and (p['point'] != sensor.MODEL_FORWARD
                        or prepared['slot'] not in {'req08', 'sup08'} or phase == 'CALL')
                    or p['state']['returned_class'] is not None and (p['point'] != 'tokenizer_manager.get_processor_wrapper' or phase != 'RETURN')):
                raise ValueError('SGLANG_INPUT_POINT_FIELDS_INVALID')
            state = invocations.get(invocation)
            if invocation is not None and (not state or state['rid'] != p['asgi_request_hmac_sha256']): raise ValueError('SGLANG_INPUT_CALL_ASGI_UNBOUND')
            if p['asgi_context_active'] and state['closed']: raise ValueError('SGLANG_INPUT_CLOSED_CONTEXT_CLAIM')
            if invocation is not None and not p['asgi_context_active']: gaps.add('native_call_outlived_active_asgi_context')
            identity = {k: p[k] for k in IDENTITY}
            qualified = p['source_verified'] and p['source_module'] in ready
            if p['state']['native_request_hmac_sha256'] and sensor.IO not in ready: qualified = False
            if p['point'] in {sensor.BUILD_REQ, sensor.WORKER_FORWARD, sensor.MODEL_FORWARD} and sensor.SCHEDULE_BATCH not in ready:
                qualified = False
            if (p['point'] in {sensor.MODEL_FORWARD, sensor.EAGER_LOAD} or p['point'] in sensor.GRAPH_POINTS) and sensor.FORWARD_BATCH not in ready:
                qualified = False
            if not qualified: gaps.add('native_call_source_unverified')
            if phase == 'CALL':
                parent = calls.get(p['parent_operation'])
                if p['operation'] in calls or p['parent_operation'] is not None and (not parent or parent['closed']):
                    raise ValueError('SGLANG_INPUT_OPERATION_INVALID')
                calls[p['operation']] = {'identity': identity, 'closed': False, 'state': p['state'], 'source': qualified,
                    'active': p['asgi_context_active'], 'seq': seq, 'started_ns': stamp, 'finished_ns': None}
            else:
                c = calls.get(p['operation'])
                if not c or c['closed'] or c['identity'] != identity: raise ValueError('SGLANG_INPUT_CALL_UNPAIRED')
                if 'selected_model_code' in p['state'] and any(
                        row['entered_ns'] < c['started_ns'] or row['entered_ns'] > stamp
                        or row['return_event_ns'] is not None and row['return_event_ns'] > stamp
                        for row in p['state']['selected_model_code']['python_calls']):
                    raise ValueError('SGLANG_SELECTED_CODE_CLOCK_INVALID')
                c['closed'], c['finished_ns'] = True, stamp
                pairs.append({**p, 'state_before': c['state'], 'started_ns': c['started_ns'], 'finished_ns': stamp,
                    'call_seq': c['seq'], 'return_seq': seq, 'source_pair_verified': c['source'] and qualified,
                    'asgi_active_through_call': c['active'] and p['asgi_context_active']})
                if phase != 'RETURN': gaps.add('native_call_raised')
        elif event == 'END':
            if set(p) != {'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED', 'PROCESS_EXIT', 'BOUND_REACHED', 'CONTROL_UNAVAILABLE'}:
                raise ValueError('SGLANG_INPUT_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('sealed_cutoff_unverified')
        else: raise ValueError('SGLANG_INPUT_EVENT_UNSUPPORTED')
        rows.append(r)
    for p in pairs:
        parent = calls.get(p['parent_operation'])
        p['parent_encloses_call'] = bool(parent and parent['finished_ns'] is not None and parent['started_ns'] <= p['started_ns'] <= p['finished_ns'] <= parent['finished_ns'])
        if parent and not p['parent_encloses_call']: gaps.add('native_parent_did_not_enclose_child')
    if not ended: gaps.add('recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('native_call_end_unobserved')
    if any(not i['closed'] for i in invocations.values()): gaps.add('asgi_end_unobserved')
    return rows, {'schema': 'guard-sglang-input-path-summary/1', 'context': context, 'recording_closed': ended,
        'calls': pairs, 'asgi': asgi, 'code_request_schemas':code_schemas,
        'code_feature_site':code_feature_site,'code_feature_snapshots':code_features,
        'gaps': sorted(gaps), 'physical_process_binding_verified': False,
        'producer_authenticated': False, 'token_values_observed': False, 'actual_worker_consumption_verified': False,
        'final_code_identity_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}

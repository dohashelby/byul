"""Closed hash-chain parsing for supply metadata; no security scope promotion."""
import hashlib
import json
import re
import stat

from guard.runtime.bounded import strict_json
from .supply import release, validate_supply_receipt as validate_session
from . import sensor
from .backend_records import sglang_reuse_b_backend
from .renderer_consumption import valid_provenance
from .reader_parent_results import valid_monitor as valid_parent_monitor,valid_event as valid_parent_event

PARENT_RESULT_SENSORS=frozenset({'30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4','fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e','53560a1c681874283616575bd1d1feaad325ad35239ccc750efa71c0be4044f2','00a021ee10242865a6f1f5905723830bebfd7cffbf2d7b9eaae2631a7f77b596',
    '40da92270c24914b547fb2eda1134d36724eeb90ed39f0bf54749bb8e2d3e219'})

FLAGS = {'gpu_completion_verified', 'whole_scope_complete'}
IDENTITY = {'point', 'source_module', 'operation', 'parent_operation', 'source_verified',
            'input_path_hmac_sha256', 'supply_slot', 'reader_constructor', *FLAGS}
FIELDS = IDENTITY | {'phase', 'returned_none', 'result_path_hmac_sha256', 'expected_reader_type'}
FILE_FIELDS = {'input_file_before','input_file_after','result_file_after','reader_object_hmac_sha256'}
READER_CALLSITE = {'reader_callsite'}
CONSUMPTION_FIELDS = {'point','source_module','source_verified','source_sha256','body_code_sha256',
    'operation','owner_hmac_sha256','python_flags','owned_model_input','file_before','file_after',
    'selected_template_sha256','profile_hook_installed','profile_hook_restored','body_calls','body_exits',
    'json_file_parses','phase','file_bytes_consumed_verified','gpu_completion_verified',
    'renderer_calls','renderer_returns','renderer_body_code_sha256','renderer_dependency_source_verified'}
CONFIG_REFERENCE = {'config_reference_hmac_sha256'}
DERIVATION_FIELDS = {'dependencies_verified','get_config_calls','get_config_returns','file_parses_in_get_config',
    'get_config_result_reference','deepcopy_calls','deepcopy_returns','deepcopy_input_reference',
    'deepcopy_output_reference','assigned_hf_config_reference'}
WORKER_FIELDS = {'hf_config_reference_before','hf_config_reference_after','config_fields_before','config_fields_after'}
MODEL_FIELDS = {'model_reference_before','model_reference_after','model_class_before','model_class_after'}
BODY_BOUNDARY = {'python_load_body_boundary'}
BODY_RUNTIME = {'python_load_body_runtime_support'}
RECEIVER_FIELDS = {'receiver_reference','receiver_class'}
MODEL_FIELD_REFERENCES={'config_reference','stored_config_reference','model_reference','model_config_reference',
    'model_stored_config_reference','stored_model_reference','stored_embedding_reference'}
MODEL_FIELD_KEYS=MODEL_FIELD_REFERENCES|{'dependencies_verified','config_fields','model_calls','model_returns',
    'embedding_inputs','truncated','device_allocation_verified','field_enforcement_verified'}
READER_PROFILE_FIELDS={'profile_owner_scope_hmac_sha256','profile_callback_registered'}
READER_NATIVE_FIELDS={'scope_operation','operation','source_module','source_sha256','caller_code_sha256',
    'caller_qualname_sha256','thread_id','instruction_offset','method','operand','reader_object_hmac_sha256',
    'native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified','phase'}
WORKER_CONFIG_FIELDS = {'point','source_module','source_verified','source_sha256','body_code_sha256',
    'operation','owner_hmac_sha256','config_reference_before','config_reference_after','phase',
    'gpu_completion_verified','config_values_collected','actual_worker_body_execution_verified'}
READER_TASK_FIELDS={'scope_operation','task_operation','parent_task_operation','source_module','source_sha256',
    'task_code_sha256','task_qualname_sha256','thread_id','source_verified','future_parent_verified',
    'task_result_consumed_verified','result_values_collected','gpu_completion_verified','phase','result_object_hmac_sha256'}


def sglang_reuse_b_reader_dependency(value):
    if value is None:return True
    fields={'schema','dependency_module','export_name','status','reader_type_export_matches','file_identity',
        'file_sha256','file_path_hmac_sha256','mapped_executable_segments','read_bytes','observation_elapsed_ns',
        'native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified'}
    statuses=('unsupported_runtime','module_or_export_unverified','source_file_unverified',
        'mapped_file_unobserved','mapped_extension_observed','observation_unavailable')
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-reader-extension-observation/1'
            or value['dependency_module']!='safetensors._safetensors_rust' or value['export_name']!='safe_open'
            or type(value['status']) is not str or value['status'] not in statuses
            or type(value['reader_type_export_matches']) is not bool
            or any(not _integer(value[k]) for k in ('mapped_executable_segments','read_bytes','observation_elapsed_ns'))
            or value['read_bytes']>16*1024**2
            or any(value[k] is not False for k in ('native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified'))):return False
    if value['status'] in ('mapped_file_unobserved','mapped_extension_observed'):
        identity=value['file_identity']
        return (value['reader_type_export_matches'] and type(identity) is list and len(identity)==8
            and all(type(n) is int and 0<=n<2**64 for n in identity[:2])
            and all(_integer(n) for n in identity[2:]) and stat.S_ISREG(identity[2]) and not identity[2]&0o022
            and 0<identity[5]==value['read_bytes']<=16*1024**2
            and _hash(value['file_sha256']) and _hash(value['file_path_hmac_sha256'])
            and (value['mapped_executable_segments']>0 if value['status']=='mapped_extension_observed'
                else value['mapped_executable_segments']==0))
    return (value['file_identity'] is value['file_sha256'] is value['file_path_hmac_sha256'] is None
        and value['mapped_executable_segments']==value['read_bytes']==0
        and (value['reader_type_export_matches'] is False if value['status'] in
            ('unsupported_runtime','module_or_export_unverified') else True))


def sglang_reuse_b_reader_accounting(accounting, monitor):
    keys={'schema','methods','total_calls','total_returns','total_raises','unfinished_calls',
        'counter_saturated','counts_complete','details_complete','detail_limits'}
    if (type(accounting) is not dict or set(accounting)!=keys
            or accounting['schema']!='guard-sglang-reader-call-accounting/1'
            or type(accounting['methods']) is not dict or set(accounting['methods'])!={'get_tensor','__exit__'}
            or accounting['detail_limits']!={'get_tensor':128,'__exit__':16}
            or any(type(v) is not int for v in accounting['detail_limits'].values())
            or any(type(accounting[k]) is not bool for k in ('counter_saturated','counts_complete','details_complete'))
            or any(not _integer(accounting[k]) for k in ('total_calls','total_returns','total_raises','unfinished_calls'))):
        return False
    values=list(accounting['methods'].values())
    for name,v in accounting['methods'].items():
        if (type(v) is not dict or set(v)!={'calls','returns','raises','detail_calls','detail_omitted_calls'}
                or any(not _integer(n) for n in v.values()) or v['returns']+v['raises']>v['calls']
                or v['detail_calls']>accounting['detail_limits'][name]
                or v['calls']!=v['detail_calls']+v['detail_omitted_calls']):return False
    if (any(accounting[k]!=sum(v[m] for v in values) for k,m in
                (('total_calls','calls'),('total_returns','returns'),('total_raises','raises')))
            or accounting['unfinished_calls']!=accounting['total_calls']-accounting['total_returns']-accounting['total_raises']
            or sum(v['detail_calls'] for v in values)!=monitor['call_count']
            or monitor['bound_reached']!=any(v['detail_omitted_calls'] for v in values)):
        return False
    complete=bool(monitor['installed'] and monitor['released'] and monitor['profile_callback_preserved']
        and monitor['code_count'] and not monitor['gaps'] and not accounting['counter_saturated']
        and not accounting['unfinished_calls'] and not monitor['unfinished_calls'])
    return (accounting['counts_complete']==complete
        and accounting['details_complete']==(complete and not monitor['bound_reached']))


def sglang_reuse_b_reader_monitor(value):
    if type(value) is dict and 'parent_results' in value:
        original={k:v for k,v in value.items() if k!='parent_results'}
        return sglang_reuse_b_reader_monitor(original) and valid_parent_monitor(value['parent_results'],original)
    return value is None or (type(value) is dict and set(value) in ({'tool_id','installed','released','runtime',
        'profile_callback_preserved','code_count','call_count','unfinished_calls','bound_reached','gaps',
        'native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified'},
        {'tool_id','installed','released','runtime','profile_callback_preserved','code_count','call_count','unfinished_calls',
         'bound_reached','gaps','native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified','accounting'},
        {'tool_id','installed','released','runtime','profile_callback_preserved','code_count','call_count','unfinished_calls',
         'bound_reached','gaps','native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified','accounting','loader_tasks'},
        {'tool_id','installed','released','runtime','profile_callback_preserved','code_count','call_count','unfinished_calls',
         'bound_reached','gaps','native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified','loader_tasks'})
        and type(value['tool_id']) is int and value['tool_id']==3
        and all(type(value[k]) is bool for k in ('installed','released','profile_callback_preserved','bound_reached'))
        and (not value['released'] or value['installed'])
        and type(value['runtime']) is str and re.fullmatch(r'[a-z]{1,16}-[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',value['runtime']) is not None
        and (not value['installed'] or value['runtime'].startswith('cpython-3.12.'))
        and _integer(value['call_count']) and value['call_count']<=144
        and _integer(value['code_count']) and value['code_count']<=256
        and _integer(value['unfinished_calls']) and value['unfinished_calls']<=value['call_count']
        and type(value['gaps']) is list
        and all(type(k) is str and k in {'callback_unavailable','monitor_owner_changed','source_codes_unavailable',
            'setup_unavailable','unsupported_runtime','monitor_unavailable','tool_occupied','release_unavailable'} for k in value['gaps'])
        and value['gaps']==sorted(set(value['gaps']))
        and all(value[k] is False for k in ('native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified'))
        and ('accounting' not in value or sglang_reuse_b_reader_accounting(value['accounting'],value))
        and ('loader_tasks' not in value or sglang_reuse_b_loader_task_monitor(value['loader_tasks'],value)))


def sglang_reuse_b_loader_task_monitor(value,monitor):
    keys={'schema','code_count','recorded_calls','omitted_calls','unfinished_calls','gaps','coverage_complete'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-loader-task-monitor/1'
            or any(not _integer(value[k]) for k in ('code_count','recorded_calls','omitted_calls','unfinished_calls'))
            or value['code_count']>256 or value['recorded_calls']>64 or value['unfinished_calls']>value['recorded_calls']
            or type(value['gaps']) is not list or any(g!='callback_unavailable' for g in value['gaps'])
            or value['gaps']!=sorted(set(value['gaps'])) or type(value['coverage_complete']) is not bool):return False
    complete=bool(monitor['installed'] and monitor['released'] and monitor['profile_callback_preserved']
        and value['code_count'] and value['recorded_calls'] and not value['omitted_calls']
        and not value['unfinished_calls'] and not value['gaps'])
    return value['coverage_complete']==complete


def sglang_reuse_b_parser_delegation(value):
    keys={'dependency_verified','source_sha256','body_code_sha256','calls','return_events',
        'omitted_calls','unfinished_calls','details','policy_enforcement_verified'}
    if (type(value) is not dict or set(value)!=keys or type(value['dependency_verified']) is not bool
            or value['policy_enforcement_verified'] is not False
            or any(not _integer(value[k]) for k in ('calls','return_events','omitted_calls','unfinished_calls'))
            or value['return_events']>value['calls'] or value['unfinished_calls']!=value['calls']-value['return_events']
            or type(value['details']) is not list or len(value['details'])!=min(value['calls'],4)
            or value['omitted_calls']!=value['calls']-len(value['details'])):return False
    if value['dependency_verified']:
        if not _hash(value['source_sha256']) or not _hash(value['body_code_sha256']):return False
    elif value['source_sha256'] is not None or value['body_code_sha256'] is not None or value['calls']:return False
    for index,row in enumerate(value['details'],1):
        if (type(row) is not dict or set(row)!={'index','owned_model_path','trust_remote_code','return_observed','result_reference'}
                or type(row['index']) is not int or row['index']!=index or type(row['owned_model_path']) is not bool
                or row['trust_remote_code'] is not None and type(row['trust_remote_code']) is not bool
                or type(row['return_observed']) is not bool or row['result_reference'] is not None and not _hash(row['result_reference'])
                or not row['return_observed'] and row['result_reference'] is not None):return False
    returns=sum(row['return_observed'] for row in value['details'])
    return returns<=value['return_events'] and len(value['details'])-returns<=value['unfinished_calls']


def sglang_reuse_b_derivation(value):
    return value is None or (type(value) is dict and set(value) in (DERIVATION_FIELDS,DERIVATION_FIELDS|{'get_config_policy'},DERIVATION_FIELDS|{'get_config_policy','parser_delegation'})
        and ('parser_delegation' not in value or sglang_reuse_b_parser_delegation(value['parser_delegation']))
        and (value.get('get_config_policy') is None or type(value['get_config_policy']) is dict
            and set(value['get_config_policy'])=={'owned_model_path','trust_remote_code','model_config_parser'}
            and type(value['get_config_policy']['owned_model_path']) is bool
            and (value['get_config_policy']['trust_remote_code'] is None or type(value['get_config_policy']['trust_remote_code']) is bool)
            and (value['get_config_policy']['model_config_parser'] is None or type(value['get_config_policy']['model_config_parser']) is str
                and value['get_config_policy']['model_config_parser'] in {'auto','hf','mistral'}))
        and type(value['dependencies_verified']) is bool
        and all(_integer(value[k]) for k in ('get_config_calls','get_config_returns','file_parses_in_get_config','deepcopy_calls','deepcopy_returns'))
        and value['get_config_returns'] <= value['get_config_calls'] and value['deepcopy_returns'] <= value['deepcopy_calls']
        and all(value[k] is None or _hash(value[k]) for k in ('get_config_result_reference',
            'deepcopy_input_reference','deepcopy_output_reference','assigned_hf_config_reference')))


def sglang_reuse_b_scalars(value):
    return (type(value) is dict and set(value)==set(sensor.CONFIG_SCALARS)
        and all(v is None or _integer(v) for v in value.values()))


def sglang_reuse_b_class_identity(value):
    return value is None or (type(value) is dict and set(value)=={'module_sha256','qualname_sha256'}
        and all(_hash(v) for v in value.values()))


def sglang_reuse_b_model_fields(value):
    if value is None:return True
    if (type(value) is not dict or set(value) not in (MODEL_FIELD_KEYS,MODEL_FIELD_KEYS|{'selection'})
            or not sglang_reuse_b_selection(value.get('selection'))
            or any(value[k] is not None and not _hash(value[k]) for k in MODEL_FIELD_REFERENCES)
            or any(type(value[k]) is not bool for k in ('dependencies_verified','truncated'))
            or any(value[k] is not False for k in ('device_allocation_verified','field_enforcement_verified'))
            or type(value['config_fields']) is not dict or set(value['config_fields'])!={'vocab_size','hidden_size'}
            or any(v is not None and not _integer(v) for v in value['config_fields'].values())
            or not _integer(value['model_calls']) or not _integer(value['model_returns'])
            or value['model_returns']>value['model_calls']
            or type(value['embedding_inputs']) is not list or len(value['embedding_inputs'])>8):return False
    for item in value['embedding_inputs']:
        if (type(item) is not dict or set(item)!={'num_embeddings','embedding_dim','embedding_reference',
                'return_observed','stored_num_embeddings','stored_embedding_dim'}
                or type(item['return_observed']) is not bool
                or item['embedding_reference'] is not None and not _hash(item['embedding_reference'])
                or any(item[k] is not None and not _integer(item[k]) for k in
                    ('num_embeddings','embedding_dim','stored_num_embeddings','stored_embedding_dim'))
                or not item['return_observed'] and any(item[k] is not None for k in
                    ('stored_num_embeddings','stored_embedding_dim'))):return False
    return True


def sglang_reuse_b_selection(value):
    return value is None or (type(value) is dict and set(value)=={'source_sha256','body_code_sha256',
        'model_config_reference','hf_config_reference','selected_class_matches_constructed_type',
        'configured_trust_remote_code','class_selection_policy_enforcement_verified','device_completion_verified'}
        and all(_hash(value[k]) for k in ('source_sha256','body_code_sha256'))
        and all(value[k] is None or _hash(value[k]) for k in ('model_config_reference','hf_config_reference'))
        and type(value['selected_class_matches_constructed_type']) is bool
        and (value['configured_trust_remote_code'] is None or type(value['configured_trust_remote_code']) is bool)
        and value['class_selection_policy_enforcement_verified'] is value['device_completion_verified'] is False)


def sglang_reuse_b_profile_context(value):
    if value is None:return True
    if (type(value) is not dict or set(value)!={'mode','owner_kind','owner_scope_reference','scope_reference','depth','previous_callback_preserved'}
            or not _hash(value['scope_reference'])
            or type(value['mode']) is not str or value['mode'] not in {'standalone','owned_nested','foreign_unmodified'}
            or type(value['previous_callback_preserved']) is not bool or not _integer(value['depth'],1)
            or value['depth']>17):return False
    if value['mode']=='owned_nested':
        return value['owner_kind'] in {'supply_reader','supply_consumption'} and _hash(value['owner_scope_reference']) and value['depth']>=2
    return value['owner_kind'] is value['owner_scope_reference'] is None and value['depth']==1


def sglang_reuse_b_file(value):
    if value is None: return True
    return (type(value) is dict and set(value) == {'identity','sha256'} and _hash(value['sha256'])
        and type(value['identity']) is list and len(value['identity']) == 7
        and all(_integer(v) for v in value['identity']) and 0 < value['identity'][4] <= 65536
        and value['identity'][2] & 0o170000 == 0o100000)


def sglang_reuse_b_path_identity(value):
    return value is None or (type(value) is dict and set(value)=={'root','kind','identity'}
        and type(value['root']) is str and value['root'] in {'models','cache'}
        and type(value['kind']) is str and value['kind'] in {'file','directory'}
        and type(value['identity']) is list and len(value['identity'])==8
        and all(_integer(v) for v in value['identity'])
        and value['identity'][2]&0o170000==(0o100000 if value['kind']=='file' else 0o040000))


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))+'\n').encode()


def parse_recording(raw, prepared):
    validate_session(prepared)
    slot = prepared['slot']; row = release(prepared['version']); settings, keyfile = sensor.paths(slot)
    sources = {p.removesuffix('.py').replace('/', '.'): value['sha256'] for p, value in row['sources'].items()
               if p.removesuffix('.py').replace('/', '.') in sensor.modules(slot)}
    points = ({sensor.WEIGHTS: {'weight_utils.safe_open'}} if slot == 'sup12' else {
        **{module: {module.rsplit('.', 1)[-1]+'.'+n for n in names} for module, names in sensor.FUNCTIONS.items()},
        **{module: {cls+'.'+method for cls, names in classes.items() for method in names}
           for module, classes in sensor.POINTS.items()}})
    if type(raw) is not bytes or not 0 < len(raw) <= 2*1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_SUPPLY_RECORDING_INVALID')
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= 2048:
        raise ValueError('SGLANG_SUPPLY_RECORDING_BOUND')
    previous, stamp, context, ended = '0'*64, -1, None, False
    ready, calls, pairs, gaps, rows = set(), {}, [], set(), []
    installations, rejected = {}, set()
    consumption_active, consumption, operations = {}, [], set()
    reader_active,reader_scopes={},[]
    native_active,native_calls={},[]
    task_active,loader_tasks={},[]
    parent_results=[];consumed_tasks=set()
    worker_active,worker_configs={},[]
    dependency_status=[]
    for index, line in enumerate(lines):
        item = strict_json(line, limit=16384)
        if (type(item) is not dict or set(item) != {'seq', 'event', 'payload', 'monotonic_ns', 'previous_sha256'}
                or line != canonical(item) or type(item['seq']) is not int or item['seq'] != index or item['previous_sha256'] != previous
                or not _integer(item['monotonic_ns']) or item['monotonic_ns'] < stamp or ended):
            raise ValueError('SGLANG_SUPPLY_CHAIN_INVALID')
        previous, stamp = hashlib.sha256(line).hexdigest(), item['monotonic_ns']
        event, p = item['event'], item['payload']
        if type(p) is not dict:
            raise ValueError('SGLANG_SUPPLY_PAYLOAD_INVALID')
        if event == 'START':
            expected = {'schema', 'profile', 'commit', 'session', 'settings_sha256', 'sensor_sha256',
                        'context', 'producer_authenticated', 'supply_slot', 'key_sha256', 'catalog_sha256'}
            if (index != 0 or set(p) != expected or p['schema'] != sensor.SCHEMA or p['profile'] != sensor.PROFILE
                    or p['commit'] != row['source_commit'] or p['session'] != prepared['session']
                    or p['settings_sha256'] != prepared['assets'][settings]['sha256']
                    or p['sensor_sha256'] != prepared['assets']['guard_supply_sensor.py']['sha256']
                    or p['key_sha256'] != prepared['private_files'][keyfile]['sha256']
                    or p['catalog_sha256'] != sensor.CATALOG_SHA256 or p['supply_slot'] != slot
                    or p['producer_authenticated'] is not False or type(p['context']) is not dict):
                raise ValueError('SGLANG_SUPPLY_HEADER_INVALID')
            context = p['context']
            required = {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
            if (set(context) != required or not all(_integer(context[k], 1) for k in ('pid', 'start_ticks', 'pid_namespace', 'time_namespace'))
                    or not _integer(context['uid']) or not all(_hash(context[k]) for k in ('boot_sha256', 'time_offsets_sha256'))):
                raise ValueError('SGLANG_SUPPLY_CONTEXT_INVALID')
        elif context is None:
            raise ValueError('SGLANG_SUPPLY_START_REQUIRED')
        elif event == 'MODULE':
            module, verified = p.get('module'), p.get('verified')
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in ({'module','verified','source_sha256','code_sha256'},
                        {'module','verified','source_sha256','code_sha256','inherited'})
                        or p['source_sha256'] != sources[module] or not _hash(p['code_sha256'])
                        or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p) != {'module','verified'}):
                raise ValueError('SGLANG_SUPPLY_MODULE_INVALID')
            if verified: ready.add(module)
            else:
                ready.discard(module)
                rejected.add(module)
                gaps.add('supply_module_unverified')
        elif event == 'SG_SUPPLY_INSTALL':
            if (set(p) != {'module', 'installed'} or type(p['module']) is not str
                    or p['module'] not in sources or type(p['installed']) is not bool):
                raise ValueError('SGLANG_SUPPLY_INSTALL_INVALID')
            installations[p['module']] = p['installed']
            if not p['installed']: gaps.add('supply_observer_installation_failed')
        elif event == 'SG_SUPPLY_CALL':
            if (set(p) not in (FIELDS,FIELDS|FILE_FIELDS,FIELDS|FILE_FIELDS|READER_CALLSITE) or p['source_module'] not in points
                    or p['point'] not in points[p['source_module']] or p['supply_slot'] != slot
                    or not _integer(p['operation'], 1) or p['parent_operation'] is not None and not _integer(p['parent_operation'], 1)
                    or type(p['source_verified']) is not bool or p['reader_constructor'] is not (slot == 'sup12')
                    or p['phase'] not in {'CALL', 'RETURN', 'RAISE'} or any(p[k] is not False for k in FLAGS)
                    or any(p[k] is not None and not _hash(p[k]) for k in ('input_path_hmac_sha256', 'result_path_hmac_sha256'))
                    or any(p[k] is not None and type(p[k]) is not bool for k in ('returned_none', 'expected_reader_type'))
                    or p['phase'] != 'RETURN' and any(p[k] is not None for k in ('returned_none','result_path_hmac_sha256','expected_reader_type'))
                    or slot == 'sup07' and p['expected_reader_type'] is not None):
                raise ValueError('SGLANG_SUPPLY_CALL_INVALID')
            callsite = p.get('reader_callsite')
            if ('reader_callsite' in p and slot != 'sup12'
                    or callsite is not None and (type(callsite) is not dict
                        or set(callsite) not in ({'source_sha256','caller_code_sha256','caller_qualname_sha256','thread_id'},
                            {'source_sha256','caller_code_sha256','caller_qualname_sha256','thread_id','loader_task_operation'})
                        or callsite.get('loader_task_operation') is not None and not _integer(callsite['loader_task_operation'],1)
                        or callsite['source_sha256'] != sources[sensor.WEIGHTS]
                        or not all(_hash(callsite[k]) for k in ('caller_code_sha256','caller_qualname_sha256'))
                        or not _integer(callsite['thread_id'],1))):
                raise ValueError('SGLANG_SUPPLY_READER_CALLSITE_INVALID')
            if callsite and callsite.get('loader_task_operation') is not None:
                task=task_active.get(callsite['loader_task_operation'])
                if task is None or task['payload']['thread_id']!=callsite['thread_id']:
                    raise ValueError('SGLANG_SUPPLY_READER_CALLSITE_TASK_INVALID')
            if (any(not sglang_reuse_b_path_identity(p.get(k)) for k in ('input_file_before','input_file_after','result_file_after'))
                    or p.get('reader_object_hmac_sha256') is not None and not _hash(p['reader_object_hmac_sha256'])
                    or p['phase']!='RETURN' and any(p.get(k) is not None for k in FILE_FIELDS-{'input_file_before'})
                    or p.get('reader_object_hmac_sha256') is not None and p['reader_constructor'] is not True):
                raise ValueError('SGLANG_SUPPLY_FILE_METADATA_INVALID')
            identity = {k: p[k] for k in IDENTITY}; op = p['operation']
            qualified = p['source_verified'] and p['source_module'] in ready
            if not qualified: gaps.add('supply_call_source_unverified')
            if p['phase'] == 'CALL':
                parent = calls.get(p['parent_operation'])
                scope=reader_active.get(p['parent_operation'])
                if op in calls or op in operations or p['parent_operation'] is not None and (
                        (parent is None or parent['closed']) and scope is None):
                    raise ValueError('SGLANG_SUPPLY_OPERATION_INVALID')
                calls[op] = {'identity': identity, 'closed': False, 'stamp': stamp, 'seq': index, 'qualified': qualified,
                             'file_before':p.get('input_file_before'), 'reader_callsite':callsite,
                             'reader_callsite_present':'reader_callsite' in p}
            else:
                before = calls.get(op)
                if (before is None or before['closed'] or before['identity'] != identity
                        or before['file_before'] != p.get('input_file_before')
                        or before['reader_callsite'] != callsite
                        or before['reader_callsite_present'] != ('reader_callsite' in p)
                        or any(not c['closed'] and c['identity']['parent_operation'] == op for c in calls.values())):
                    raise ValueError('SGLANG_SUPPLY_PAIR_INVALID')
                before['closed'] = True
                pairs.append({**p, 'started_ns': before['stamp'], 'finished_ns': stamp,
                    'call_seq': before['seq'], 'return_seq': index, 'source_pair_verified': before['qualified'] and qualified})
                if p['phase'] == 'RAISE': gaps.add('supply_call_raised')
        elif event == 'SG_SUPPLY_READER_TASK':
            if (slot!='sup12' or set(p)!=READER_TASK_FIELDS or p['source_module']!=sensor.WEIGHTS
                    or p['source_sha256']!=sources[sensor.WEIGHTS]
                    or any(not _integer(p[k],1) for k in ('scope_operation','task_operation','thread_id'))
                    or p['parent_task_operation'] is not None and not _integer(p['parent_task_operation'],1)
                    or any(not _hash(p[k]) for k in ('task_code_sha256','task_qualname_sha256'))
                    or p['task_qualname_sha256'] not in {hashlib.sha256(q.encode()).hexdigest() for q in sensor._READER_TASK_QUALNAMES}
                    or type(p['source_verified']) is not bool or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or p['result_object_hmac_sha256'] is not None and (p['phase']!='RETURN' or not _hash(p['result_object_hmac_sha256']))
                    or any(p[k] is not False for k in ('future_parent_verified','task_result_consumed_verified','result_values_collected','gpu_completion_verified'))):
                raise ValueError('SGLANG_SUPPLY_READER_TASK_INVALID')
            scope=reader_active.get(p['scope_operation']);op=p['task_operation']
            if scope is None or 'native_reader_monitor' not in scope[0]:
                raise ValueError('SGLANG_SUPPLY_READER_TASK_SCOPE_INVALID')
            qualified=scope[3] and p['source_verified'] and sensor.WEIGHTS in ready
            if p['phase']=='CALL':
                parent=task_active.get(p['parent_task_operation'])
                if (op in operations or p['parent_task_operation'] is not None and (parent is None
                        or any(parent['payload'][k]!=p[k] for k in ('scope_operation','thread_id')))):
                    raise ValueError('SGLANG_SUPPLY_READER_TASK_OPERATION_INVALID')
                operations.add(op);task_active[op]={'payload':dict(p),'stamp':stamp,'seq':index,'qualified':qualified}
            else:
                start=task_active.pop(op,None)
                if start is None or any(start['payload'][k]!=p[k] for k in set(p)-{'phase','result_object_hmac_sha256'}):
                    raise ValueError('SGLANG_SUPPLY_READER_TASK_PAIR_INVALID')
                if any(t['payload']['parent_task_operation']==op for t in task_active.values()):
                    raise ValueError('SGLANG_SUPPLY_READER_TASK_PARENT_INVALID')
                loader_tasks.append({**p,'started_ns':start['stamp'],'finished_ns':stamp,
                    'call_seq':start['seq'],'return_seq':index,'source_pair_verified':start['qualified'] and qualified})
                if p['phase']=='RAISE':gaps.add('supply_reader_loader_task_raised')
            if not qualified:gaps.add('supply_reader_loader_task_source_unverified')
        elif event == 'SG_SUPPLY_READER_PARENT_RESULT':
            if (slot!='sup12' or prepared['assets']['guard_supply_sensor.py']['sha256'] not in PARENT_RESULT_SENSORS
                    or not valid_parent_event(p) or p['source_sha256']!=sources[sensor.WEIGHTS]):
                raise ValueError('SGLANG_READER_PARENT_RESULT_INVALID')
            scope=reader_active.get(p['scope_operation'])
            task=next((t for t in loader_tasks if t['task_operation']==p['task_operation']),None)
            if (scope is None or task is None or p['operation'] in operations or p['task_operation'] in consumed_tasks
                    or p['scope_operation']!=task['scope_operation'] or task['phase']!='RETURN'
                    or p['worker_thread_id']!=task['thread_id'] or task['finished_ns']>stamp
                    or p['result_object_hmac_sha256']!=task['result_object_hmac_sha256']
                    or p['source_verified'] and sensor.WEIGHTS not in ready):
                raise ValueError('SGLANG_READER_PARENT_RESULT_TASK_PAIR_INVALID')
            operations.add(p['operation']);consumed_tasks.add(p['task_operation'])
            parent_results.append({**p,'observed_ns':stamp,'event_seq':index,
                'task_started_ns':task['started_ns'],'task_finished_ns':task['finished_ns'],
                'source_pair_verified':scope[3] and task['source_pair_verified'] and p['source_verified']})
        elif event == 'SG_SUPPLY_READER_NATIVE':
            if (slot!='sup12' or set(p) not in (READER_NATIVE_FIELDS,READER_NATIVE_FIELDS|{'loader_task_operation'})
                    or p.get('loader_task_operation') is not None and not _integer(p['loader_task_operation'],1)
                    or p['source_module']!=sensor.WEIGHTS or p['source_sha256']!=sources[sensor.WEIGHTS]
                    or any(not _hash(p[k]) for k in ('caller_code_sha256','caller_qualname_sha256','reader_object_hmac_sha256'))
                    or any(not _integer(p[k],1) for k in ('scope_operation','operation','thread_id'))
                    or not _integer(p['instruction_offset']) or type(p['method']) is not str or p['method'] not in {'get_tensor','__exit__'}
                    or type(p['operand']) is not str or p['operand'] not in {'bound_method','unbound_descriptor'}
                    or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or any(p[k] is not False for k in ('native_dependency_source_verified','file_content_consumed_verified','gpu_completion_verified'))):
                raise ValueError('SGLANG_SUPPLY_READER_NATIVE_INVALID')
            scope=reader_active.get(p['scope_operation'])
            if scope is None or 'native_reader_monitor' not in scope[0]:
                raise ValueError('SGLANG_SUPPLY_READER_NATIVE_SCOPE_INVALID')
            if p.get('loader_task_operation') is not None:
                task=task_active.get(p['loader_task_operation'])
                if task is None or any(task['payload'][k]!=p[k] for k in ('scope_operation','thread_id')):
                    raise ValueError('SGLANG_SUPPLY_READER_NATIVE_TASK_INVALID')
            qualified=scope[3] and sensor.WEIGHTS in ready
            op=p['operation']
            if p['phase']=='CALL':
                if op in operations or op in calls:raise ValueError('SGLANG_SUPPLY_READER_NATIVE_OPERATION_INVALID')
                operations.add(op);native_active[op]=(dict(p),stamp,index,qualified)
            else:
                start=native_active.pop(op,None)
                if start is None or any(start[0][k]!=p[k] for k in set(p)-{'phase'}):
                    raise ValueError('SGLANG_SUPPLY_READER_NATIVE_PAIR_INVALID')
                native_calls.append({**p,'started_ns':start[1],'finished_ns':stamp,'call_seq':start[2],
                    'return_seq':index,'source_pair_verified':start[3] and qualified})
                if p['phase']=='RAISE':gaps.add('supply_reader_native_call_raised')
        elif event == 'SG_SUPPLY_CONSUMPTION':
            module, point = p.get('source_module'), p.get('point')
            supported = {cls+'.'+method for cls, names in sensor.CONSUMPTION_POINTS.get(module, {}).items()
                         for method in names} if type(module) is str else set()
            if module=='sglang.srt.models.qwen2_5_vl':supported.add('Qwen2_5_VLForConditionalGeneration.__init__')
            flags = p.get('python_flags')
            reference = p.get('config_reference_hmac_sha256')
            derivation = p.get('config_derivation')
            model_fields=p.get('model_field_consumption')
            hook_context=p.get('profile_hook_context')
            receiver = bool(set(p) & RECEIVER_FIELDS)
            shapes = [CONSUMPTION_FIELDS | r | d | m | f | h | v for r in (set(),CONFIG_REFERENCE)
                for d in (set(),{'config_derivation'}) for m in (set(),RECEIVER_FIELDS)
                for f in (set(),{'model_field_consumption'}) for h in (set(),{'profile_hook_context'})
                for v in (set(),{'renderer_provenance'})]
            if (slot != 'supconsumption' or set(p) not in shapes
                    or 'renderer_provenance' in p and (point!='OpenAIServingChat._render_and_encode_chat_template'
                        or 'guard_renderer_provenance.py' not in prepared['assets']
                        or not valid_provenance(p['renderer_provenance'],context=context,event_ns=stamp))
                    or not sglang_reuse_b_profile_context(hook_context)
                    or 'profile_hook_context' in p and hook_context is None
                    or hook_context is not None and hook_context['mode']=='foreign_unmodified' and p['profile_hook_installed'] is not False
                    or hook_context is not None and p['phase']=='CALL' and hook_context['previous_callback_preserved'] is not True
                    or hook_context is not None and p['profile_hook_installed'] is True and p['profile_hook_restored'] is True
                        and not hook_context['previous_callback_preserved']
                    or receiver and (point not in {'Qwen2_5_VLForConditionalGeneration.forward','Qwen2_5_VLForConditionalGeneration.__init__'}
                        or p['receiver_reference'] is not None and not _hash(p['receiver_reference'])
                        or not sglang_reuse_b_class_identity(p['receiver_class']))
                    or not sglang_reuse_b_model_fields(model_fields)
                    or 'model_field_consumption' in p and point!='Qwen2_5_VLForConditionalGeneration.__init__'
                    or model_fields is not None and model_fields['dependencies_verified'] and not {sensor.FIELD_MODEL,sensor.FIELD_EMBEDDING}<=ready
                    or model_fields is not None and model_fields.get('selection') is not None and (
                        sensor.FIELD_SELECTOR not in ready or model_fields['selection']['source_sha256']!=sources[sensor.FIELD_SELECTOR])
                    or not sglang_reuse_b_derivation(derivation)
                    or derivation is not None and (point != 'ModelConfig.__init__'
                        or not _integer(p['json_file_parses']) or derivation['file_parses_in_get_config'] > p['json_file_parses']
                        or derivation['dependencies_verified'] and sensor.HF_CONFIG not in ready)
                    or type(point) is not str or point not in supported or module == sensor.MODEL_RUNNER
                    or reference is not None and (not _hash(reference) or point != 'ModelConfig.__init__')
                    or type(p['source_verified']) is not bool or p['source_sha256'] != sources[module]
                    or not _hash(p['body_code_sha256']) or not _hash(p['owner_hmac_sha256'])
                    or not _integer(p['operation'],1) or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or any(type(p[k]) is not bool for k in ('owned_model_input','profile_hook_installed','file_bytes_consumed_verified'))
                    or p['profile_hook_restored'] is not None and type(p['profile_hook_restored']) is not bool
                    or any(not _integer(p[k]) for k in ('body_calls','body_exits','json_file_parses','renderer_calls','renderer_returns'))
                    or p['body_exits'] > p['body_calls']
                    or p['renderer_returns'] > p['renderer_calls'] or p['renderer_dependency_source_verified'] is not False
                    or p['renderer_body_code_sha256'] is not None and not _hash(p['renderer_body_code_sha256'])
                    or p['gpu_completion_verified'] is not False
                    or not sglang_reuse_b_file(p['file_before']) or not sglang_reuse_b_file(p['file_after'])
                    or p['selected_template_sha256'] is not None and not _hash(p['selected_template_sha256'])
                    or type(flags) is not dict or set(flags) != {'optimize','isolated','ignore_environment','no_site','no_user_site','safe_path'}
                    or type(flags['safe_path']) is not bool
                    or any(type(flags[k]) is not int or flags[k] not in ((0,1,2) if k == 'optimize' else (0,1))
                           for k in ('optimize','isolated','ignore_environment','no_site','no_user_site'))):
                raise ValueError('SGLANG_SUPPLY_CONSUMPTION_INVALID')
            if type(derivation) is dict and 'parser_delegation' in derivation:
                delegation=derivation['parser_delegation']
                if (prepared['assets']['guard_supply_sensor.py']['sha256']!='30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4'
                        or delegation['dependency_verified'] and delegation['source_sha256']!=sources.get(sensor.HF_CONFIG)):
                    raise ValueError('SGLANG_SUPPLY_PARSER_DELEGATION_SOURCE_INVALID')
            qualified = p['source_verified'] and module in ready
            op = p['operation']
            if p['phase'] == 'CALL':
                if (op in calls or op in operations or p['file_after'] is not None or p['profile_hook_restored'] is not None
                        or p['file_bytes_consumed_verified'] is not False or derivation is not None or model_fields is not None
                        or any(p[k] != 0 for k in ('body_calls','body_exits','json_file_parses','renderer_calls','renderer_returns'))):
                    raise ValueError('SGLANG_SUPPLY_CONSUMPTION_ENTRY_INVALID')
                consumption_active[op] = (dict(p), stamp, index, qualified)
                operations.add(op)
            else:
                start = consumption_active.pop(op, None)
                dynamic = {'phase','file_after','profile_hook_restored','body_calls','body_exits',
                           'json_file_parses','file_bytes_consumed_verified','renderer_calls','renderer_returns','config_derivation','model_field_consumption','profile_hook_context'}
                if (start is None or set(p) != set(start[0])
                        or hook_context is not None and any(p['profile_hook_context'][k]!=start[0]['profile_hook_context'][k]
                            for k in ('mode','owner_kind','owner_scope_reference','scope_reference','depth'))
                        or any(p[k] != start[0][k] for k in set(p)-dynamic)):
                    raise ValueError('SGLANG_SUPPLY_CONSUMPTION_PAIR_INVALID')
                file_read = bool(p['phase'] == 'RETURN' and p['owned_model_input'] and p['file_before']
                    and p['file_before'] == p['file_after'] and p['json_file_parses'] > 0
                    and p['body_calls'] > 0 and p['profile_hook_installed'] and p['profile_hook_restored'])
                if p['file_bytes_consumed_verified'] is not file_read:
                    raise ValueError('SGLANG_SUPPLY_CONSUMPTION_FILE_CLAIM_INVALID')
                consumption.append({**p, 'started_ns': start[1], 'finished_ns': stamp,
                    'call_seq': start[2], 'return_seq': index, 'source_pair_verified': start[3] and qualified,
                    'actual_body_execution_observed': bool(p['phase']=='RETURN' and p['body_calls']>0
                        and p['body_exits']>0 and p['profile_hook_installed'] and p['profile_hook_restored'])})
                if p['phase'] == 'RAISE': gaps.add('supply_consumption_call_raised')
                if not p['profile_hook_installed']: gaps.add('supply_consumption_profile_hook_unavailable')
                if not p['profile_hook_restored']: gaps.add('supply_consumption_profile_hook_replaced')
                if hook_context is not None and not hook_context['previous_callback_preserved']:
                    gaps.add('supply_previous_profile_callback_changed')
            if not qualified: gaps.add('supply_consumption_source_unverified')
        elif event == 'SG_SUPPLY_WORKER_CONFIG':
            extended = WORKER_FIELDS <= set(p)
            model_fields = MODEL_FIELDS <= set(p)
            provenance_fields={'source_body_file_before','source_body_file_after'}
            provenance=provenance_fields<=set(p)
            if provenance and (prepared['assets']['guard_supply_sensor.py']['sha256'] not in ('40da92270c24914b547fb2eda1134d36724eeb90ed39f0bf54749bb8e2d3e219','53560a1c681874283616575bd1d1feaad325ad35239ccc750efa71c0be4044f2','fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e','30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4')
                    or prepared['assets'].get('guard_source_provenance.py',{}).get('sha256')!=sensor.SOURCE_FILE_PROBE_SHA256):
                raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PRODUCER_UNSUPPORTED')
            if (slot != 'supconsumption' or set(p) not in [fields|receipt|extra for fields in (WORKER_CONFIG_FIELDS,
                    WORKER_CONFIG_FIELDS | WORKER_FIELDS,WORKER_CONFIG_FIELDS | WORKER_FIELDS | MODEL_FIELDS)
                    for receipt in (set(),BODY_BOUNDARY,BODY_RUNTIME,BODY_BOUNDARY|BODY_RUNTIME)
                    for extra in (set(),provenance_fields)]
                    or model_fields and (any(p[k] is not None and not _hash(p[k]) for k in ('model_reference_before','model_reference_after'))
                        or any(not sglang_reuse_b_class_identity(p[k]) for k in ('model_class_before','model_class_after')))
                    or extended and (not sglang_reuse_b_scalars(p['config_fields_before'])
                        or p['config_fields_after'] is not None and not sglang_reuse_b_scalars(p['config_fields_after'])
                        or any(p[k] is not None and not _hash(p[k]) for k in ('hf_config_reference_before','hf_config_reference_after')))
                    or p['point'] != 'ModelRunner.load_model' or p['source_module'] != sensor.MODEL_RUNNER
                    or p['source_sha256'] != sources[sensor.MODEL_RUNNER]
                    or type(p['source_verified']) is not bool or not _hash(p['body_code_sha256'])
                    or not _hash(p['owner_hmac_sha256']) or not _integer(p['operation'],1)
                    or any(p[k] is not None and not _hash(p[k]) for k in ('config_reference_before','config_reference_after'))
                    or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or p['config_values_collected'] is not extended
                    or any(p[k] is not False for k in ('gpu_completion_verified','actual_worker_body_execution_verified'))):
                raise ValueError('SGLANG_SUPPLY_WORKER_CONFIG_INVALID')
            if provenance:
                from .source_provenance import valid_snapshot
                if any(not valid_snapshot(p[k],module_name=p['source_module'],qualname=p['point'],source_sha256=p['source_sha256'],
                        body_code_sha256=p['body_code_sha256'],context=context,latest_ns=stamp) for k in provenance_fields):
                    raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROVENANCE_INVALID')
            op = p['operation']; qualified = p['source_verified'] and sensor.MODEL_RUNNER in ready
            if p['phase'] == 'CALL':
                if (op in operations or op in calls or p['config_reference_after'] is not None
                        or p.get('python_load_body_boundary') is not None
                        or p.get('python_load_body_runtime_support') is not None
                        or p.get('source_body_file_after') is not None
                        or extended and (p['hf_config_reference_after'] is not None or p['config_fields_after'] is not None)
                        or model_fields and (p['model_reference_after'] is not None or p['model_class_after'] is not None)):
                    raise ValueError('SGLANG_SUPPLY_WORKER_CONFIG_ENTRY_INVALID')
                operations.add(op); worker_active[op] = (dict(p), stamp, index, qualified)
            else:
                start = worker_active.pop(op, None)
                if (start is None or set(p) != set(start[0]) or extended and p['config_fields_after'] is None
                        or any(p[k] != start[0][k] for k in set(p)-{'phase','config_reference_after','hf_config_reference_after','config_fields_after','model_reference_after','model_class_after','python_load_body_boundary','python_load_body_runtime_support','source_body_file_after'})):
                    raise ValueError('SGLANG_SUPPLY_WORKER_CONFIG_PAIR_INVALID')
                receipt=sensor.sglang_reuse_b_load_body_receipt(p.get('python_load_body_boundary'),
                    p['source_sha256'],p['body_code_sha256'],context['pid'],started_ns=start[1],finished_ns=stamp)
                runtime=sensor.sglang_reuse_b_load_runtime_support(p.get('python_load_body_runtime_support'),context['pid'],started_ns=start[1],finished_ns=stamp)
                if receipt is not None and BODY_RUNTIME<=set(p) and (runtime is None or runtime['supported_at_observation'] is not True
                        or receipt['thread_id']!=runtime['thread_id'] or runtime['observed_ns']>receipt['entered_ns']):
                    raise ValueError('SGLANG_SUPPLY_LOAD_BODY_RUNTIME_PAIR_INVALID')
                if (receipt is not None or runtime is not None) and not (start[3] and qualified):
                    raise ValueError('SGLANG_SUPPLY_LOAD_BODY_BOUNDARY_SOURCE_UNVERIFIED')
                worker_configs.append({**p, 'started_ns':start[1], 'finished_ns':stamp,
                    **({'python_load_body_boundary':receipt} if BODY_BOUNDARY<=set(p) else {}),
                    **({'python_load_body_runtime_support':runtime} if BODY_RUNTIME<=set(p) else {}),
                    'call_seq':start[2], 'return_seq':index, 'source_pair_verified':start[3] and qualified})
                if p['phase'] == 'RAISE': gaps.add('supply_worker_config_load_raised')
                if p['config_reference_before'] is None: gaps.add('supply_worker_config_reference_unobserved')
                elif p['config_reference_after'] != p['config_reference_before']:
                    gaps.add('supply_worker_config_reference_not_stable')
            if not qualified: gaps.add('supply_worker_config_source_unverified')
        elif event=='SG_SUPPLY_DEPENDENCY_STATUS':
            fields={'point','source_module','operation','source_sha256','body_code_sha256','native_phase',
                'positive_python_body_return','invocation_requested','callback_raised','export_for_this_call','export_packet_has_gaps',
                'collector_attempted','export_callback_returned_cumulative','collector_gap','decision','collector_source_sha256'}
            boolean=('positive_python_body_return','invocation_requested','callback_raised','export_for_this_call')
            nullable=('export_packet_has_gaps','collector_attempted','export_callback_returned_cumulative')
            decisions=('suppressed_native_body_return_unverified','callback_raised','export_callback_returned',
                'source_callback_changed','inherited_inactive','already_attempted_or_in_progress','callback_return_unconfirmed')
            allowed_gaps=('dependency_collection_or_private_export_unconfirmed','inherited_dependency_collector_inactive',
                'dependency_probe_callback_changed','dependency_probe_status_unverified')
            if (prepared['assets']['guard_supply_sensor.py']['sha256'] not in ('fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e','30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4')
                    or slot!='supconsumption' or set(p)!=fields or p['point']!='ModelRunner.load_model'
                    or p['source_module']!=sensor.MODEL_RUNNER or not _integer(p['operation'],1)
                    or p['source_sha256']!=sources[sensor.MODEL_RUNNER] or not _hash(p['body_code_sha256'])
                    or type(p['native_phase']) is not str or p['native_phase'] not in ('RETURN','RAISE')
                    or any(type(p[k]) is not bool for k in boolean)
                    or any(p[k] is not None and type(p[k]) is not bool for k in nullable)
                    or p['collector_gap'] is not None and (type(p['collector_gap']) is not str or p['collector_gap'] not in allowed_gaps)
                    or type(p['decision']) is not str or p['decision'] not in decisions
                    or p['collector_source_sha256']!=sensor.WORKER_DEPENDENCY_PROBE_SHA256):
                raise ValueError('SGLANG_SUPPLY_DEPENDENCY_STATUS_INVALID')
            matches=[call for call in worker_configs if call['operation']==p['operation']
                and call['phase']==p['native_phase'] and all(call[k]==p[k] for k in ('point','source_module','source_sha256','body_code_sha256'))]
            if len(matches)!=1:raise ValueError('SGLANG_SUPPLY_DEPENDENCY_STATUS_PAIR_INVALID')
            call=matches[0];positive=bool(call['phase']=='RETURN' and call.get('python_load_body_boundary') is not None)
            if any(previous['operation']==p['operation'] for previous in dependency_status):
                raise ValueError('SGLANG_SUPPLY_DEPENDENCY_STATUS_DUPLICATE')
            if (p['positive_python_body_return']!=positive or p['invocation_requested']!=positive
                    or p['callback_raised'] and (not positive or p['export_for_this_call'])
                    or p['export_for_this_call'] and (not positive or type(p['export_packet_has_gaps']) is not bool)
                    or not p['export_for_this_call'] and p['export_packet_has_gaps'] is not None
                    or not positive and p['decision']!='suppressed_native_body_return_unverified'
                    or p['callback_raised'] and p['decision']!='callback_raised'
                    or p['export_for_this_call'] and p['decision']!='export_callback_returned'):
                raise ValueError('SGLANG_SUPPLY_DEPENDENCY_STATUS_ACCOUNTING_INVALID')
            dependency_status.append({**p,'observed_ns':stamp,'record_seq':index,
                'source_pair_verified':call['source_pair_verified'],'native_return_seq':call['return_seq'],
                'private_file_durability_verified':False,'actual_device_completion_verified':False})
        elif event=='SG_SUPPLY_READER_SCOPE':
            monitor=p.get('native_reader_monitor')
            if (type(monitor) is dict and 'parent_results' in monitor
                    and prepared['assets']['guard_supply_sensor.py']['sha256'] not in PARENT_RESULT_SENSORS):
                raise ValueError('SGLANG_READER_PARENT_RESULT_SOURCE_UNSUPPORTED')
            if type(monitor) is dict and 'accounting' in monitor and not sglang_reuse_b_reader_monitor(monitor):
                raise ValueError('SGLANG_SUPPLY_READER_MONITOR_ACCOUNTING_INVALID')
            scope_fields={'point','source_module','source_verified','operation','owner_hmac_sha256',
                    'body_code_sha256','phase','dispatch','gpu_completion_verified','reader_values_collected'}
            if (slot!='sup12' or set(p) not in [scope_fields|r|n for r in (set(),READER_PROFILE_FIELDS)
                    for n in (set(),{'native_reader_monitor'},{'reader_native_dependency'},{'native_reader_monitor','reader_native_dependency'})]
                    or not sglang_reuse_b_reader_monitor(p.get('native_reader_monitor'))
                    or not sglang_reuse_b_reader_dependency(p.get('reader_native_dependency'))
                    or READER_PROFILE_FIELDS<=set(p) and (type(p['profile_callback_registered']) is not bool
                        or (not _hash(p['profile_owner_scope_hmac_sha256']) if p['profile_callback_registered']
                            else p['profile_owner_scope_hmac_sha256'] is not None))
                    or p['point']!='ModelRunner.load_model' or p['source_module']!=sensor.MODEL_RUNNER
                    or type(p['source_verified']) is not bool or not _integer(p['operation'],1)
                    or not _hash(p['owner_hmac_sha256']) or not _hash(p['body_code_sha256'])
                    or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or p['gpu_completion_verified'] is not False or p['reader_values_collected'] is not False
                    or not sglang_reuse_b_backend(p['dispatch'],methods=('__enter__','keys','get_tensor','__exit__'),owner_counts=True)):
                raise ValueError('SGLANG_READER_SCOPE_INVALID')
            if (p.get('profile_callback_registered') is True and p['phase']!='CALL'
                    and (p['dispatch'] is None or p['dispatch']['profile_hook_installed'] is not True)):
                raise ValueError('SGLANG_READER_SCOPE_PROFILE_INVALID')
            op=p['operation'];qualified=p['source_verified'] and {sensor.MODEL_RUNNER,sensor.WEIGHTS}<=ready
            if p['phase']=='CALL':
                if (op in operations or op in calls or p['dispatch'] is not None or p.get('native_reader_monitor') is not None
                        or p.get('reader_native_dependency') is not None):
                    raise ValueError('SGLANG_READER_SCOPE_ENTRY_INVALID')
                operations.add(op);reader_active[op]=(dict(p),stamp,index,qualified)
            else:
                start=reader_active.pop(op,None)
                if (start is None or set(start[0])!=set(p) or any(start[0][k]!=p[k] for k in set(p)-{'phase','dispatch','native_reader_monitor','reader_native_dependency'})
                        or any(not c['closed'] and c['identity']['parent_operation']==op for c in calls.values())):
                    raise ValueError('SGLANG_READER_SCOPE_PAIR_INVALID')
                reader_scopes.append({**p,'started_ns':start[1],'finished_ns':stamp,'call_seq':start[2],
                    'return_seq':index,'source_pair_verified':start[3] and qualified})
                if p['phase']=='RAISE':gaps.add('supply_reader_scope_raised')
                if p['dispatch'] is None or not p['dispatch']['profile_hook_installed']:
                    gaps.add('supply_reader_dispatch_unavailable')
                elif not p['dispatch']['profile_hook_restored']:
                    gaps.add('supply_reader_dispatch_hook_replaced')
                if p['dispatch'] is not None and p['dispatch']['owner_observation_bound_reached']:
                    gaps.add('supply_reader_owner_observation_bound_reached')
                if 'native_reader_monitor' in p:
                    monitor=p['native_reader_monitor']
                    observed=[n for n in native_calls if n['scope_operation']==op]
                    pending=[n for n in native_active.values() if n[0]['scope_operation']==op]
                    if (monitor is None or monitor['call_count']!=len(observed)+len(pending)
                            or monitor['unfinished_calls']!=len(pending)
                            or not monitor['installed'] and (observed or pending)):
                        raise ValueError('SGLANG_SUPPLY_READER_MONITOR_ACCOUNTING_INVALID')
                    if not monitor['installed'] or not monitor['released'] or not monitor['profile_callback_preserved'] or monitor['gaps']:
                        gaps.add('supply_reader_native_monitor_incomplete')
                    accounting=monitor.get('accounting')
                    if accounting is not None:
                        for method,counts in accounting['methods'].items():
                            details=[n for n in observed if n['method']==method]
                            open_details=[n for n in pending if n[0]['method']==method]
                            if (counts['detail_calls']!=len(details)+len(open_details)
                                    or counts['returns']<sum(n['phase']=='RETURN' for n in details)
                                    or counts['raises']<sum(n['phase']=='RAISE' for n in details)):
                                raise ValueError('SGLANG_SUPPLY_READER_MONITOR_ACCOUNTING_INVALID')
                        if not accounting['counts_complete']:gaps.add('supply_reader_native_counts_incomplete')
                        if accounting['total_raises']:gaps.add('supply_reader_native_call_raised')
                        if monitor['bound_reached']:gaps.add('supply_reader_native_detail_omitted')
                    elif monitor['bound_reached']:gaps.add('supply_reader_native_monitor_bound_reached')
                    if 'parent_results' in monitor and monitor['parent_results']['recorded_returns']!=sum(
                            c['scope_operation']==op for c in parent_results):
                        raise ValueError('SGLANG_READER_PARENT_RESULT_COUNT_INVALID')
                    tasks=[t for t in loader_tasks if t['scope_operation']==op]
                    pending_tasks=[t for t in task_active.values() if t['payload']['scope_operation']==op]
                    if (tasks or pending_tasks) and 'loader_tasks' not in monitor:
                        raise ValueError('SGLANG_SUPPLY_READER_TASK_ACCOUNTING_INVALID')
                    if 'loader_tasks' in monitor:
                        task_monitor=monitor['loader_tasks']
                        if (task_monitor['recorded_calls']!=len(tasks)+len(pending_tasks)
                                or task_monitor['unfinished_calls']!=len(pending_tasks)):
                            raise ValueError('SGLANG_SUPPLY_READER_TASK_ACCOUNTING_INVALID')
                        if task_monitor['gaps']:gaps.add('supply_reader_loader_task_monitor_incomplete')
                        if task_monitor['omitted_calls']:gaps.add('supply_reader_loader_task_detail_omitted')
            if not qualified:gaps.add('supply_reader_scope_source_unverified')
        elif event == 'END':
            if set(p) != {'reason'} or p['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:
                raise ValueError('SGLANG_SUPPLY_END_INVALID')
            ended = True
            if p['reason'] != 'SEALED': gaps.add('supply_cutoff_unverified')
        else:
            raise ValueError('SGLANG_SUPPLY_EVENT_UNSUPPORTED')
        rows.append(item)
    if not ended: gaps.add('supply_recording_end_unobserved')
    if any(not c['closed'] for c in calls.values()): gaps.add('supply_call_end_unobserved')
    if consumption_active: gaps.add('supply_consumption_return_unobserved')
    if reader_active:gaps.add('supply_reader_scope_return_unobserved')
    if native_active:gaps.add('supply_reader_native_return_unobserved')
    if task_active:gaps.add('supply_reader_loader_task_return_unobserved')
    if worker_active:gaps.add('supply_worker_config_return_unobserved')
    if not pairs and slot != 'supconsumption': gaps.add('supply_call_pair_unobserved')
    if slot == 'supconsumption' and not consumption: gaps.add('supply_consumption_call_unobserved')
    if not calls and not consumption and not worker_configs:
        if ready:
            gaps.add('supply_source_bound_without_calls')
        else:
            gaps.add('supply_source_binding_unobserved')
    return rows, {'schema': 'guard-sglang-supply-candidate-summary/1', 'slot': slot,
        'context': context, 'calls': pairs, 'gaps': sorted(gaps), 'recording_closed': ended,
        'consumption_calls': consumption,
        'reader_scopes':reader_scopes,
        **({'reader_parent_results':parent_results} if parent_results or any('parent_results' in (s.get('native_reader_monitor') or {}) for s in reader_scopes) else {}),
        **({'loader_tasks':loader_tasks} if loader_tasks or any('loader_tasks' in (s.get('native_reader_monitor') or {}) for s in reader_scopes) else {}),
        **({'reader_native_calls':native_calls} if any('native_reader_monitor' in s for s in reader_scopes)
            or any('native_reader_monitor' in s[0] for s in reader_active.values()) else {}),
        'worker_config_references':worker_configs,
        **({'worker_dependency_status':dependency_status} if dependency_status else {}),
        'source_modules_observed': sorted(ready),
        'observer_installations': dict(sorted(installations.items())),
        'source_modules_rejected': sorted(rejected),
        'physical_process_binding_verified': False, 'producer_authenticated': False,
        'whole_scope_complete': False, 'gpu_completion_verified': False}

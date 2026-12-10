"""Standalone SGLang header packet wire validation, shared by collectors."""
import stat

READER_SOURCE='36572218870ea26a718cd5211a1e2552a34b187f1da04b2a0990980523c18f0d'
SENSOR_SOURCE='c1ba1192c943ebdf9aa6af20b7c9a3acfe1c3a36f3c950d3a2c9b918b5db7004'
BASE_SOURCE='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'

GAPS={'NATIVE_MODULE_UNAVAILABLE','NATIVE_MODULE_FILE_UNVERIFIED','NATIVE_MODULE_EXPORT_UNVERIFIED',
    'NATIVE_MODULE_BYTES_UNVERIFIED','NATIVE_MODULE_MAPPING_UNVERIFIED','POSIX_PRIVATE_TRIAL_REQUIRED',
    'NORMAL_READER_APPROVAL_MISSING','NATIVE_PACKAGE_VERSION_UNVERIFIED','CURRENT_PROCESS_CONTEXT_UNVERIFIED',
    'PRIVATE_TRIAL_PARENT_UNVERIFIED','PRIVATE_TRIAL_DIRECTORY_UNVERIFIED','PRIVATE_TRIAL_FILE_UNVERIFIED',
    'NATIVE_MODULE_FINAL_IDENTITY_UNVERIFIED','CURRENT_PROCESS_CHANGED','NATIVE_READER_TRIAL_UNAVAILABLE'}

def integer(value):return type(value) is int and 0<=value<2**63


def _hash(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)


def validate_worker_export(value,config,*,trial,_context,body_receipt,dependency_config_sha256,
        expected_model_source_sha256,expected_context):
    """Closed public metadata before raw readback; not a sealed source join.

    Both the standalone file reader and controller reuse this function. It
    invokes no model/native function and accepts no archive-selected code.
    """
    trial.validate_input(config)
    keys={'schema','header_config_sha256','dependency_export_sha256','dependency_config_sha256',
        'reader_source_sha256','sensor_source_sha256','context_source_sha256','started_ns','finished_ns',
        'body_trigger','source_context','packet','same_sealed_worker_operation_verified',
        'producer_authenticated','whole_check_verified'}
    if (type(value) is not dict or set(value)!=keys
            or value['schema']!='guard-sglang-worker-reader-header-export/1'
            or value['reader_source_sha256']!=READER_SOURCE or value['sensor_source_sha256']!=SENSOR_SOURCE
            or value['context_source_sha256']!=BASE_SOURCE
            or value['header_config_sha256']!=trial._sha(trial._canonical(config))
            or not _hash(value['dependency_export_sha256'])
            or not _hash(dependency_config_sha256) or value['dependency_config_sha256']!=dependency_config_sha256
            or not _hash(expected_model_source_sha256)
            or any(value[k] is not False for k in ('same_sealed_worker_operation_verified','producer_authenticated','whole_check_verified'))
            or not _context(value['source_context']) or value['source_context']!=expected_context
            or not integer(value['started_ns']) or not integer(value['finished_ns'])
            or value['started_ns']>value['finished_ns']):
        raise ValueError('SGLANG_READER_WORKER_EXPORT_UNVERIFIED')
    trigger=value['body_trigger']
    if (type(trigger) is not dict or set(trigger)!={'point','source_module','operation','source_sha256',
            'body_code_sha256','source_context','python_load_body_boundary'}
            or trigger['point']!='ModelRunner.load_model'
            or trigger['source_module']!='sglang.srt.model_executor.model_runner'
            or not integer(trigger['operation']) or trigger['operation']==0
            or trigger['source_sha256']!=expected_model_source_sha256 or not _hash(trigger['body_code_sha256'])
            or trigger['source_context']!=expected_context):
        raise ValueError('SGLANG_READER_WORKER_TRIGGER_UNVERIFIED')
    boundary=body_receipt(trigger['python_load_body_boundary'],expected_model_source_sha256,
        trigger['body_code_sha256'],expected_context['pid'],finished_ns=value['started_ns'])
    if boundary is None or boundary['python_body_return_observed'] is not True:
        raise ValueError('SGLANG_READER_WORKER_BODY_RETURN_UNVERIFIED')
    validate_packet(value['packet'],config,trial=trial,_context=_context)
    packet=value['packet']
    if (not value['started_ns']<=packet['started_ns']<=packet['finished_ns']<=value['finished_ns']
            or any(packet[k] is not None and packet[k]!=expected_context for k in ('context_before','context_after'))):
        raise ValueError('SGLANG_READER_WORKER_PACKET_ORDER_OR_ACTOR_UNVERIFIED')

def validate_packet(packet,config,*,trial,_context):
    trial.validate_input(config)
    keys={'schema','version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256','input_kind',
        'started_ns','finished_ns','context_before','context_after','reader','extension_sha256','package_version',
        'source_file_identity','cases','stage','gap','EXAMPLE_private_parent_override','normal_header_processed','package_version_scope','reader_policy_value',
        'native_format_object_and_corrupt_controls_complete','actual_model_consumption_verified',
        'fallback_selection_verified','independent_file_network_code_side_effects_verified','producer_authenticated','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=keys or packet['schema']!='guard-sglang-native-reader-header-trial/2'
            or any(packet[k]!=config[k] for k in ('version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256','reader','extension_sha256','input_kind'))
            or packet['package_version'] not in (None,config['package_version'])
            or packet['package_version_scope']!='already_loaded_python_module_attribute'
            or packet['reader_policy_value']!=trial.approved_policy_reader(config)
            or any(not integer(packet[k]) for k in ('started_ns','finished_ns')) or packet['started_ns']>packet['finished_ns']
            or type(packet['stage']) is not str or packet['stage'] not in ('preflight','native_header_controls','complete')
            or packet['gap'] is not None and (type(packet['gap']) is not str or packet['gap'] not in GAPS)
            or any(type(packet[k]) is not bool for k in ('EXAMPLE_private_parent_override','normal_header_processed','native_format_object_and_corrupt_controls_complete'))
            or any(packet[k] is not False for k in ('actual_model_consumption_verified','fallback_selection_verified',
                'independent_file_network_code_side_effects_verified','producer_authenticated','whole_scope_complete'))):
        raise ValueError('SGLANG_READER_TRIAL_PACKET_UNVERIFIED')
    for key in ('context_before','context_after'):
        if packet[key] is not None and not _context(packet[key]):raise ValueError('SGLANG_READER_TRIAL_CONTEXT_UNVERIFIED')
    identity=packet['source_file_identity']
    if identity is not None and (type(identity) is not list or len(identity)!=9
            or any(type(v) is not int or not 0<=v<2**64 for v in identity) or not stat.S_ISREG(identity[2])
            or identity[2]&0o022 or identity[8]!=1 or not 4<identity[5]<=33554432):
        raise ValueError('SGLANG_READER_TRIAL_EXTENSION_UNVERIFIED')
    rows=packet['cases'];cases=trial.harmless_cases()
    if type(rows) is not list or len(rows)>4:raise ValueError('SGLANG_READER_TRIAL_CASES_UNVERIFIED')
    fields={'case','input_sha256','input_bytes','input_unchanged','constructor_entered','keys_call_returned',
        'context_manager_returned','native_format_error_observed','unexpected_error_observed','expected','raw_keys_or_values_collected'}
    for row,(name,raw) in zip(rows,cases.items()):
        if (type(row) is not dict or set(row)!=fields or row['case']!=name or row['input_sha256']!=trial._sha(raw)
                or type(row['input_bytes']) is not int or row['input_bytes']!=len(raw)
                or row['expected']!=('normal_header' if name=='normal.safetensors' else 'native_rejection')
                or row['raw_keys_or_values_collected'] is not False
                or any(type(row[k]) is not bool for k in fields-{'case','input_sha256','input_bytes','expected'})
                or row['keys_call_returned'] and not row['constructor_entered']
                or row['context_manager_returned'] and not row['constructor_entered']):
            raise ValueError('SGLANG_READER_TRIAL_CASES_UNVERIFIED')
    complete=packet['stage']=='complete'
    if complete and (packet['gap'] is not None or len(rows)!=4 or identity is None
            or packet['reader_policy_value'] is None
            or not _context(packet['context_before']) or packet['context_before']!=packet['context_after']
            or packet['package_version']!=config['package_version']):raise ValueError('SGLANG_READER_TRIAL_COMPLETION_UNVERIFIED')
    normal=bool(complete and rows[0]['constructor_entered'] and rows[0]['keys_call_returned']
        and rows[0]['context_manager_returned'] and rows[0]['input_unchanged']
        and not rows[0]['unexpected_error_observed'] and not rows[0]['native_format_error_observed'])
    denied=bool(normal and all(c['native_format_error_observed'] and c['input_unchanged']
        and not c['constructor_entered'] and not c['keys_call_returned'] and not c['unexpected_error_observed'] for c in rows[1:]))
    if packet['normal_header_processed']!=normal or packet['native_format_object_and_corrupt_controls_complete']!=denied:
        raise ValueError('SGLANG_READER_TRIAL_OUTCOME_UNVERIFIED')


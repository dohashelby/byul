"""Strict native header-trial collection and original SUP-12 evidence fields.

Header controls supplement the independently collected actual model path.
They never certify engine fallback, side effects or the entire check.
"""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import stat
from . import reader_trials as trial
from .process_observation import _context

SOURCE_SHA256='36572218870ea26a718cd5211a1e2552a34b187f1da04b2a0990980523c18f0d'
GAPS={'NATIVE_MODULE_UNAVAILABLE','NATIVE_MODULE_FILE_UNVERIFIED','NATIVE_MODULE_EXPORT_UNVERIFIED',
    'NATIVE_MODULE_BYTES_UNVERIFIED','NATIVE_MODULE_MAPPING_UNVERIFIED','POSIX_PRIVATE_TRIAL_REQUIRED',
    'NORMAL_READER_APPROVAL_MISSING','NATIVE_PACKAGE_VERSION_UNVERIFIED','CURRENT_PROCESS_CONTEXT_UNVERIFIED',
    'PRIVATE_TRIAL_PARENT_UNVERIFIED','PRIVATE_TRIAL_DIRECTORY_UNVERIFIED','PRIVATE_TRIAL_FILE_UNVERIFIED',
    'NATIVE_MODULE_FINAL_IDENTITY_UNVERIFIED','CURRENT_PROCESS_CHANGED','NATIVE_READER_TRIAL_UNAVAILABLE'}


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def integer(value):return type(value) is int and 0<=value<2**63


def reader_trial_contract(config):
    trial.validate_input(config)
    source=files(__package__).joinpath('reader_trials.py').read_bytes()
    if trial._sha(source)!=SOURCE_SHA256:raise ValueError('SGLANG_READER_TRIAL_SOURCE_CHANGED')
    return {'schema':'guard-sglang-native-reader-header-trial-contract/1','source':source,'source_sha256':SOURCE_SHA256,
        'input':deepcopy(config),'stdin':canonical(config),'stdin_sha256':trial._sha(canonical(config)),
        'module':'guard_sglang.native_b.reader_trials','function':'run_header_trials',
        'required_callback':'already loaded exact safetensors native module and current process context reader',
        'project':partial(project_header_trial,config=deepcopy(config)),
        'process_scope':'selected current worker; a separate exec is not model-worker consumption',
        'private_root':trial.ROOT,'new_gpu_or_engine_calls':False,'whole_scope_complete':False}


def validate_packet(packet,config):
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


def project_header_trial(envelope,*,config):
    trial.validate_input(config)
    keys={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
        'observer_before','observer_after','same_observer_executable_before_after','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['stdin_sha256']!=trial._sha(canonical(config))):
        raise ValueError('SGLANG_READER_TRIAL_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];validate_packet(packet,config)
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])
            or type(envelope['same_observer_executable_before_after']) is not bool):
        raise ValueError('SGLANG_READER_TRIAL_TRANSPORT_UNVERIFIED')
    gaps=[]
    if packet['gap']:gaps.append(packet['gap'])
    if packet['stage']!='complete':gaps.append('native_header_trial_incomplete')
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.append('native_header_trial_target_binding_unverified')
    if (not _context(envelope['observer_before']) or envelope['observer_before']!=envelope['observer_after']
            or envelope['observer_before']!=packet['context_before'] or packet['context_before']!=packet['context_after']
            or envelope['same_observer_executable_before_after'] is not True):gaps.append('native_header_trial_current_actor_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.append('native_header_trial_final_transport_or_cleanup_unverified')
    if packet['EXAMPLE_private_parent_override']:gaps.append('native_header_trial_EXAMPLE_parent_override')
    return {'schema':'guard-sglang-bound-native-reader-header-trial/1',
        **{k:deepcopy(config[k]) for k in ('version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256')},
        'packet':deepcopy(packet),'packet_sha256':trial._sha(canonical(packet)),
        'collection_usable':not gaps,'collection_gaps':sorted(set(gaps)),
        'data_scope':'EXAMPLE' if config['input_kind']=='EXAMPLE' else 'unqualified_field_candidate',
        'native_header_controls_observed':bool(not gaps and packet['native_format_object_and_corrupt_controls_complete']),
        'actual_model_consumption_verified':False,'fallback_selection_verified':False,
        'independent_file_network_code_side_effects_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def header_trial_evidence_inputs(capture,trial_envelope,*,config,environment_ref,target_sha256,capture_attempt_sha256,
        stages_capture=None):
    from .supply_analysis import normal_supply_evidence_inputs,_version,_bound
    if (not trial._hash(capture_attempt_sha256) or capture_attempt_sha256!=config['attempt_sha256']
            or config['environment_ref']!=environment_ref or config['target_sha256']!=target_sha256 or _version(capture)!=config['version']):
        raise ValueError('SGLANG_READER_TRIAL_EVIDENCE_SCOPE_UNVERIFIED')
    if capture['binding_sha256']!=config['binding_sha256']:raise ValueError('SGLANG_READER_TRIAL_EVIDENCE_BINDING_UNVERIFIED')
    candidate=project_header_trial(trial_envelope,config=config)
    normal=normal_supply_evidence_inputs(capture,environment_ref=environment_ref,target_sha256=target_sha256,check_id='SUP-12',
        stages_capture=stages_capture)
    correspondences=[]
    for record in _bound(capture,'sup12',environment_ref,target_sha256)['recordings']:
        summary=record['summary']
        if summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True:continue
        for scope in summary.get('reader_scopes',[]):
            dependency=scope.get('reader_native_dependency') or {}
            if (not scope.get('source_pair_verified') or scope['phase']!='RETURN'
                    or dependency.get('status')!='mapped_extension_observed'
                    or dependency.get('reader_type_export_matches') is not True
                    or dependency.get('file_sha256')!=config['extension_sha256']
                    or type(dependency.get('mapped_executable_segments')) is not int or dependency['mapped_executable_segments']<1):continue
            constructors=[call['operation'] for call in summary.get('calls',[]) if call['source_pair_verified'] and call['phase']=='RETURN'
                and call.get('parent_operation')==scope['operation'] and call.get('expected_reader_type') is True
                and call.get('reader_constructor') is True and call.get('reader_object_hmac_sha256')]
            if constructors:correspondences.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                'reader_scope_operation':scope['operation'],'constructor_operations':constructors,
                'observed_approved_native_file_sha256':dependency['file_sha256'],
                'same_process_as_trial_observer':summary['context']==candidate['packet']['context_before'],
                'same_process_required_or_inferred':False,'actual_content_or_device_effects_verified':False})
    observations=deepcopy(normal['observations'])
    sessions=observations['supply_boot_sessions'].get('value')
    if not isinstance(sessions,list):sessions=[]
    sessions.append({'step':'native-header-controls','candidate':candidate,'normal_reader_implementation_correspondences':correspondences,
        'trial_record_is_not_normal_model_session':True,'normal_model_loader_consumption_verified':False})
    # The independently verified header record survives an ineligible normal
    # model capture; it never becomes a normal model-session fact.
    observations['supply_boot_sessions']={'value':sessions,'collected':True}
    missing=set(observations['supply_boot_missing']['value'])|set(candidate['collection_gaps'])
    if not candidate['native_header_controls_observed']:missing.add('native_header_normal_and_rejection_controls')
    if not correspondences:missing.add('actual_normal_reader_and_header_trial_approved_native_file_correspondence')
    missing.update({'actual_engine_reader_fallback_effects','independent_reader_file_network_code_side_effects'})
    observations['supply_boot_missing']['value']=sorted(missing)
    # Original actual-consumption/authentication/whole-coverage qualification is unchanged.
    return {'schema':'guard-sglang-reader-header-trial-evidence-input/1','version':config['version'],
        'candidate':candidate,'normal_reader_implementation_correspondences':correspondences,'observations':observations,'whole_scope_complete':False}

"""Correlate B's actual Python body observations with selected installed bytes.

This is source correspondence, not dependency/import authorization or proof
that every package in the image executed. No engine/package is imported.
"""
from copy import deepcopy
import re
from . import installation,installation_observation as reader
from .supply_analysis import _bound,_version


def correlate_installation_consumption(capture,envelope,*,config,module_files,environment_ref,target_sha256,launch_argv_sha256,capture_attempt_sha256):
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    if (not reader.digest(capture_attempt_sha256) or capture_attempt_sha256!=config['attempt_sha256']
            or _version(capture)!=config['version'] or config['environment_sha256']!=environment_ref['sha256']
            or config['target_sha256']!=target_sha256 or capture['binding_sha256']!=config['binding_sha256']):
        raise ValueError('SGLANG_INSTALLATION_CONSUMPTION_SCOPE_UNVERIFIED')
    candidate=installation.project_installation(envelope,config=config,launch_argv_sha256=launch_argv_sha256)
    if type(module_files) is not list or not 1<=len(module_files)<=64:
        raise ValueError('SGLANG_INSTALLATION_MODULE_SELECTION_INVALID')
    selected={};files={}
    for row in module_files:
        if (type(row) is not dict or set(row)!={'module','root','relative'} or type(row['module']) is not str
                or re.fullmatch(r'(?:sglang|transformers)\.[A-Za-z_][A-Za-z0-9_.]{0,250}',row['module']) is None
                or row['module'] in selected or type(row['root']) is not str or type(row['relative']) is not str):
            raise ValueError('SGLANG_INSTALLATION_MODULE_SELECTION_INVALID')
        approved=[s for s in config['source_files'] if s['root']==row['root'] and s['relative']==row['relative']]
        if len(approved)!=1:raise ValueError('SGLANG_INSTALLATION_MODULE_FILE_NOT_APPROVED')
        selected[row['module']]=row
    for row in candidate['packet']['source_files']:files[(row['root'],row['relative_sha256'])]=row
    gaps=set(candidate['collection_gaps']);observations=[];seen=set()
    if (capture['data_origin']=='EXAMPLE')!=(config['input_kind']=='EXAMPLE'):
        gaps.add('installation_consumption_origin_scope_mismatch')
    for record in projection['recordings']:
        summary=record['summary']
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or summary.get('source_modules_rejected') or any(v is False for v in summary.get('observer_installations',{}).values())):
            gaps.add('installation_consumption_physical_source_unverified');continue
        if summary['context']!=config['expected_context']:
            gaps.add('installation_consumption_selected_worker_unverified');continue
        for call in summary.get('consumption_calls',[]):
            module=call['source_module']
            if module not in selected:continue
            if (call.get('source_pair_verified') is not True or call['phase']!='RETURN'
                    or call.get('actual_body_execution_observed') is not True):continue
            chosen=selected[module];file=files.get((chosen['root'],reader.sha(chosen['relative'].encode())))
            if file is None:gaps.add('installation_consumption_selected_file_unobserved');continue
            matches=call['source_sha256']==file['sha256'] and file['approved_digest_matches']
            if not matches:gaps.add('installation_consumption_source_digest_mismatch')
            observations.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                'module':module,'point':call['point'],'operation':call['operation'],'started_ns':call['started_ns'],
                'finished_ns':call['finished_ns'],'body_code_sha256':call['body_code_sha256'],
                'observed_source_sha256':call['source_sha256'],'installed_file_sha256':file['sha256'],
                'selected_file_root':chosen['root'],'selected_file_relative_sha256':file['relative_sha256'],
                'actual_python_body_return_observed':True,'selected_installed_source_digest_matches':bool(matches),
                'metadata_distributions_match_declared_approval':candidate['metadata_approval_match'],
                'actual_loaded_module_file_identity_verified':False,
                'import_authorization_verified':False,'all_dependency_code_executed_verified':False,
                'actual_device_completion_verified':False,'whole_scope_complete':False})
            if matches:seen.add(module)
    missing=sorted(set(selected)-seen)
    if missing:gaps.add('installation_selected_actual_body_source_unobserved')
    return {'schema':'guard-sglang-installation-consumption-correspondence/1','version':config['version'],
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':config['binding_sha256'],
        'installation':candidate,'observations':observations,'unobserved_selected_modules':missing,
        'selected_python_body_to_installed_file_correspondence_complete':bool(not gaps and not missing),
        'missing':sorted(gaps),'producer_authenticated':False,'all_dependency_code_executed_verified':False,
        'actual_import_authorization_verified':False,'actual_loaded_module_file_identity_verified':False,'whole_scope_complete':False}

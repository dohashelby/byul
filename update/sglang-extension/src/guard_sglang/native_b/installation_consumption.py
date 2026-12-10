"""Correlate B's actual Python body observations with selected installed bytes.

This is source correspondence, not dependency/import authorization or proof
that every package in the image executed. No engine/package is imported.
"""
from copy import deepcopy
import re
from guard.models import canonical_json
from . import installation,installation_observation as reader
from .supply_analysis import _bound,_version,config_parser_delegation


def prepare_worker_installation(export_raw,*,primary_kwargs,installation_policy,expected_image_proof_sha256):
    """Reuse the selected-PID installation reader after an exact worker join.

    Static independently selected roots/digests/metadata stay policy inputs.
    PID and mount come only from the existing source-bound worker collector.
    """
    from .worker_dependency_join import correlate_worker_dependency_export
    joined=correlate_worker_dependency_export(export_raw,**primary_kwargs)
    source=primary_kwargs['config']['artifact_config']
    scope=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind')
    fields={'schema',*scope,'roots','source_files','approved_distributions'}
    if (not reader.digest(expected_image_proof_sha256) or expected_image_proof_sha256!=source['image_proof_sha256']
            or type(installation_policy) is not dict or set(installation_policy)!=fields
            or any(installation_policy[k]!=source[k] for k in scope)):
        raise ValueError('SGLANG_WORKER_INSTALLATION_POLICY_SCOPE_UNVERIFIED')
    config={**deepcopy(installation_policy),'expected_context':deepcopy(source['expected_context']),
        'expected_mount_namespace':source['expected_mount_namespace']}
    recipe=installation.installation_contract(config)
    ready=joined['same_sealed_worker_operation_verified']
    return {'schema':'guard-sglang-source-worker-installation-inputs/1','version':source['version'],
        'worker_join':joined,'source_image_proof_sha256':source['image_proof_sha256'],
        'installation_input_ready':ready,'config':config if ready else None,
        'input_sha256':recipe['stdin_sha256'] if ready else None,
        'installation_reader_source_sha256':recipe['source_sha256'],
        'approval_origin_authenticated':False,'whole_scope_complete':False}


def _body_candidates(call):
    if (call.get('source_pair_verified') is not True or call['phase']!='RETURN'
            or call.get('actual_body_execution_observed') is not True):return []
    candidates=[call]
    if call['source_module']=='sglang.srt.configs.model_config' and call['point']=='ModelConfig.__init__':
        child=config_parser_delegation(call)
        if child['same_getter_parser_input_and_return_observed']:
            body=child['parser_body']
            candidates.append({**call,'source_module':'sglang.srt.utils.hf_transformers.config',
                'point':'HfModelConfigParser.parse','source_sha256':body['source_sha256'],
                'body_code_sha256':body['body_code_sha256'],'parent_point':call['point'],
                'parent_operation':call['operation'],'parser_child_correspondence':child,
                'operation_scope':'parent_consumption_operation','parser_call_index':1,
                'source_file_read_brackets_body_call_verified':False})
    return candidates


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
    gaps=set(candidate['collection_gaps']);observations=[];seen=set();original_rows={};repeated=0
    if (capture['data_origin']=='EXAMPLE')!=(config['input_kind']=='EXAMPLE'):
        gaps.add('installation_consumption_origin_scope_mismatch')
    for record in projection['recordings']:
        summary=record['summary']
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or summary.get('source_modules_rejected') or any(v is False for v in summary.get('observer_installations',{}).values())):
            gaps.add('installation_consumption_physical_source_unverified');continue
        if summary['context']!=config['expected_context']:
            gaps.add('installation_consumption_selected_worker_unverified');continue
        for call in (body_fact for parent in summary.get('consumption_calls',[])
                for body_fact in _body_candidates(parent)):
            module=call['source_module']
            if module not in selected:continue
            if (call.get('source_pair_verified') is not True or call['phase']!='RETURN'
                    or call.get('actual_body_execution_observed') is not True):continue
            identity=(record['sha256'],canonical_json(summary['context']),call['operation'],call['point'])
            fingerprint=canonical_json(call)
            if identity in original_rows:
                if original_rows[identity]!=fingerprint:raise ValueError('SGLANG_INSTALLATION_CONSUMPTION_CONFLICTING_ORIGINAL')
                repeated+=1;continue
            original_rows[identity]=fingerprint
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
            if 'parser_child_correspondence' in call:
                observations[-1].update({key:deepcopy(call[key]) for key in
                    ('parent_point','parent_operation','operation_scope','parser_call_index',
                     'parser_child_correspondence','source_file_read_brackets_body_call_verified')})
            if matches:seen.add(module)
    missing=sorted(set(selected)-seen)
    if missing:gaps.add('installation_selected_actual_body_source_unobserved')
    return {'schema':'guard-sglang-installation-consumption-correspondence/1','version':config['version'],
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':config['binding_sha256'],
        'installation':candidate,'observations':observations,'unobserved_selected_modules':missing,
        'identical_replayed_body_rows_omitted':repeated,
        'selected_python_body_to_installed_file_correspondence_complete':bool(not gaps and not missing),
        'missing':sorted(gaps),'producer_authenticated':False,'all_dependency_code_executed_verified':False,
        'actual_import_authorization_verified':False,'actual_loaded_module_file_identity_verified':False,'whole_scope_complete':False}

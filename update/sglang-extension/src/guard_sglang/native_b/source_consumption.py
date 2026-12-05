"""Actual source/body receipts to independently selected RECORD file reads.

No self-approval, whole-dependency inference or device requirement is added.
The exact existing capture and artifact source/actor/attempt gates are reused.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import supply,record_set,source_provenance,sensor
from .supply_analysis import _bound,_version


def correlate_worker_body_files(capture,receipt,records,*,probe_envelope,probe_config,batch_total_file_bytes,collections,
        environment_ref,target_sha256,capture_attempt_sha256):
    supply.validate_supply_receipt(receipt)
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    if (type(probe_config) is not dict or receipt['slot']!='supconsumption' or _version(capture)!=receipt['version'] or projection['session']!=receipt['session']
            or capture['receipt_sha256']!=sha256_hex(canonical_json(receipt)) or probe_config.get('version')!=receipt['version']
            or probe_config.get('environment_sha256')!=environment_ref['sha256'] or probe_config.get('target_sha256')!=target_sha256
            or capture['binding_sha256']!=probe_config.get('binding_sha256') or capture_attempt_sha256!=probe_config.get('attempt_sha256')
            or (capture['data_origin']=='EXAMPLE')!=(probe_config.get('input_kind')=='EXAMPLE')):
        raise ValueError('SGLANG_BODY_FILE_CORRESPONDENCE_SCOPE_UNVERIFIED')
    files=record_set.review_record_set(records,probe_envelope=probe_envelope,probe_config=probe_config,
        batch_total_file_bytes=batch_total_file_bytes,collections=collections)
    missing=set(files['missing']);facts=[]
    for record in projection['recordings']:
        summary=record['summary']
        missing.update(summary.get('gaps',[]))
        if summary['context']!=probe_config['expected_context'] or summary.get('physical_process_binding_verified') is not True:
            missing.add('body_file_selected_current_worker_unverified');continue
        for call in summary.get('worker_config_references',[]):
            before,after=call.get('source_body_file_before'),call.get('source_body_file_after')
            body_receipt=sensor.sglang_reuse_b_load_body_receipt(call.get('python_load_body_boundary'),
                call['source_sha256'],call['body_code_sha256'],summary['context']['pid'],
                started_ns=call['started_ns'],finished_ns=call['finished_ns'])
            valid=bool(call.get('source_pair_verified') and call['phase']=='RETURN'
                and body_receipt is not None and body_receipt['python_body_return_observed'])
            for value,latest in ((before,call['started_ns']),(after,call['finished_ns'])):
                if not source_provenance.valid_snapshot(value,module_name=call['source_module'],qualname=call['point'],
                        source_sha256=call['source_sha256'],body_code_sha256=call['body_code_sha256'],context=summary['context'],latest_ns=latest):
                    raise ValueError('SGLANG_BODY_FILE_PROVENANCE_WIRE_UNVERIFIED')
            scopes=('current_worker_sys_modules','EXAMPLE_explicit_module_table') if capture['data_origin']=='EXAMPLE' else ('current_worker_sys_modules',)
            positive=bool(valid and before and after and before['selected_current_body_file_correspondence']
                and after['selected_current_body_file_correspondence'] and before['same_context'] and after['same_context']
                and before['module_table_scope'] in scopes and after['module_table_scope'] in scopes
                and before['source_file_identity']==after['source_file_identity']
                and before['selected_path_sha256']==after['selected_path_sha256'] and call['started_ns']<=after['started_ns']
                and before['finished_ns']<=body_receipt['entered_ns']<=body_receipt['returned_ns']<=after['started_ns'])
            matched=[]
            if positive:
                matched=[file for file in files['file_observations'] if file['selected_path_sha256']==before['selected_path_sha256']
                    and file['context']==summary['context'] and file['observed_file_identity']==before['source_file_identity']
                    and file['actual_complete_file_sha256']==call['source_sha256']
                    and file['complete_file_digest_matches_record'] and file['actual_size_matches_record']]
            if not matched:missing.add('selected_actual_body_to_approved_file_unobserved')
            facts.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],'operation':call['operation'],
                'original_recording_gaps':deepcopy(summary.get('gaps',[])),
                'point':call['point'],'body_code_sha256':call['body_code_sha256'],'actual_worker_python_body_return_observed':valid,
                'source_file_before':deepcopy(before),'source_file_after':deepcopy(after),
                'matched_actual_file_reads':deepcopy(matched),'selected_body_current_file_correspondence_verified':bool(matched),
                'original_import_open_inode_verified':False,'import_or_deployment_authorization_verified':False,
                'complete_dependency_closure_verified':False,'actual_device_completion_verified':False})
    if not facts:missing.add('selected_worker_body_file_receipt_unobserved')
    missing.update({'independently_approved_actual_active_dependency_scope','actual_image_mount_and_deployment_authority_policy'})
    return {'schema':'guard-sglang-worker-body-selected-file-correspondence/1','version':receipt['version'],
        'record_set_review':files,'observations':facts,'missing':sorted(missing),
        'selected_body_files_correspond':bool(facts and all(f['selected_body_current_file_correspondence_verified'] for f in facts)),
        'complete_dependency_closure_verified':False,'import_or_deployment_authorization_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False}

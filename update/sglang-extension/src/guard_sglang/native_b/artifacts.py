"""Fixed byte/mapping inventory recipe, separate from RECORD declarations."""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import stat
from . import artifact_observation as reader,installation_observation,process_observation

SOURCE_SHA256='5948f425967b28f40e24ac29f2b10aaa07a91928b8a7fa6f046595e9bed035ed'
FILE_GAPS={'SELECTED_ARTIFACT_SYMLINK','SELECTED_ARTIFACT_TYPE_OR_LINK_UNVERIFIED','SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED',
    'SELECTED_ARTIFACT_TOTAL_BUDGET_EXCEEDED','SELECTED_ARTIFACT_CHANGED','SELECTED_ARTIFACT_UNREADABLE'}
GAPS=FILE_GAPS|{'SELECTED_ARTIFACT_FINAL_IDENTITY_CHANGED','SELECTED_NATIVE_EXECUTABLE_MAPPING_UNOBSERVED',
    'ARTIFACT_FINAL_ACTOR_OR_MOUNT_CHANGED','ARTIFACT_ACTOR_OR_MAPS_UNVERIFIED','ARTIFACT_CURRENT_ACTOR_MISMATCH',
    'ARTIFACT_MOUNT_NAMESPACE_MISMATCH','ACTOR_MAPS_BYTE_BOUND_OR_FORMAT','ACTOR_MAPS_FORMAT_UNVERIFIED','ACTOR_MAPS_ENTRY_BOUND'}


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()


def artifact_contract(config):
    reader.validate_input(config)
    if not process_observation._context(config['expected_context']):raise ValueError('SGLANG_ARTIFACT_ACTOR_INPUT_INVALID')
    source=files(__package__).joinpath('artifact_observation.py').read_bytes()
    helper=files(__package__).joinpath('installation_observation.py').read_bytes()
    process=files(__package__).joinpath('process_observation.py').read_bytes()
    if reader.sha(source)!=SOURCE_SHA256 or reader.sha(helper)!=reader.INSTALLATION_SHA256 or reader.sha(process)!=installation_observation.PROCESS_SHA256:
        raise ValueError('SGLANG_ARTIFACT_SOURCE_CHANGED')
    stdin=canonical(config)
    if len(stdin)>131072:raise ValueError('SGLANG_ARTIFACT_INPUT_BYTE_BOUND')
    return {'schema':'guard-sglang-selected-artifact-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'stdin':stdin,'stdin_sha256':reader.sha(stdin),'stdout_byte_limit':524288,
        'dependency_assets':{'guard_sglang_installation_observation.py':{'source':helper,'sha256':reader.INSTALLATION_SHA256},
            'guard_sglang_process_observation.py':{'source':process,'sha256':installation_observation.PROCESS_SHA256}},
        'project':partial(project_artifacts,config=deepcopy(config)),
        'execution_mode':'fixed selected-container stdlib reader, no engine/package/.pth/entrypoint execution',
        'whole_scope_complete':False}


def validate_packet(packet,config):
    reader.validate_input(config)
    scope={'version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256','input_kind'}
    keys=scope|{'schema','started_ns','finished_ns','actor_before','actor_after','mount_namespace','maps_before_sha256','maps_after_sha256','last_observation_stage',
        'artifacts','gaps','selected_files_complete','all_selected_declared_digests_match','unselected_executable_file_count',
        'unselected_executable_files','unselected_executable_details_omitted','actual_entrypoint_execution_verified',
        'actual_native_calls_or_content_consumption_verified','whole_dependency_scope_verified','image_proof_authenticated',
        'producer_authenticated','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=keys or packet['schema']!='guard-sglang-selected-artifact-observation/1'
            or any(packet[k]!=config[k] for k in scope)
            or any(not reader.integer(packet[k]) for k in ('started_ns','finished_ns')) or packet['started_ns']>packet['finished_ns']
            or type(packet['gaps']) is not list or any(type(v) is not str or v not in GAPS for v in packet['gaps'])
            or packet['gaps']!=sorted(set(packet['gaps']))
            or type(packet['last_observation_stage']) is not str or packet['last_observation_stage'] not in
                ('actor_before','maps_before','selected_files','maps_after','final_selected_files','actor_after')
            or any(type(packet[k]) is not bool for k in ('selected_files_complete','all_selected_declared_digests_match'))
            or any(packet[k] is not False for k in ('actual_entrypoint_execution_verified','actual_native_calls_or_content_consumption_verified',
                'whole_dependency_scope_verified','image_proof_authenticated','producer_authenticated','whole_scope_complete'))
            or type(packet['artifacts']) is not list or len(packet['artifacts'])>len(config['artifacts'])):
        raise ValueError('SGLANG_ARTIFACT_PACKET_UNVERIFIED')
    for key in ('actor_before','actor_after'):
        if packet[key] is not None and not process_observation._context(packet[key]):raise ValueError('SGLANG_ARTIFACT_ACTOR_UNVERIFIED')
    if packet['mount_namespace'] is not None and not reader.integer(packet['mount_namespace'],1):raise ValueError('SGLANG_ARTIFACT_NAMESPACE_UNVERIFIED')
    for key in ('maps_before_sha256','maps_after_sha256'):
        if packet[key] is not None and not reader.digest(packet[key]):raise ValueError('SGLANG_ARTIFACT_MAPS_UNVERIFIED')
    for row,selected in zip(packet['artifacts'],config['artifacts']):
        fields={'root','relative_sha256','role','file','declared_digest_matches','executable_segments_before',
            'executable_segments_after','mapped_through_collection','gap'}
        if (type(row) is not dict or set(row)!=fields or row['root']!=selected['root'] or row['role']!=selected['role']
                or row['relative_sha256']!=reader.sha(selected['relative'].encode())
                or any(type(row[k]) is not bool for k in ('declared_digest_matches','mapped_through_collection'))
                or any(not reader.integer(row[k],0,8192) for k in ('executable_segments_before','executable_segments_after'))
                or row['gap'] is not None and (type(row['gap']) is not str or row['gap'] not in FILE_GAPS)):
            raise ValueError('SGLANG_ARTIFACT_RECORD_UNVERIFIED')
        file=row['file']
        if file is not None:
            if (type(file) is not dict or set(file)!={'identity','bytes_hashed','sha256','complete_file_hashed','elf_magic_observed','group_or_other_writable'}
                    or type(file['identity']) is not list or len(file['identity'])!=9
                    or any(not reader.integer(v,0,2**64-1) for v in file['identity']) or not stat.S_ISREG(file['identity'][2]) or file['identity'][8]!=1
                    or not reader.integer(file['bytes_hashed'],0,selected['max_bytes']) or file['bytes_hashed']!=file['identity'][5]
                    or not reader.digest(file['sha256']) or file['complete_file_hashed'] is not True
                    or type(file['elf_magic_observed']) is not bool or type(file['group_or_other_writable']) is not bool
                    or file['group_or_other_writable']!=bool(file['identity'][2]&0o022)
                    or row['declared_digest_matches']!=(file['sha256']==selected['sha256'])):
                raise ValueError('SGLANG_ARTIFACT_FILE_UNVERIFIED')
        elif row['declared_digest_matches'] or row['mapped_through_collection'] or not row['gap']:
            raise ValueError('SGLANG_ARTIFACT_MISSING_FILE_UNVERIFIED')
        if row['mapped_through_collection'] and (not row['executable_segments_before'] or not row['executable_segments_after']):
            raise ValueError('SGLANG_ARTIFACT_MAPPING_UNVERIFIED')
    count=packet['unselected_executable_file_count'];rows=packet['unselected_executable_files'];omitted=packet['unselected_executable_details_omitted']
    if (type(rows) is not list or len(rows)>256 or not reader.integer(omitted,0,16384)
            or count is None and (rows or omitted) or count is not None and (not reader.integer(count,0,16384) or count!=len(rows)+omitted)):
        raise ValueError('SGLANG_ARTIFACT_MAP_ACCOUNTING_UNVERIFIED')
    seen=set()
    for row in rows:
        if (type(row) is not dict or set(row)!={'device_major','device_minor','inode','segments','path_sha256','deleted_path_observed'}
                or any(not reader.integer(row[k],0,2**64-1) for k in ('device_major','device_minor','inode'))
                or not reader.integer(row['segments'],1,8192) or not reader.digest(row['path_sha256'])
                or type(row['deleted_path_observed']) is not bool):raise ValueError('SGLANG_ARTIFACT_MAP_DETAIL_UNVERIFIED')
        key=row['device_major'],row['device_minor'],row['inode']
        if key in seen:raise ValueError('SGLANG_ARTIFACT_MAP_DETAIL_UNVERIFIED')
        seen.add(key)
    complete=bool(not packet['gaps'] and len(packet['artifacts'])==len(config['artifacts']))
    match=bool(complete and all(r['declared_digest_matches'] for r in packet['artifacts']))
    if packet['selected_files_complete']!=complete or packet['all_selected_declared_digests_match']!=match:
        raise ValueError('SGLANG_ARTIFACT_COMPLETION_UNVERIFIED')
    if complete and (packet['actor_before']!=config['expected_context'] or packet['actor_after']!=config['expected_context']
            or packet['mount_namespace']!=config['expected_mount_namespace'] or count is None
            or packet['maps_before_sha256'] is None or packet['maps_after_sha256'] is None
            or any(r['file'] is None or r['gap'] or selected['require_executable_mapping'] and not r['mapped_through_collection']
                for selected,r in zip(config['artifacts'],packet['artifacts']))):
        raise ValueError('SGLANG_ARTIFACT_SCOPE_UNVERIFIED')


def project_artifacts(envelope,*,config):
    keys={'source_before_sha256','source_after_sha256','installation_source_before_sha256','installation_source_after_sha256',
        'process_source_before_sha256','process_source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(envelope[k]!=reader.INSTALLATION_SHA256 for k in ('installation_source_before_sha256','installation_source_after_sha256'))
            or any(envelope[k]!=installation_observation.PROCESS_SHA256 for k in ('process_source_before_sha256','process_source_after_sha256'))
            or envelope['stdin_sha256']!=reader.sha(canonical(config))):raise ValueError('SGLANG_ARTIFACT_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];validate_packet(packet,config);report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_ARTIFACT_TRANSPORT_UNVERIFIED')
    gaps=set(packet['gaps'])
    if not packet['selected_files_complete']:gaps.add('artifact_selected_file_coverage_incomplete')
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.add('artifact_final_target_binding_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.add('artifact_final_transport_or_cleanup_unverified')
    entries={}
    if not gaps:
        for selected,row in zip(config['artifacts'],packet['artifacts']):
            key=reader.sha(canonical(['artifact',selected['root'],reader.sha(config['roots'][selected['root']].encode()),row['relative_sha256'],selected['role']]))
            entries[key]=reader.sha(canonical({'sha256':row['file']['sha256'],'bytes':row['file']['bytes_hashed'],
                'role':selected['role'],'elf_magic_observed':row['file']['elf_magic_observed']}))
    return {'schema':'guard-sglang-bound-selected-artifact-candidate/1','packet':deepcopy(packet),
        'packet_sha256':reader.sha(canonical(packet)),'collection_usable':not gaps,'collection_gaps':sorted(gaps),
        'package_entries':entries if not gaps else None,'data_scope':'EXAMPLE' if config['input_kind']=='EXAMPLE' else 'unqualified_field_candidate',
        'all_selected_declared_digests_match':packet['all_selected_declared_digests_match'],
        'whole_dependency_scope_verified':False,'actual_native_calls_or_content_consumption_verified':False,
        'image_proof_authenticated':False,'producer_authenticated':False,'whole_scope_complete':False}

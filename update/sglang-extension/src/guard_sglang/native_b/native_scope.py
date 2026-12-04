"""Approved native-source selection and bounded collection cohort review.

Current endpoint executable-map coverage is separate from all Python imports,
all future loads, actual native calls and production authorization guarantees.
"""
from copy import deepcopy
from collections import defaultdict
from guard.runtime.bounded import strict_json
from . import artifacts,artifact_observation as reader

SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256',
    'input_kind','expected_context','expected_mount_namespace')


def _path(config,selected):return config['roots'][selected['root']]+'/'+selected['relative']
def _identity(row):return row['device_major'],row['device_minor'],row['inode']


def _physical_key(config,row):
    """Portable extraction for packet file identities (POSIX dev_t layout)."""
    # This planning API runs on either Guard host. Use matching map identity
    # when available; observed file st_dev uses Linux's documented dev_t bits.
    device,inode=row['file']['identity'][:2]
    major=((device>>8)&0xfff)|((device>>32)&0xfffff000)
    minor=(device&0xff)|((device>>12)&0xffffff00)
    return major,minor,inode


def sampled_files(config,packet):
    result={_identity(row):deepcopy(row) for row in packet['unselected_executable_files']}
    for selected,row in zip(config['artifacts'],packet['artifacts']):
        if row['file'] is None or not (row['executable_segments_before'] or row['executable_segments_after']):continue
        key=_physical_key(config,row)
        if key in result:raise ValueError('SGLANG_NATIVE_SCOPE_PHYSICAL_IDENTITY_AMBIGUOUS')
        result[key]={'device_major':key[0],'device_minor':key[1],'inode':key[2],
            'path_sha256':reader.sha(_path(config,selected).encode()),'deleted_path_observed':False,
            'segments':max(row['executable_segments_before'],row['executable_segments_after'])}
    return result


def prepare_native_scope(probe_envelope,*,probe_config,approved_raw,approved_sha256,batch_total_file_bytes,
        collection_scope='sampled_native'):
    if type(collection_scope) is not str or collection_scope not in ('sampled_native','approved_selection'):
        raise ValueError('SGLANG_NATIVE_SCOPE_COLLECTION_SCOPE_INVALID')
    reader.validate_input(probe_config)
    if type(approved_raw) is not bytes or not reader.digest(approved_sha256) or reader.sha(approved_raw)!=approved_sha256:
        raise ValueError('SGLANG_NATIVE_SCOPE_APPROVAL_BYTES_UNVERIFIED')
    approval=strict_json(approved_raw,limit=2097152)
    if (type(approval) is not dict or set(approval)!={'schema','version','image_proof_sha256','roots','artifacts'}
            or approval['schema']!='guard-sglang-approved-artifact-selection/1' or approval['version']!=probe_config['version']
            or approval['image_proof_sha256']!=probe_config['image_proof_sha256'] or type(approval['artifacts']) is not list
            or not 1<=len(approval['artifacts'])<=8192 or not reader.integer(batch_total_file_bytes,1,2147483648)):
        raise ValueError('SGLANG_NATIVE_SCOPE_APPROVAL_SCOPE_UNVERIFIED')
    probe=artifacts.project_artifacts(probe_envelope,config=probe_config)
    if not probe['collection_usable']:raise ValueError('SGLANG_NATIVE_SCOPE_PROBE_UNVERIFIED')
    approved=approval['artifacts'];baseline={**{k:deepcopy(probe_config[k]) for k in SCOPE},
        'schema':probe_config['schema'],'roots':deepcopy(approval['roots']),'total_file_bytes':batch_total_file_bytes}
    by_path={}
    for offset in range(0,len(approved),64):reader.validate_input({**baseline,'artifacts':approved[offset:offset+64]})
    for entry in approved:
        path_hash=reader.sha(_path(baseline,entry).encode())
        if path_hash in by_path:raise ValueError('SGLANG_NATIVE_SCOPE_APPROVAL_PATH_AMBIGUOUS')
        by_path[path_hash]=entry
    observed=sampled_files(probe_config,probe['packet']);by_observed_path=defaultdict(list)
    for key,row in observed.items():by_observed_path[row['path_sha256']].append(key)
    unresolved=[];selected={};reused=[]
    for key,row in observed.items():
        entry=by_path.get(row['path_sha256']);reason=None
        if row['deleted_path_observed']:reason='deleted_marker_or_ambiguous_mapped_path'
        elif len(by_observed_path[row['path_sha256']])!=1:reason='multiple_native_file_generations_for_path'
        elif entry is None:reason='mapped_path_not_in_independent_approval'
        elif entry['role'] not in ('native_dependency','entrypoint'):reason='mapped_file_selection_role_unresolved'
        if reason:
            unresolved.append({'identity':list(key),'path_sha256':row['path_sha256'],'reason':reason});continue
        existing=[record for actual,record in zip(probe_config['artifacts'],probe['packet']['artifacts'])
            if record['file'] is not None and record['mapped_through_collection']
            and _physical_key(probe_config,record)==key and record['file']['sha256']==entry['sha256']]
        if existing:reused.append({'identity':list(key),'path_sha256':row['path_sha256'],'approved_sha256':entry['sha256']})
        else:selected[row['path_sha256']]=deepcopy(entry)
    if not observed:unresolved.append({'reason':'current_executable_map_inventory_empty'})
    if collection_scope=='approved_selection':
        reused_paths={row['path_sha256'] for row in reused}
        for path_hash,entry in by_path.items():
            if path_hash in selected or path_hash in reused_paths:continue
            if entry['require_executable_mapping'] and path_hash not in by_observed_path:
                unresolved.append({'path_sha256':path_hash,'reason':'approved_required_mapping_unobserved'})
            selected[path_hash]=deepcopy(entry)
    plans=[];chunk=[];planned_limit=0
    for path_hash,entry in sorted(selected.items()):
        if chunk and (len(chunk)==64 or planned_limit+entry['max_bytes']>batch_total_file_bytes):
            plans.append({**deepcopy(baseline),'artifacts':chunk});chunk=[];planned_limit=0
        if entry['max_bytes']>batch_total_file_bytes:
            unresolved.append({'path_sha256':path_hash,'reason':'approved_file_limit_exceeds_batch_budget'});continue
        chunk.append(entry);planned_limit+=entry['max_bytes']
    if chunk:plans.append({**deepcopy(baseline),'artifacts':chunk})
    for config in plans:reader.validate_input(config)
    omitted=probe['packet']['unselected_executable_details_omitted']
    return {'schema':'guard-sglang-native-scope-preparation/1','scope':{k:deepcopy(probe_config[k]) for k in SCOPE},
        'collection_scope':collection_scope,'approved_selection_file_count':len(approved),
        'approved_selection_sha256':approved_sha256,'probe_config':deepcopy(probe_config),'probe_envelope':deepcopy(probe_envelope),
        'probe_packet_sha256':probe['packet_sha256'],'sampled_executable_file_identities':[list(key) for key in sorted(observed)],
        'sampled_executable_path_sha256':sorted(by_observed_path),
        'sampled_executable_file_details_omitted':omitted,'reused_probe_files':reused,'unresolved':unresolved,
        'planned_configs':plans,'selection_ready':not unresolved and not omitted,
        'all_selected_file_bytes_verified':False,'all_runtime_dependency_loads_verified':False,
        'approval_origin_authenticated':False,'whole_scope_complete':False}


def review_native_scope(probe_envelope,*,probe_config,approved_raw,approved_sha256,batch_total_file_bytes,collections,
        collection_scope='sampled_native'):
    plan=prepare_native_scope(probe_envelope,probe_config=probe_config,approved_raw=approved_raw,
        approved_sha256=approved_sha256,batch_total_file_bytes=batch_total_file_bytes,collection_scope=collection_scope)
    if type(collections) is not list or len(collections)>8192:raise ValueError('SGLANG_NATIVE_SCOPE_COLLECTION_LIST_INVALID')
    expected={reader.sha(artifacts.canonical(config)):config for config in plan['planned_configs']}
    seen=set();gaps=[];facts=[];mismatches=[];set_before=plan['sampled_executable_file_identities']
    if not plan['selection_ready']:gaps.append('native_scope_selection_incomplete')
    for item in collections:
        if type(item) is not dict or set(item)!={'config','envelope'}:raise ValueError('SGLANG_NATIVE_SCOPE_COLLECTION_INVALID')
        reader.validate_input(item['config'])
        if not artifacts.process_observation._context(item['config']['expected_context']):
            raise ValueError('SGLANG_NATIVE_SCOPE_COLLECTION_CONTEXT_INVALID')
        key=reader.sha(artifacts.canonical(item['config']))
        if key not in expected or key in seen:raise ValueError('SGLANG_NATIVE_SCOPE_UNPLANNED_OR_DUPLICATE_COLLECTION')
        seen.add(key);result=artifacts.project_artifacts(item['envelope'],config=expected[key]);facts.append(result)
        if not result['collection_usable']:gaps.append('native_scope_file_collection_unusable');continue
        if not result['all_selected_declared_digests_match']:
            for selected,row in zip(expected[key]['artifacts'],result['packet']['artifacts']):
                if row['file'] is not None and not row['declared_digest_matches']:
                    mismatches.append({'root':selected['root'],'relative_sha256':row['relative_sha256'],
                        'approved_sha256':selected['sha256'],'observed_complete_file_sha256':row['file']['sha256'],
                        'packet_sha256':result['packet_sha256'],'actual_unauthorized_use_verified':False})
        packet=result['packet'];sample=sampled_files(expected[key],packet)
        if packet['unselected_executable_details_omitted']:gaps.append('native_scope_map_detail_omitted')
        if [list(k) for k in sorted(sample)]!=set_before:gaps.append('native_scope_active_set_changed_between_collections')
        if any((collection_scope=='sampled_native' or selected['require_executable_mapping']
                or reader.sha(_path(expected[key],selected).encode()) in plan['sampled_executable_path_sha256'])
                and not row['mapped_through_collection']
                for selected,row in zip(expected[key]['artifacts'],packet['artifacts'])):
            gaps.append('native_scope_selected_mapping_not_stable')
    if seen!=set(expected):gaps.append('native_scope_planned_collection_missing')
    return {'schema':'guard-sglang-native-scope-review/1','preparation':plan,'collections':facts,'missing':sorted(set(gaps)),
        'byte_mismatches':mismatches,'sampled_scope_comparison_complete':not gaps,
        'sampled_active_native_file_bytes_match_independent_selection':not gaps and not mismatches,
        'approved_selection_comparison_complete':collection_scope=='approved_selection' and not gaps,
        'approved_selection_complete_file_bytes_match':collection_scope=='approved_selection' and not gaps and not mismatches,
        'all_runtime_dependency_loads_verified':False,'actual_native_calls_or_content_consumption_verified':False,
        'approval_origin_authenticated':False,'policy_enforcement_verified':False,'whole_scope_complete':False}

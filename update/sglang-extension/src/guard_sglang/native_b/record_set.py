"""Finite explicit dependency selection across independent pinned RECORDs.

No distribution discovery/import, entrypoint or .pth execution. A union of
approved declarations is not proof that dependencies were loaded or approved
by a deployment authority. Existing B24/B28 readers collect the actual bytes.
"""
from copy import deepcopy
from . import record_selection as selection,artifacts,native_scope


def prepare_record_set(records):
    if type(records) is not list or not 1<=len(records)<=256:raise ValueError('SGLANG_RECORD_SET_INPUT_UNVERIFIED')
    roots={};paths={};conflicts=set();provenance={};preparations=[];missing=[];packages=set();scope=None;total_raw=0;total_paths=0
    for record in records:
        if (type(record) is not dict or set(record)!={'package_ref_sha256','config','record_raw'}
                or not selection.reader.digest(record['package_ref_sha256']) or record['package_ref_sha256'] in packages):
            raise ValueError('SGLANG_RECORD_SET_PACKAGE_UNVERIFIED')
        packages.add(record['package_ref_sha256'])
        config=record['config'];preparation=selection.prepare_record_selection(config,record['record_raw'])
        current=(config['version'],config['image_proof_sha256'])
        if scope is None:scope=current
        elif scope!=current:raise ValueError('SGLANG_RECORD_SET_VERSION_IMAGE_MISMATCH')
        total_raw+=len(record['record_raw']);total_paths+=len(config['selected_relatives'])
        if total_raw>16*1024**2 or total_paths>8192:raise ValueError('SGLANG_RECORD_SET_BOUND')
        root=config['root_id'];path=config['root_path']
        if root in roots and roots[root]!=path:raise ValueError('SGLANG_RECORD_SET_ROOT_AMBIGUOUS')
        roots[root]=path
        for item,declaration in zip(preparation['artifacts'],preparation['declarations']):
            absolute=path+'/'+item['relative'];key=selection.reader.sha(absolute.encode())
            value={**deepcopy(item),'declared_bytes':declaration['declared_bytes']}
            if key in paths:
                prior=paths[key]
                if any(value[k]!=prior[k] for k in ('role','sha256','max_bytes','require_executable_mapping','declared_bytes')):
                    conflicts.add(key)
            else:paths[key]=value
            provenance.setdefault(key,[]).append({'package_ref_sha256':record['package_ref_sha256'],
                'approved_record_sha256':config['approved_record_sha256'],**deepcopy(declaration)})
        preparations.append({'package_ref_sha256':record['package_ref_sha256'],'preparation':preparation})
        missing.extend({'package_ref_sha256':record['package_ref_sha256'],**gap} for gap in preparation['missing'])
    missing.extend({'selected_path_sha256':key,'reason':'approved_record_declarations_conflict'} for key in sorted(conflicts))
    chosen={key:value for key,value in paths.items() if key not in conflicts}
    approval={'schema':'guard-sglang-approved-artifact-selection/1','version':scope[0],'image_proof_sha256':scope[1],
        'roots':roots,'artifacts':[{k:v for k,v in item.items() if k!='declared_bytes'} for item in chosen.values()]}
    raw=artifacts.canonical(approval)
    if len(raw)>2*1024**2:raise ValueError('SGLANG_RECORD_SET_APPROVAL_BOUND')
    return {'schema':'guard-sglang-record-set-preparation/1','version':scope[0],'image_proof_sha256':scope[1],
        'package_count':len(records),'selected_declarations':total_paths,'distinct_selected_files':len(chosen),
        'packages':preparations,'path_declarations':provenance,'conflicting_paths':sorted(conflicts),'missing':missing,
        'approved_selection':approval,'approved_selection_utf8':raw.decode('utf-8') if chosen else None,
        'approved_selection_sha256':selection.reader.sha(raw) if chosen else None,
        'declared_bytes_by_selected_path':{key:value['declared_bytes'] for key,value in chosen.items()},
        'record_declared_selection_ready':not missing,'approved_record_origin_authenticated':False,
        'actual_file_bytes_verified':False,'active_dependency_use_verified':False,'policy_enforcement_verified':False,
        'whole_scope_complete':False}


def review_record_set(records,*,probe_envelope,probe_config,batch_total_file_bytes,collections):
    preparation=prepare_record_set(records)
    if (probe_config['version']!=preparation['version'] or probe_config['image_proof_sha256']!=preparation['image_proof_sha256']):
        raise ValueError('SGLANG_RECORD_SET_PROBE_SCOPE_UNVERIFIED')
    result={'schema':'guard-sglang-record-set-comparison/1','preparation':preparation,'native_scope_review':None,
        'file_observations':[],'byte_or_size_deviations':[],'missing':[],
        'declared_selected_file_comparison_complete':False,'selected_actual_bytes_and_sizes_match_record':False,
        'actual_deployment_approval_verified':False,'active_dependency_use_verified':False,'policy_enforcement_verified':False,
        'data_scope':probe_config['input_kind'],'whole_scope_complete':False}
    if preparation['missing']:result['missing'].append('record_set_declarations_incomplete')
    if preparation['approved_selection_utf8'] is None:return result
    scope=native_scope.review_native_scope(probe_envelope,probe_config=probe_config,
        approved_raw=preparation['approved_selection_utf8'].encode(),approved_sha256=preparation['approved_selection_sha256'],
        batch_total_file_bytes=batch_total_file_bytes,collections=collections,collection_scope='approved_selection')
    result['native_scope_review']=scope
    approval=preparation['approved_selection'];selected={}
    for item in approval['artifacts']:
        key=selection.reader.sha((approval['roots'][item['root']]+'/'+item['relative']).encode())
        selected[key]=(item,{'declared_bytes':preparation['declared_bytes_by_selected_path'][key]})
    sources=[(probe_config,artifacts.project_artifacts(probe_envelope,config=probe_config))]
    sources.extend((item['config'],fact) for item,fact in zip(collections,scope['collections']))
    observations,deviations,seen,changed=selection._record_file_observations(selected,sources)
    # Keep every independent declaration even where one actual read serves
    # several identical package declarations. Never count them as two reads.
    for observation in observations:
        observation['independent_record_declarations']=deepcopy(preparation['path_declarations'][observation['selected_path_sha256']])
    result['file_observations']=observations;result['byte_or_size_deviations']=deviations
    result['missing'].extend(changed)
    if seen!=set(selected):result['missing'].append('record_selected_actual_file_unobserved')
    result['missing'].extend(g for g in scope['missing'] if g!='native_scope_selection_incomplete')
    result['missing']=sorted(set(result['missing']))
    result['distinct_selected_file_observation_count']=len(seen)
    result['distinct_deviating_file_count']=len({row['selected_path_sha256'] for row in deviations})
    result['declared_selected_file_comparison_complete']=not result['missing']
    result['selected_actual_bytes_and_sizes_match_record']=not result['missing'] and not deviations
    return result

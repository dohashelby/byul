"""Per-group export correspondence and coverage for one declared scope.

No new source loader, source/permission exception or whole-installation PASS.
Individual original facts survive missing/ambiguous/unverified other groups.
"""
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import loaded_dependencies_observation as dependency,worker_dependency_batch_observation as observer
from .worker_dependency_join import correlate_worker_dependency_export


def prepare_approved_worker_dependencies(probe_envelope,*,probe_config,approved_raw,approved_sha256,
        modules_raw,modules_sha256,batch_total_file_bytes,total_file_bytes):
    """Independent approved file/module bytes -> original worker templates.

    The sampled probe identity is only used by existing input validators.
    Every emitted worker template removes that old actor/mount identity; the
    existing preflight must resolve it again inside each actual interpreter.
    Nothing here imports/discovers modules or approves an observed inventory.
    """
    from guard.runtime.bounded import strict_json
    from . import native_scope,artifact_observation,loaded_dependencies,worker_dependency_preflight
    file_plan=native_scope.prepare_native_scope(probe_envelope,probe_config=probe_config,
        approved_raw=approved_raw,approved_sha256=approved_sha256,
        batch_total_file_bytes=batch_total_file_bytes,collection_scope='approved_selection')
    if (type(modules_raw) is not bytes or not artifact_observation.digest(modules_sha256)
            or sha256_hex(modules_raw)!=modules_sha256):
        raise ValueError('SGLANG_DEPENDENCY_MODULE_APPROVAL_BYTES_UNVERIFIED')
    approval=strict_json(approved_raw,limit=2097152)
    modules=strict_json(modules_raw,limit=2097152)
    if (type(modules) is not dict or set(modules)!={'schema','version','image_proof_sha256','artifact_selection_sha256','modules'}
            or modules['schema']!='guard-sglang-approved-module-selection/1'
            or modules['version']!=probe_config['version'] or modules['image_proof_sha256']!=probe_config['image_proof_sha256']
            or modules['artifact_selection_sha256']!=approved_sha256 or type(modules['modules']) is not list
            or not 1<=len(modules['modules'])<=observer.MAX_GROUPS*64
            or type(total_file_bytes) is not int or not 1<=total_file_bytes<=observer.MAX_BATCH_BYTES):
        raise ValueError('SGLANG_DEPENDENCY_MODULE_APPROVAL_SCOPE_UNVERIFIED')
    by_path={(row['root'],row['relative']):row for row in approval['artifacts']}
    configs=[];group=[];selected={};reserved=0;seen=set()
    def flush():
        nonlocal group,selected,reserved
        if not group:return
        artifacts=list(selected.values());indices={(a['root'],a['relative']):i for i,a in enumerate(artifacts)}
        config={**deepcopy(probe_config),'roots':deepcopy(approval['roots']),
            'artifacts':deepcopy(artifacts),'total_file_bytes':reserved}
        bindings=[{'module':r['module'],'artifact_index':indices[(r['root'],r['relative'])]} for r in group]
        configs.append(loaded_dependencies.prepare_loaded_dependencies(config,bindings))
        group=[];selected={};reserved=0
    for row in modules['modules']:
        if (type(row) is not dict or set(row)!={'module','root','relative'} or type(row['module']) is not str
                or type(row['root']) is not str or type(row['relative']) is not str
                or row['module'] in seen or (row['root'],row['relative']) not in by_path):
            raise ValueError('SGLANG_DEPENDENCY_MODULE_APPROVAL_ENTRY_UNVERIFIED')
        seen.add(row['module']);key=row['root'],row['relative'];entry=by_path[key]
        if entry['role']=='path_configuration':
            raise ValueError('SGLANG_DEPENDENCY_MODULE_APPROVAL_ROLE_UNVERIFIED')
        if entry['max_bytes']>batch_total_file_bytes:
            raise ValueError('SGLANG_DEPENDENCY_MODULE_APPROVAL_FILE_BUDGET_UNVERIFIED')
        increment=entry['max_bytes'] if key not in selected else 0
        if group and (len(group)==64 or reserved+increment>batch_total_file_bytes):flush()
        if key not in selected:selected[key]=entry;reserved+=entry['max_bytes']
        group.append(deepcopy(row))
    flush()
    # Keep original group count, per-reader and aggregate reserved-byte gates.
    prepared=prepare_dependency_batch(configs,total_file_bytes=total_file_bytes)
    templates=[worker_dependency_preflight.prepare_worker_dependency_template(c['artifact_config'],c['module_bindings']) for c in configs]
    return {'schema':'guard-sglang-approved-worker-dependency-preparation/1','version':probe_config['version'],
        'artifact_approval_sha256':approved_sha256,'module_approval_sha256':modules_sha256,
        'file_plan':file_plan,'worker_templates':templates,
        'template_sha256':[sha256_hex(observer.canonical(t)) for t in templates],
        'module_count':prepared['module_count'],'group_count':len(templates),
        'reserved_file_bytes':sum(c['artifact_config']['total_file_bytes'] for c in configs),
        'total_file_bytes':total_file_bytes,'planning_actor_identity_discarded':True,
        'current_worker_preflight_required':True,'same_source_trigger_required':True,
        'approval_origin_authenticated':False,'entire_active_inventory_covered':False,
        'actual_loaded_modules_verified':False,'whole_check_verified':False}


def prepare_dependency_batch(configs,*,total_file_bytes):
    observer.validate_configs(configs,dependency,total_file_bytes)
    hashes=[sha256_hex(dependency.canonical(c)) for c in configs]
    return {'schema':'guard-sglang-dependency-batch-preparation/1','configs':deepcopy(configs),
        'config_sha256':hashes,'total_file_bytes':total_file_bytes,
        'input_sha256':sha256_hex(observer.canonical({'config_sha256':hashes,'total_file_bytes':total_file_bytes})),
        'module_count':sum(len(c['module_bindings']) for c in configs),
        'single_reader_limits_unchanged':True,'same_trigger_required':True,'all_dependency_scope_authorized':False}


def dependency_batch_contract(configs,*,total_file_bytes):
    prepared=prepare_dependency_batch(configs,total_file_bytes=total_file_bytes)
    source=files(__package__).joinpath('worker_dependency_batch_observation.py').read_bytes()
    helper=files(__package__).joinpath('loaded_dependencies_observation.py').read_bytes()
    if sha256_hex(helper)!=observer.DEPENDENCY_SHA256:raise ValueError('SGLANG_DEPENDENCY_BATCH_HELPER_CHANGED')
    return {'schema':'guard-sglang-dependency-batch-contract/1','preparation':prepared,'source':source,'source_sha256':sha256_hex(source),
        'unchanged_dependency_source':helper,'unchanged_dependency_sha256':observer.DEPENDENCY_SHA256,
        'factory':'create_current_worker_batch_sink','inside_current_worker_required':True,
        'caller':'The existing B54 primary collector receives this callable as on_record; sensor/module/receipt/source pins are unchanged.',
        'whole_scope_complete':False}


def review_dependency_batch(configs,collections,*,total_file_bytes,status,capture,receipt,environment_ref,target_sha256,capture_attempt_sha256):
    prepared=prepare_dependency_batch(configs,total_file_bytes=total_file_bytes)
    if type(collections) is not list or len(collections)>observer.MAX_GROUPS*2:
        raise ValueError('SGLANG_DEPENDENCY_BATCH_COLLECTION_BOUND')
    selected={};repeated=0;ambiguous=set();originals=[]
    for value in collections:
        if (type(value) is not dict or set(value)!={'index','export_raw','export_sha256','envelope'}
                or type(value['index']) is not int or not 0<=value['index']<len(configs)
                or type(value['export_raw']) is not bytes or sha256_hex(value['export_raw'])!=value['export_sha256']):
            raise ValueError('SGLANG_DEPENDENCY_BATCH_ORIGINAL_UNVERIFIED')
        index=value['index'];identity=sha256_hex(value['export_raw']+canonical_json(value['envelope']))
        originals.append({'index':index,'export_sha256':value['export_sha256'],'envelope_sha256':sha256_hex(canonical_json(value['envelope']))})
        if index in selected:
            if selected[index][0]==identity:repeated+=1
            else:ambiguous.add(index)
        else:selected[index]=(identity,value)
    missing=set();groups=[];load_identities=set()
    for index,config in enumerate(configs):
        if index not in selected:
            missing.add('dependency_batch_group_'+str(index)+'_original_unavailable');groups.append({'index':index,'correspondence':None});continue
        if index in ambiguous:
            missing.add('dependency_batch_group_'+str(index)+'_ambiguous_original');groups.append({'index':index,'correspondence':None});continue
        value=selected[index][1]
        try:
            correspondence=correlate_worker_dependency_export(value['export_raw'],export_sha256=value['export_sha256'],envelope=value['envelope'],
                config=config,capture=capture,receipt=receipt,environment_ref=environment_ref,target_sha256=target_sha256,
                capture_attempt_sha256=capture_attempt_sha256)
        except (ValueError,KeyError,TypeError):
            missing.add('dependency_batch_group_'+str(index)+'_original_rejected')
            groups.append({'index':index,'correspondence':None});continue
        groups.append({'index':index,'correspondence':correspondence})
        if not correspondence['same_sealed_worker_operation_verified']:missing.add('dependency_batch_group_'+str(index)+'_source_or_collection_unverified')
        for call in correspondence['matched_worker_returns']:
            load_identities.add(canonical_json(call))
    if len(load_identities)!=1:missing.add('dependency_batch_one_shared_worker_load_return_unverified')
    if status is None:missing.add('dependency_batch_final_status_unavailable')
    else:
        fields={'schema','config_sha256','input_sha256','attempted','primary_export_callback_returned','additional_callback_returned',
            'started_ns','finished_ns','gaps','status_callback_returned','shared_trigger_is_one_load','whole_scope_complete'}
        if (type(status) is not dict or set(status)!=fields or status['schema']!='guard-sglang-worker-dependency-batch-status/1'
                or status['config_sha256']!=prepared['config_sha256'] or status['input_sha256']!=prepared['input_sha256']
                or any(type(status[k]) is not bool for k in ('attempted','primary_export_callback_returned','status_callback_returned'))
                or type(status['additional_callback_returned']) is not list
                or any(type(i) is not int or not 1<=i<len(configs) for i in status['additional_callback_returned'])
                or len(set(status['additional_callback_returned']))!=len(status['additional_callback_returned'])
                or type(status['gaps']) is not list or len(status['gaps'])>observer.MAX_GROUPS+8
                or any(type(g) is not str or not 0<len(g)<=128 for g in status['gaps'])
                or status['shared_trigger_is_one_load'] is not True or status['whole_scope_complete'] is not False):
            raise ValueError('SGLANG_DEPENDENCY_BATCH_STATUS_UNVERIFIED')
        if (not status['attempted'] or not status['primary_export_callback_returned'] or status['gaps']
                or set(status['additional_callback_returned'])!=set(range(1,len(configs)))
                or type(status['started_ns']) is not int or type(status['finished_ns']) is not int
                or not 0<=status['started_ns']<=status['finished_ns']<2**63):
            missing.add('dependency_batch_completion_or_private_export_unconfirmed')
    # The primary reader finishes BEFORE this callback starts. Additional
    # collectors run serially INSIDE the callback, in configured group order.
    # Equal actor/trigger metadata cannot replace these original time bounds.
    # Keep each independently verified file/source fact when this batch-level
    # correspondence is absent; do not turn a status into a second load.
    window=bool(status is not None and type(status['started_ns']) is int
        and type(status['finished_ns']) is int and 0<=status['started_ns']<=status['finished_ns']<2**63)
    chronology=[];previous=None
    for item in groups:
        index=item['index'];packet=None
        if item['correspondence'] is not None:packet=selected[index][1]['envelope']['packet']
        interval=None if packet is None else [packet['started_ns'],packet['finished_ns']]
        ordered=bool(window and interval is not None and
            (interval[1]<=status['started_ns'] if index==0 else
                status['started_ns']<=interval[0]<=interval[1]<=status['finished_ns']
                and previous is not None and previous<=interval[0]))
        chronology.append({'index':index,'collection_interval_ns':interval,
            'relation':'primary_finished_before_callback_started' if index==0 else 'serial_additional_collection_inside_callback',
            'time_order_verified':ordered})
        if not ordered:missing.add('dependency_batch_group_'+str(index)+'_time_order_unverified')
        previous=None if interval is None else interval[1]
    return {'schema':'guard-sglang-dependency-batch-review/1','preparation':prepared,'groups':groups,'originals':originals,
        'group_collection_time_order':chronology,
        'serial_group_collection_time_order_verified':all(row['time_order_verified'] for row in chronology),
        'repeated_identical_collection_rows':repeated,'ambiguous_group_indices':sorted(ambiguous),
        'distinct_matched_worker_load_returns':len(load_identities),'configured_group_correspondence_complete':not missing,
        'missing':sorted(missing),'declared_selection_is_not_entire_active_dependency_inventory':True,
        'approval_or_import_authorized':False,'producer_authenticated':False,'whole_check_verified':False}


def review_record_dependency_batch(records,configs,collections,*,module_inventory_bundle=None,**kwargs):
    """Pinned RECORD bytes + existing exact source/worker batch consumers.

    File/size deviations stay distinct from missing collection and deployment
    enforcement. A shared file or retry is never another independent load.
    """
    from .loaded_dependencies import correlate_record_loaded_dependencies
    from .record_set import prepare_record_set
    record_preparation=prepare_record_set(records)
    batch=review_dependency_batch(configs,collections,**kwargs)
    if (record_preparation['version']!=configs[0]['artifact_config']['version']
            or record_preparation['image_proof_sha256']!=configs[0]['artifact_config']['image_proof_sha256']):
        raise ValueError('SGLANG_DEPENDENCY_BATCH_RECORD_SCOPE_UNVERIFIED')
    groups=[];missing=set(batch['missing']);deviations=[];paths=set();comparisons=0
    for item in batch['groups']:
        index=item['index'];correspondence=item['correspondence']
        if correspondence is None:
            groups.append({'index':index,'record_correspondence':None,'same_sealed_worker_operation_verified':False})
            missing.add('dependency_record_group_'+str(index)+'_source_original_unavailable');continue
        # The batch consumer already rejects ambiguous group originals and
        # accepts identical retries as one selected read. Never choose a new
        # alleged review or derive approval bytes from this export.
        original=next(c for c in collections if c['index']==index)
        compared=correlate_record_loaded_dependencies(records,envelope=original['envelope'],config=configs[index])
        source_bound=correspondence['same_sealed_worker_operation_verified']
        groups.append({'index':index,'record_correspondence':compared,
            'same_sealed_worker_operation_verified':source_bound})
        comparisons+=len(compared['comparisons'])
        paths.update(c['selected_path_sha256'] for c in compared['comparisons'])
        missing.update('dependency_record_group_'+str(index)+'_'+g for g in compared['missing'])
        if not source_bound:missing.add('dependency_record_group_'+str(index)+'_source_unverified')
        for deviation in compared['byte_or_size_deviations']:
            deviations.append({'index':index,**deepcopy(deviation),
                'same_sealed_worker_operation_verified':source_bound,
                'deployment_policy_violation_verified':False})
    result={'schema':'guard-sglang-worker-dependency-record-batch-review/1','batch':batch,'record_preparation':record_preparation,
        'groups':groups,'missing':sorted(missing),'byte_or_size_deviations':deviations,
        'requested_module_count':batch['preparation']['module_count'],'module_comparison_count':comparisons,
        'distinct_selected_file_path_count':len(paths),
        'all_configured_worker_module_files_match_pinned_records':bool(not missing and not deviations
            and comparisons==batch['preparation']['module_count']
            and batch['configured_group_correspondence_complete']
            and all(g['record_correspondence'] is not None and g['record_correspondence']['selected_module_files_match_records'] for g in groups)),
        'record_declaration_is_not_approval_authority':True,'entire_active_dependency_inventory_verified':False,
        'actual_deployment_or_import_policy_enforced':False,'whole_check_verified':False}
    if module_inventory_bundle is not None:
        from . import worker_module_inventory
        bundle=module_inventory_bundle
        if (type(bundle) is not dict or set(bundle)!={'export_raw','export_sha256','envelope','config'}
                or type(bundle['export_raw']) is not bytes or not 0<len(bundle['export_raw'])<=1048576
                or sha256_hex(bundle['export_raw'])!=bundle['export_sha256']):
            raise ValueError('SGLANG_DEPENDENCY_BATCH_MODULE_INVENTORY_BUNDLE_UNVERIFIED')
        # Coverage is recomputed even if a primary source original is missing;
        # its metadata may survive, but a same-source claim cannot be invented.
        coverage=worker_module_inventory.review_worker_module_coverage(bundle['envelope'],config=bundle['config'],
            dependency_configs=configs,total_file_bytes=kwargs['total_file_bytes'])
        primary=[value for value in collections if value['index']==0]
        joined=None
        if primary and batch['groups'][0]['correspondence'] is not None:
            first=primary[0]
            source_args={'export_sha256':first['export_sha256'],'envelope':first['envelope'],'config':configs[0],
                **{k:kwargs[k] for k in ('capture','receipt','environment_ref','target_sha256','capture_attempt_sha256')}}
            joined=worker_module_inventory.correlate_worker_module_inventory(bundle['export_raw'],export_sha256=bundle['export_sha256'],
                primary_export_raw=first['export_raw'],primary_kwargs=source_args,envelope=bundle['envelope'],
                config=bundle['config'],dependency_configs=configs,total_file_bytes=kwargs['total_file_bytes'])
        result['worker_module_inventory']={'coverage':coverage,'source_correspondence':joined,
            'source_association_missing':joined is None or not joined['same_source_primary_export_and_worker_inventory_observed']}
        result['all_observed_worker_file_modules_selected_and_match_records']=bool(
            result['all_configured_worker_module_files_match_pinned_records']
            and coverage['observed_file_module_scope_resolved_and_selected']
            and joined is not None and joined['same_source_primary_export_and_worker_inventory_observed'])
    return result


def review_approved_record_dependency_batch(records,configs,collections,*,approval_inputs,**kwargs):
    """Re-use the independent input preparer on the collected selection.

    RECORD declarations and the worker's own requested digests are not an
    approval. Keep their original comparison even when the independently
    selected file/module document disagrees. Authority and deployment effects
    still require Main's original receipts; no observation becomes approval.
    """
    from . import native_scope
    fields={'probe_envelope','probe_config','approved_raw','approved_sha256',
        'modules_raw','modules_sha256','batch_total_file_bytes','total_file_bytes'}
    if type(approval_inputs) is not dict or set(approval_inputs)!=fields:
        raise ValueError('SGLANG_DEPENDENCY_RECORD_APPROVAL_INPUT_UNVERIFIED')
    prepared=prepare_dependency_batch(configs,total_file_bytes=kwargs['total_file_bytes'])
    planned=prepare_approved_worker_dependencies(**approval_inputs)
    current=configs[0]['artifact_config'];probe=approval_inputs['probe_config']
    if (approval_inputs['total_file_bytes']!=prepared['total_file_bytes']
            or any(probe[k]!=current[k] for k in native_scope.SCOPE)):
        raise ValueError('SGLANG_DEPENDENCY_RECORD_APPROVAL_SCOPE_UNVERIFIED')
    def selections(groups,policy_key):
        result={}
        for group in groups:
            policy=group[policy_key]
            for binding in group['module_bindings']:
                file=policy['artifacts'][binding['artifact_index']]
                result[binding['module']]={
                    'path_sha256':sha256_hex((policy['roots'][file['root']]+'/'+file['relative']).encode()),
                    **{k:file[k] for k in ('role','sha256','max_bytes','require_executable_mapping')}}
        return result
    expected=selections(planned['worker_templates'],'artifact_policy')
    actual=selections(configs,'artifact_config')
    unexpected=sorted(set(actual)-set(expected));unobserved=sorted(set(expected)-set(actual))
    differences=[{'module':name,'different_fields':[k for k in expected[name] if expected[name][k]!=actual[name][k]],
        'approved_selection':expected[name],'configured_selection':actual[name]}
        for name in sorted(set(actual)&set(expected)) if actual[name]!=expected[name]]
    matched=not (unexpected or unobserved or differences)
    result=review_record_dependency_batch(records,configs,collections,**kwargs)
    result['independent_selection']={
        'artifact_approval_sha256':planned['artifact_approval_sha256'],
        'module_approval_sha256':planned['module_approval_sha256'],
        'probe_config_sha256':sha256_hex(observer.canonical(probe)),
        'probe_envelope_sha256':sha256_hex(canonical_json(approval_inputs['probe_envelope'])),
        'configured_module_count':len(actual),'approved_module_count':len(expected),
        'modules_outside_independent_selection':unexpected,
        'approved_modules_not_in_configured_scope':unobserved,'selection_differences':differences,
        'configured_module_selection_matches_independent_selection':matched,
        'native_file_planning_gaps':deepcopy(planned['file_plan']['unresolved']),
        'approval_origin_authenticated':False,'deployment_policy_effect_verified':False}
    result['configured_worker_module_bytes_match_records_and_independent_selection']=bool(
        matched and result['all_configured_worker_module_files_match_pinned_records'])
    if 'all_observed_worker_file_modules_selected_and_match_records' in result:
        result['observed_worker_file_module_bytes_match_records_and_independent_selection']=bool(
            matched and result['all_observed_worker_file_modules_selected_and_match_records'])
    return result

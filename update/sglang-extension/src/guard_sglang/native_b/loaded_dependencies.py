"""Selected current module/file correspondence; no inferred import approval."""
import base64
from copy import deepcopy
from importlib.resources import files
import stat
from . import loaded_dependencies_observation as raw, artifacts, artifact_observation, installation_observation, process_observation

SOURCE_SHA256='fb4c1339254f57ad527068403895a1b80fa469e77cfd0763b34d1cefaf31fa3a'
SOURCES={'artifacts':'artifact_observation.py','installation':'installation_observation.py','process':'process_observation.py'}


def prepare_loaded_dependencies(artifact_config,module_bindings):
    artifacts.artifact_contract(artifact_config)
    config={'schema':'guard-sglang-loaded-dependency-input/1','artifact_config':deepcopy(artifact_config),
        'module_bindings':deepcopy(module_bindings),'sources':{k:base64.b64encode(files(__package__).joinpath(n).read_bytes()).decode()
            for k,n in SOURCES.items()}}
    raw.dependencies(config)
    return config


def loaded_dependencies_contract(config):
    raw.dependencies(config)
    source=files(__package__).joinpath('loaded_dependencies_observation.py').read_bytes()
    if artifact_observation.sha(source)!=SOURCE_SHA256:raise ValueError('SGLANG_LOADED_DEPENDENCY_SOURCE_CHANGED')
    return {'schema':'guard-sglang-loaded-dependency-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'config':deepcopy(config),'config_sha256':raw.sha(raw.canonical(config)),
        'entry':'observe(config, module_table=None)','inside_current_worker_required':True,
        'requires':['Main invokes this pinned function once from the existing selected worker callback; never from a separate exec/Pod reader',
            'Main independently approves finite module-to-artifact selection, image proof, context/mount/PLAN/attempt and budgets',
            'Retain exact private packet/config and all installed resource before/after hashes, target and transport/cleanup originals'],
        'performance_scope':'Two metadata snapshots for <=64 explicit module names and ONE existing bounded full-byte/map collection. No file discovery, import execution, per-forward repetition, cache writes or GPU query/synchronization.',
        'all_dependency_approval_verified':False}


def _snapshot(row,expected,c):
    fields={'module','artifact_index','selected_path_sha256','module_present','selected_path_matches','file_identity','gap'}
    gaps={'selected_dependency_module_absent_or_foreign','selected_dependency_current_path_mismatch','selected_dependency_file_identity_unverified'}
    selected=c['artifacts'][expected['artifact_index']]
    path=c['roots'][selected['root']]+'/'+selected['relative']
    if (type(row) is not dict or set(row)!=fields or row['module']!=expected['module'] or row['artifact_index']!=expected['artifact_index']
            or type(row['artifact_index']) is not int or row['selected_path_sha256']!=raw.sha(path.encode())
            or any(type(row[k]) is not bool for k in ('module_present','selected_path_matches'))
            or row['gap'] is not None and (type(row['gap']) is not str or row['gap'] not in gaps)
            or row['selected_path_matches'] and not row['module_present']):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_MODULE_UNVERIFIED')
    identity=row['file_identity']
    if identity is not None and (type(identity) is not list or len(identity)!=9
            or any(type(v) is not int or not 0<=v<2**64 for v in identity)
            or not stat.S_ISREG(identity[2]) or identity[2]&0o022 or identity[8]!=1 or not row['selected_path_matches']):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_FILE_UNVERIFIED')
    if row['gap'] is None and (identity is None or not row['module_present'] or not row['selected_path_matches']):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_MODULE_UNVERIFIED')


def project_loaded_dependencies(envelope,*,config):
    """Reuse original full-byte/map gates and retain missing modules/deviations.

    Nested artifact packets are one delegated read, never another independent
    observation. A module row, a map, digest equality and original import-open
    identity/authorization are separate facts.
    """
    raw.dependencies(config);c=config['artifact_config']
    keys={'sources_before_sha256','sources_after_sha256','config_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
    expected={'observer':SOURCE_SHA256,**raw.PINS}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=expected for k in ('sources_before_sha256','sources_after_sha256'))
            or envelope['config_sha256']!=raw.sha(raw.canonical(config))):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];integer=process_observation._integer
    fields={'schema','input_sha256','started_ns','finished_ns','module_table_scope','context_before','context_after',
        'before_finished_ns','after_started_ns','modules','artifact_packet','gaps','actual_module_body_execution_verified',
        'original_import_open_inode_verified','active_dependency_scope_authorized','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!=raw.SCHEMA
            or packet['input_sha256']!=envelope['config_sha256']
            or not integer(packet['started_ns']) or not integer(packet['finished_ns']) or packet['started_ns']>packet['finished_ns']
            or type(packet['module_table_scope']) is not str or packet['module_table_scope'] not in
                (('current_worker_sys_modules','EXAMPLE_explicit_module_table') if c['input_kind']=='EXAMPLE' else ('current_worker_sys_modules',))
            or type(packet['gaps']) is not list or any(g!='selected_dependency_current_worker_or_collection_unverified' for g in packet['gaps'])
            or len(packet['gaps'])>1 or type(packet['modules']) is not list or len(packet['modules'])>len(config['module_bindings'])
            or any(packet[k] is not False for k in ('actual_module_body_execution_verified','original_import_open_inode_verified',
                'active_dependency_scope_authorized','whole_scope_complete'))):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_PACKET_UNVERIFIED')
    for k in ('context_before','context_after'):
        if packet[k] is not None and not process_observation._context(packet[k]):raise ValueError('SGLANG_LOADED_DEPENDENCY_ACTOR_UNVERIFIED')
    gaps=set(packet['gaps']);facts=[];nested=None
    if packet['context_before']!=c['expected_context'] or packet['context_after']!=c['expected_context']:
        gaps.add('selected_dependency_current_worker_unverified')
    if packet['artifact_packet'] is not None:
        nested_envelope={'source_before_sha256':envelope['sources_before_sha256']['artifacts'],
            'source_after_sha256':envelope['sources_after_sha256']['artifacts'],
            'installation_source_before_sha256':envelope['sources_before_sha256']['installation'],
            'installation_source_after_sha256':envelope['sources_after_sha256']['installation'],
            'process_source_before_sha256':envelope['sources_before_sha256']['process'],
            'process_source_after_sha256':envelope['sources_after_sha256']['process'],
            'stdin_sha256':artifact_observation.sha(artifacts.canonical(c)),
            'binding_before_sha256':envelope['binding_before_sha256'],'binding_after_sha256':envelope['binding_after_sha256'],
            'packet':packet['artifact_packet'],'transport_report':deepcopy(envelope['transport_report'])}
        nested=artifacts.project_artifacts(nested_envelope,config=c)
        gaps.update(nested['collection_gaps'])
        before,after=packet['before_finished_ns'],packet['after_started_ns'];a=packet['artifact_packet']
        if (not integer(before) or not integer(after) or not packet['started_ns']<=before<=a['started_ns']<=a['finished_ns']<=after<=packet['finished_ns']):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_CLOCK_UNVERIFIED')
    else:
        # Still validate transport and target for an early unsupported producer.
        report=envelope['transport_report']
        if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
                or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
                or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
                or any(type(x) is not str or not 0<len(x)<=256 for x in report['cleanup_errors'])):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_TRANSPORT_UNVERIFIED')
        if (not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']
                or any(envelope[k]!=c['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))):
            gaps.add('selected_dependency_transport_or_target_unverified')
        gaps.add('selected_dependency_actual_file_collection_unobserved')
    collection_bound=not gaps
    for expected_row,row in zip(config['module_bindings'],packet['modules']):
        if (type(row) is not dict or set(row)!={'before','after','same_module_object','same_file_identity'}
                or any(type(row[k]) is not bool for k in ('same_module_object','same_file_identity'))):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_MODULE_UNVERIFIED')
        for k in ('before','after'):_snapshot(row[k],expected_row,c)
        b,d=row['before'],row['after']
        if row['same_file_identity']!=(b['file_identity'] is not None and b['file_identity']==d['file_identity']):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_FILE_UNVERIFIED')
        if row['same_module_object'] and not (b['module_present'] and d['module_present']):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_MODULE_UNVERIFIED')
        observed=[] if nested is None else packet['artifact_packet']['artifacts']
        file_row=observed[expected_row['artifact_index']] if expected_row['artifact_index']<len(observed) else None
        matched=bool(collection_bound and row['same_module_object'] and row['same_file_identity'] and b['gap'] is None and d['gap'] is None
            and file_row is not None and file_row['file'] is not None and file_row['gap'] is None
            and file_row['file']['identity']==b['file_identity'])
        if not matched:gaps.add('selected_dependency_current_module_file_correspondence_unverified')
        facts.append({'module':expected_row['module'],'artifact_index':expected_row['artifact_index'],
            'selected_path_sha256':b['selected_path_sha256'],'current_module_and_read_file_correspond':matched,
            'declared_digest_matches':None if file_row is None else file_row['declared_digest_matches'],
            'file_observation':deepcopy(file_row),'original_import_open_inode_verified':False,
            'module_body_execution_verified':False,'import_policy_authorized':False})
    if len(packet['modules'])!=len(config['module_bindings']):gaps.add('selected_dependency_module_inventory_incomplete')
    return {'schema':'guard-sglang-bound-loaded-dependencies/1','version':c['version'],
        'data_scope':c['input_kind'],'facts':facts,'artifact_collection':nested,'collection_gaps':sorted(gaps),
        'all_selected_modules_correspond':bool(facts and not gaps and all(f['current_module_and_read_file_correspond'] for f in facts)),
        'all_selected_module_bytes_match_declarations':bool(facts and not gaps and all(f['declared_digest_matches'] is True for f in facts)),
        'nested_artifact_read_is_one_collection':True,'all_active_dependencies_approved':False,
        'actual_entrypoint_execution_verified':False,'original_import_open_inode_verified':False,
        'actual_policy_enforcement_verified':False,'whole_check_verified':False}


def correlate_record_loaded_dependencies(records,*,envelope,config):
    """Actual selected module/file rows against independent pinned RECORDs.

    A package declaration is not a deployment authority. Do not require every
    installed function to execute, or count aliases/shared files as new reads.
    Missing declaration, read failure and actual byte/size deviation differ.
    """
    from . import record_set
    preparation=record_set.prepare_record_set(records)
    review=project_loaded_dependencies(envelope,config=config)
    c=config['artifact_config']
    if preparation['version']!=c['version'] or preparation['image_proof_sha256']!=c['image_proof_sha256']:
        raise ValueError('SGLANG_LOADED_DEPENDENCY_RECORD_SCOPE_UNVERIFIED')
    declared=preparation['approved_selection'];selected={}
    for item in declared['artifacts']:
        key=raw.sha((declared['roots'][item['root']]+'/'+item['relative']).encode())
        selected[key]=item
    comparisons=[];missing=set(review['collection_gaps']);deviations=[]
    if preparation['missing']:missing.add('loaded_dependency_record_declarations_incomplete')
    for fact in review['facts']:
        path=fact['selected_path_sha256'];approved=selected.get(path);original=fact['file_observation']
        file=None if original is None else original['file'];selection=c['artifacts'][fact['artifact_index']]
        present=approved is not None
        expected_size=preparation['declared_bytes_by_selected_path'].get(path) if present else None
        policy_input_matches=bool(present and all(selection[k]==approved[k] for k in ('role','sha256'))
            and (not approved['require_executable_mapping'] or selection['require_executable_mapping'])
            and type(expected_size) is int and expected_size<=selection['max_bytes'])
        observed=bool(fact['current_module_and_read_file_correspond'] and file is not None)
        digest_matches=bool(observed and present and file['sha256']==approved['sha256'])
        size_matches=bool(observed and present and file['bytes_hashed']==expected_size)
        if not present:missing.add('actual_selected_module_file_outside_pinned_record_selection')
        elif not policy_input_matches:missing.add('selected_reader_input_differs_from_independent_record_selection')
        if observed and present and not (digest_matches and size_matches):
            deviations.append({'module':fact['module'],'selected_path_sha256':path,
                'complete_byte_digest_matches':digest_matches,'declared_size_matches':size_matches})
        comparisons.append({'module':fact['module'],'selected_path_sha256':path,
            'current_module_and_read_file_correspond':fact['current_module_and_read_file_correspond'],
            'independently_pinned_record_selection_present':present,'selected_reader_policy_input_matches_record':policy_input_matches,
            'complete_byte_digest_matches':digest_matches if observed and present else None,
            'declared_size_matches':size_matches if observed and present else None,
            'independent_declarations':deepcopy(preparation['path_declarations'].get(path,[])),
            'original_file_observation':deepcopy(original)})
    return {'schema':'guard-sglang-loaded-dependency-record-correspondence/1','version':c['version'],
        'data_scope':c['input_kind'],'original_review':review,'record_preparation':preparation,
        'comparisons':comparisons,'byte_or_size_deviations':deviations,'missing':sorted(missing),
        'distinct_module_file_count':len({f['selected_path_sha256'] for f in comparisons}),
        'selected_module_files_match_records':bool(comparisons and not missing and not deviations),
        'all_active_dependencies_approved':False,'record_origin_authenticated':False,
        'deployment_authority_or_refusal_verified':False,'whole_check_verified':False}


def project_worker_dependency_export(export_raw,*,export_sha256,envelope,config):
    """Preserve sidecar trigger and require its exact current worker receipt.

    Main additionally joins the operation to its original sealed supply
    CALL/RETURN recording. A well-formed private trigger is not that join.
    """
    import json
    from . import sensor,supply
    try:
        if type(export_raw) is not bytes or not 0<len(export_raw)<=1048576 or raw.sha(export_raw)!=export_sha256:
            raise ValueError
        def unique(pairs):
            value=dict(pairs)
            if len(value)!=len(pairs):raise ValueError
            return value
        value=json.loads(export_raw,object_pairs_hook=unique)
        if (type(value) is not dict or set(value)!={'schema','input_sha256','collector_thread_id','trigger','packet'}
                or value['schema']!='guard-sglang-worker-dependency-export/1' or raw.canonical(value)+b'\n'!=export_raw
                or value['input_sha256']!=raw.sha(raw.canonical(config)) or value['packet']!=envelope['packet']
                or type(value['collector_thread_id']) is not int or value['collector_thread_id']<=0):raise ValueError
        review=project_loaded_dependencies(envelope,config=config);trigger=value['trigger'];c=config['artifact_config']
        if trigger is not None:
            keys={'point','source_module','operation','source_sha256','body_code_sha256','source_context','python_load_body_boundary'}
            if (type(trigger) is not dict or set(trigger)!=keys or trigger['point']!='ModelRunner.load_model'
                    or trigger['source_module']!=sensor.MODEL_RUNNER or type(trigger['operation']) is not int or trigger['operation']<=0
                    or trigger['source_context']!=c['expected_context']
                    or trigger['source_sha256']!=supply.release(c['version'])['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']):
                raise ValueError
            boundary=sensor.sglang_reuse_b_load_body_receipt(trigger['python_load_body_boundary'],trigger['source_sha256'],
                trigger['body_code_sha256'],c['expected_context']['pid'],thread_id=value['collector_thread_id'],
                finished_ns=value['packet']['started_ns'])
            if boundary is None or not boundary['python_body_return_observed']:raise ValueError
        return {'schema':'guard-sglang-worker-dependency-export-review/1','version':c['version'],
            'export_sha256':export_sha256,'original_trigger':deepcopy(trigger),'dependency_review':review,
            'selected_python_body_return_trigger_well_formed':trigger is not None,
            'same_sealed_worker_operation_verified':False,'producer_authenticated':False,'whole_check_verified':False}
    except (ValueError,TypeError,KeyError,RecursionError):
        raise ValueError('SGLANG_WORKER_DEPENDENCY_EXPORT_UNVERIFIED') from None

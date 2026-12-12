"""Exact current module inventory and configured-file coverage; no approval."""
from copy import deepcopy
from importlib.resources import files
import re
import json
from guard.models import canonical_json,sha256_hex
from . import worker_module_inventory_observation as raw,loaded_dependencies_observation as dependency
from .worker_dependency_batch import prepare_dependency_batch

SOURCE_SHA256='bcde5c5dbd269a6d540033123d8d0f9fd5546a70c30cdd42702215462bed5bcf'


def prepare_worker_module_inventory(runtime_config):
    dependency.dependencies(runtime_config);c=runtime_config['artifact_config']
    config={'schema':'guard-sglang-worker-module-inventory-input/1',**{k:deepcopy(c[k]) for k in
        (*raw.SCOPE,'input_kind','expected_context','expected_mount_namespace')}}
    raw.validate_input(config);return config


def worker_module_inventory_contract(config):
    raw.validate_input(config)
    source=files(__package__).joinpath('worker_module_inventory_observation.py').read_bytes()
    process=files(__package__).joinpath('process_observation.py').read_bytes()
    if sha256_hex(source)!=SOURCE_SHA256 or sha256_hex(process)!=raw.PROCESS_SHA256:
        raise ValueError('SGLANG_MODULE_INVENTORY_SOURCE_CHANGED')
    return {'schema':'guard-sglang-worker-module-inventory-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'config':deepcopy(config),'input_sha256':sha256_hex(raw.canonical(config)),
        'process_source':process,'process_source_sha256':raw.PROCESS_SHA256,'factory':'create_inventory_sink',
        'call_site':'Existing selected B63 on_primary_record callback, inside actual worker only. Not a separate exec module table.',
        'metadata_only':True,'worker_or_approval_authenticated':False,'whole_check_verified':False}


def _snapshot(value):
    integer=lambda n:type(n) is int and 0<=n<2**63
    if (type(value) is not dict or set(value)!={'total','rows','omitted','malformed_names'}
            or any(not integer(value[k]) for k in ('total','omitted','malformed_names'))
            or type(value['rows']) is not list or len(value['rows'])>raw.MAX_MODULES
            or value['total']!=len(value['rows'])+value['omitted'] or value['malformed_names']>value['omitted']
            or value['total']>raw.MAX_MODULES and (value['rows'] or value['malformed_names'])
            or value['total']<=raw.MAX_MODULES and value['omitted']!=value['malformed_names']):raise ValueError('SGLANG_MODULE_INVENTORY_SNAPSHOT_UNVERIFIED')
    names=[]
    for row in value['rows']:
        if (type(row) is not dict or set(row)!={'module','path_sha256','origin_kind','plain_module_object'}
                or type(row['module']) is not str or len(row['module'])>256 or re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',row['module']) is None
                or type(row['plain_module_object']) is not bool or type(row['origin_kind']) is not str
                or row['origin_kind'] not in ('file','builtin_declared','frozen_declared','unresolved')
                or row['path_sha256'] is not None and not raw.digest(row['path_sha256'])
                or (row['origin_kind']=='file')!=(row['path_sha256'] is not None)
                or not row['plain_module_object'] and row['origin_kind']!='unresolved'):
            raise ValueError('SGLANG_MODULE_INVENTORY_ENTRY_UNVERIFIED')
        names.append(row['module'])
    if names!=sorted(set(names)):raise ValueError('SGLANG_MODULE_INVENTORY_ENTRY_UNVERIFIED')


def project_worker_module_inventory(envelope,*,config):
    recipe=worker_module_inventory_contract(config)
    if (type(envelope) is not dict or set(envelope)!={'source_before_sha256','source_after_sha256','process_before_sha256',
            'process_after_sha256','input_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(envelope[k]!=raw.PROCESS_SHA256 for k in ('process_before_sha256','process_after_sha256'))
            or envelope['input_sha256']!=recipe['input_sha256']):raise ValueError('SGLANG_MODULE_INVENTORY_ENVELOPE_UNVERIFIED')
    p=envelope['packet'];fields={'schema','input_sha256','started_ns','finished_ns','context_before','context_after','mount_before','mount_after',
        'snapshot_before','snapshot_after','table_scope','module_mapping_stable','gaps','actual_import_open_inode_verified',
        'module_body_execution_verified','approval_origin_authenticated','whole_check_verified'}
    if (type(p) is not dict or set(p)!=fields or p['schema']!='guard-sglang-worker-module-inventory/1' or p['input_sha256']!=recipe['input_sha256']
            or any(type(p[k]) is not int or not 0<=p[k]<2**63 for k in ('started_ns','finished_ns')) or p['started_ns']>p['finished_ns']
            or type(p['table_scope']) is not str or p['table_scope'] not in (('current_worker_sys_modules','EXAMPLE_explicit_module_table') if config['input_kind']=='EXAMPLE' else ('current_worker_sys_modules',))
            or type(p['module_mapping_stable']) is not bool or any(p[k] is not False for k in ('actual_import_open_inode_verified','module_body_execution_verified','approval_origin_authenticated','whole_check_verified'))
            or type(p['gaps']) is not list or len(p['gaps'])>3 or any(type(g) is not str or g not in
                ('module_inventory_details_omitted','module_inventory_mapping_unverified','module_inventory_current_actor_mount_or_snapshot_unverified') for g in p['gaps'])):
        raise ValueError('SGLANG_MODULE_INVENTORY_PACKET_UNVERIFIED')
    for name in ('snapshot_before','snapshot_after'):
        if p[name] is not None:_snapshot(p[name])
    if p['module_mapping_stable'] and (p['snapshot_before'] is None or p['snapshot_before']!=p['snapshot_after'] or p['snapshot_before']['omitted']):
        raise ValueError('SGLANG_MODULE_INVENTORY_STABILITY_UNVERIFIED')
    gaps=set(p['gaps'])
    for name in ('context_before','context_after'):
        if p[name] is not None:raw.validate_input({**config,'expected_context':p[name]})
    if any(p[k]!=config['expected_context'] for k in ('context_before','context_after')):gaps.add('module_inventory_current_context_unverified')
    if any(type(p[k]) is not int or p[k]!=config['expected_mount_namespace'] for k in ('mount_before','mount_after')):gaps.add('module_inventory_current_mount_unverified')
    if not p['module_mapping_stable']:gaps.add('module_inventory_stable_complete_mapping_unverified')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or type(report['capture_complete']) is not bool or type(report['collection_gap']) is not bool
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=128 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_MODULE_INVENTORY_TRANSPORT_UNVERIFIED')
    if (not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']
            or any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))):
        gaps.add('module_inventory_target_transport_or_cleanup_unverified')
    rows=[] if p['snapshot_after'] is None else p['snapshot_after']['rows']
    return {'schema':'guard-sglang-worker-module-inventory-review/1','config_sha256':recipe['input_sha256'],
        'packet_sha256':sha256_hex(canonical_json(p)),'collection_usable':not gaps,'missing':sorted(gaps),
        'file_modules':[deepcopy(r) for r in rows if r['origin_kind']=='file'],
        'declared_builtin_frozen_modules':[deepcopy(r) for r in rows if r['origin_kind'] in ('builtin_declared','frozen_declared')],
        'unresolved_modules':[deepcopy(r) for r in rows if r['origin_kind']=='unresolved'],
        'point_in_time_module_metadata_only':True,'actual_file_identity_or_import_verified':False,
        'all_active_dependencies_approved':False,'whole_check_verified':False}


def review_worker_module_coverage(envelope,*,config,dependency_configs,total_file_bytes):
    review=project_worker_module_inventory(envelope,config=config)
    prepare_dependency_batch(dependency_configs,total_file_bytes=total_file_bytes)
    selected={}
    for original in dependency_configs:
        c=original['artifact_config']
        if any(c[k]!=config[k] for k in (*raw.SCOPE,'input_kind','expected_context','expected_mount_namespace')):
            raise ValueError('SGLANG_MODULE_INVENTORY_DEPENDENCY_SCOPE_UNVERIFIED')
        for binding in original['module_bindings']:
            file=c['artifacts'][binding['artifact_index']]
            selected[binding['module']]=sha256_hex((c['roots'][file['root']]+'/'+file['relative']).encode())
    matched=[];missing=[];conflicting=[]
    for item in review['file_modules']:
        if item['module'] not in selected:missing.append(item)
        elif selected[item['module']]!=item['path_sha256']:conflicting.append(item)
        else:matched.append(item)
    observed={item['module'] for item in review['file_modules']}
    unobserved=[{'module':name,'selected_path_sha256':selected[name]} for name in sorted(set(selected)-observed)]
    return {'schema':'guard-sglang-worker-module-scope-review/1','inventory':review,'selected_file_modules':matched,
        'unselected_file_modules':missing,'selected_path_mismatches':conflicting,
        'all_observed_file_modules_in_configured_scope':bool(review['file_modules'] and review['collection_usable'] and not missing and not conflicting),
        'configured_file_modules_unobserved':unobserved,
        'observed_file_module_scope_resolved_and_selected':bool(review['file_modules'] and review['collection_usable']
            and not missing and not conflicting and not review['unresolved_modules']),
        'configured_file_module_scope_matches_inventory':bool(review['file_modules'] and review['collection_usable']
            and not missing and not conflicting and not unobserved and not review['unresolved_modules']),
        'builtin_frozen_declarations_not_automatically_approved':True,'file_content_and_native_maps_require_original_readers':True,
        'all_active_dependencies_approved':False,'whole_check_verified':False}


def correlate_worker_module_inventory(export_raw,*,export_sha256,primary_export_raw,primary_kwargs,
        envelope,config,dependency_configs,total_file_bytes):
    """Join the exact delivered primary bytes, not equal PID/path values."""
    from .worker_dependency_join import correlate_worker_dependency_export
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError
        return value
    try:
        if (type(export_raw) is not bytes or not 0<len(export_raw)<=raw.MAX_BYTES
                or sha256_hex(export_raw)!=export_sha256 or type(primary_export_raw) is not bytes
                or not 0<len(primary_export_raw)<=1048576):raise ValueError
        value=json.loads(export_raw,object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError()))
        if (type(value) is not dict or set(value)!={'schema','primary_export_sha256','packet'}
                or value['schema']!='guard-sglang-worker-module-inventory-export/1'
                or value['primary_export_sha256']!=sha256_hex(primary_export_raw)
                or raw.canonical(value)+b'\n'!=export_raw or value['packet']!=envelope['packet']
                or type(primary_kwargs) is not dict or not dependency_configs
                or primary_kwargs['config']!=dependency_configs[0]):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_MODULE_INVENTORY_EXPORT_UNVERIFIED') from None
    source=correlate_worker_dependency_export(primary_export_raw,**primary_kwargs)
    coverage=review_worker_module_coverage(envelope,config=config,dependency_configs=dependency_configs,total_file_bytes=total_file_bytes)
    ordered=primary_kwargs['envelope']['packet']['finished_ns']<=value['packet']['started_ns']
    qualified=bool(source['same_sealed_worker_operation_verified'] and coverage['inventory']['collection_usable'] and ordered)
    return {'schema':'guard-sglang-source-worker-module-inventory-correspondence/1','source_correspondence':source,
        'coverage':coverage,'inventory_export_sha256':export_sha256,'primary_export_sha256':value['primary_export_sha256'],
        'same_source_primary_export_and_worker_inventory_observed':qualified,
        'primary_file_collection_finished_before_inventory_started':ordered,
        'same_operation_inferred_from_PID_or_path':False,'all_active_dependencies_approved':False,'whole_check_verified':False}

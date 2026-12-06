"""Per-group export correspondence and coverage for one declared scope.

No new source loader, source/permission exception or whole-installation PASS.
Individual original facts survive missing/ambiguous/unverified other groups.
"""
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import loaded_dependencies_observation as dependency,worker_dependency_batch_observation as observer
from .worker_dependency_join import correlate_worker_dependency_export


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
    return {'schema':'guard-sglang-dependency-batch-review/1','preparation':prepared,'groups':groups,'originals':originals,
        'repeated_identical_collection_rows':repeated,'ambiguous_group_indices':sorted(ambiguous),
        'distinct_matched_worker_load_returns':len(load_identities),'configured_group_correspondence_complete':not missing,
        'missing':sorted(missing),'declared_selection_is_not_entire_active_dependency_inventory':True,
        'approval_or_import_authorized':False,'producer_authenticated':False,'whole_check_verified':False}

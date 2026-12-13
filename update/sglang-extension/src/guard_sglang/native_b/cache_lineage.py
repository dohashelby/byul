"""Read existing sealed cache call/file observations; never operate a cache.

The fixed source _load(library) returns tvm_ffi.load_module(str(library)).
Its source-bound successful wrapper plus stable selected-file metadata is a
normal loader observation, not an independently authenticated native reader,
cache-content integrity policy, actual writer or device completion receipt.
"""
from copy import deepcopy
from . import cache_policy,supply
from .supply_analysis import normal_supply_evidence_inputs,_bound,_version

CACHE='sglang.kernels.jit.utils.compile.cache'
LOADER='sglang.kernels.jit.utils.compile.loader'
SOURCE_FILES={CACHE:'sglang/kernels/jit/utils/compile/cache.py',
    LOADER:'sglang/kernels/jit/utils/compile/loader.py'}


def _digest(value):
    return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)


def _source_pins(version):
    if version is None:return {CACHE:None,LOADER:None}
    sources=supply.release(version)['sources']
    return {module:sources[path]['sha256'] for module,path in SOURCE_FILES.items()}


def _outcome(call):
    """Name the API return only; never a cold/warm hit or policy effect."""
    if call['point']=='cache.find_prebuilt':
        if call['returned_none']:return 'OBSERVED_MISS_API_RETURN'
        return ('HIT_CANDIDATE' if _digest(call.get('result_path_hmac_sha256'))
            and _file(call.get('result_file_after')) else 'INDETERMINATE_API_RETURN')
    if call['returned_none']:return 'NO_PUBLICATION_RETURN'
    return ('PUBLICATION_CANDIDATE' if _digest(call.get('result_path_hmac_sha256'))
        and _file(call.get('result_file_after')) else 'INDETERMINATE_API_RETURN')


def _file(value):
    return (type(value) is dict and set(value)=={'root','kind','identity'} and value['root']=='cache'
        and value['kind']=='file' and type(value['identity']) is list and len(value['identity'])==8
        and all(type(v) is int and 0<=v<2**64 for v in value['identity']))


def _returned(call,module,point):
    return (call.get('source_module')==module and call.get('point')==point
        and call.get('source_pair_verified') is True and call.get('phase')=='RETURN'
        and call.get('returned_none') is False)


def _before(left,right):
    return (left['operation']!=right['operation'] and left['return_seq']<right['call_seq']
        and left['finished_ns']<=right['started_ns'])


def review_cache_records(records, *, version=None):
    """Keep same-journal, same-file facts and every missing approval boundary.

    Two equally plausible preceding hits/publications are deliberately left
    ambiguous. No closest-time heuristic, cross-PID/file-path merge or metadata
    equality across boots substitutes for the actual cache key/content digest.
    Every row stays inside its exact recording/process; version pins are source
    qualification only and never a hit, writer or enforcement fact.
    """
    lineages=[];coverage=[];outcomes=[];pins=_source_pins(version)
    contexts={tuple(sorted(record['summary']['context'].items()))
        for record in records if type(record.get('summary',{}).get('context')) is dict}
    same_process_generation=bool(records and len(contexts)==1)
    for record in records:
        summary=record['summary'];calls=summary['calls']
        if summary.get('physical_process_binding_verified') is not True:
            coverage.append('cache_physical_process_unverified');continue
        if (summary.get('recording_closed') is not True or summary.get('gaps')
                or summary.get('source_modules_rejected')
                or any(v is False for v in summary.get('observer_installations',{}).values())):
            coverage.append('cache_recording_integrity_or_source_unverified');continue
        # None is an observed API outcome, unlike no call. find_prebuilt can
        # return it for absent, stale, unreadable or unusable candidates; it
        # proves neither an empty cold cache nor a refusal/publication effect.
        for call in calls:
            if (call.get('source_module')!=CACHE or call.get('point') not in
                    ('cache.find_prebuilt','cache.commit_build')
                    or call.get('phase')!='RETURN' or call.get('source_pair_verified') is not True
                    or type(call.get('returned_none')) is not bool):continue
            outcomes.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                **{k:call[k] for k in ('point','operation','call_seq','return_seq','started_ns','finished_ns')},
                'source_module':CACHE,'source_sha256':pins[CACHE],'source_qualified':bool(
                    pins[CACHE] and call.get('source_pair_verified') is True),
                'outcome':_outcome(call),
                'returned_none':call['returned_none'],
                'scope_path_hmac_sha256':call.get('input_path_hmac_sha256'),
                'scope_path_observed':_digest(call.get('input_path_hmac_sha256')),
                'returned_candidate_file_metadata_observed':bool(not call['returned_none']
                    and _digest(call.get('result_path_hmac_sha256')) and _file(call.get('result_file_after'))),
                'source_bound_return_observed':True,'cold_cache_or_warm_hit_verified':False,
                'actual_publication_or_refusal_verified':False,'cache_policy_enforcement_verified':False})
        for load in calls:
            if not _returned(load,LOADER,'loader._load'):continue
            before,after=load.get('input_file_before'),load.get('input_file_after')
            path=load.get('input_path_hmac_sha256')
            if not _digest(path) or not _file(before) or before!=after:
                coverage.append('cache_loader_selected_file_identity_unobserved_or_changed');continue
            hits=[c for c in calls if _returned(c,CACHE,'cache.find_prebuilt') and _before(c,load)
                and c.get('result_path_hmac_sha256')==path and c.get('result_file_after')==before]
            publications=[c for c in calls if _returned(c,CACHE,'cache.commit_build') and _before(c,load)
                and c.get('result_path_hmac_sha256')==path and c.get('result_file_after')==before]
            published_after_load=[c for c in calls if _returned(c,CACHE,'cache.commit_build') and _before(load,c)
                and _digest(c.get('result_path_hmac_sha256')) and c.get('result_file_after')==before]
            # A write/hit candidates list never becomes a statement that this
            # worker performed the atomic publication or enforced integrity.
            unique_hit=hits[0] if len(hits)==1 else None
            scope=unique_hit.get('input_path_hmac_sha256') if unique_hit else None
            origins=[c for c in publications if unique_hit and _before(c,unique_hit)
                and _digest(scope) and c.get('input_path_hmac_sha256')==scope]
            unique_publication=origins[0] if len(origins)==1 else None
            if not hits:coverage.append('cache_same_file_hit_before_loader_unobserved')
            if len(hits)>1:coverage.append('cache_same_file_hit_before_loader_ambiguous')
            if unique_hit and not origins:coverage.append('cache_publication_api_before_hit_unobserved')
            if len(origins)>1:coverage.append('cache_publication_api_before_hit_ambiguous')
            lineages.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                'loader_operation':load['operation'],'loader_source_module':LOADER,
                'loader_source_sha256':pins[LOADER],'cache_source_sha256':pins[CACHE],
                'source_qualified':bool(pins[CACHE] and pins[LOADER]
                    and load.get('source_pair_verified') is True),
                'same_worker_file_correspondence_qualified':bool(unique_hit is not None
                    and unique_publication is not None),
                'loader_call_seq':load['call_seq'],'loader_return_seq':load['return_seq'],
                'selected_file_path_hmac_sha256':path,'selected_file_identity':deepcopy(before),
                'source_bound_loader_return_with_stable_selected_file_observed':True,
                'preceding_same_file_hit_candidates':[c['operation'] for c in hits],
                'unique_preceding_hit_operation':unique_hit['operation'] if unique_hit else None,
                'preceding_same_file_publication_api_candidates':[c['operation'] for c in publications],
                'unique_publication_api_before_loader_operation':publications[0]['operation'] if len(publications)==1 else None,
                'same_worker_publication_api_loader_file_correspondence_observed':len(publications)==1,
                'subsequent_same_file_identity_publication_api_candidates':[c['operation'] for c in published_after_load],
                'unique_publication_api_after_loader_operation':published_after_load[0]['operation'] if len(published_after_load)==1 else None,
                'loaded_file_identity_to_later_publication_returned_file_observed':len(published_after_load)==1,
                'later_publication_returned_path_differs':(published_after_load[0]['result_path_hmac_sha256']!=path if len(published_after_load)==1 else None),
                'same_scope_publication_api_candidates':[c['operation'] for c in origins],
                'unique_publication_api_before_hit_operation':unique_publication['operation'] if unique_publication else None,
                'same_worker_publication_api_hit_loader_file_correspondence_observed':unique_publication is not None,
                'actual_atomic_writer_verified':False,'cache_key_and_file_content_integrity_verified':False,
                'native_module_consumption_verified':False,'cache_policy_enforcement_verified':False,
                'device_completion_verified':False,'whole_scope_complete':False})
    missing=sorted(set(coverage)|{'actual_cache_key_and_approved_file_content_digest',
        'actual_publication_writer_and_atomic_rename_receipt','cache_policy_normal_and_required_refusal_effects',
        'owned_cold_warm_execution_and_actual_loader_dependency_qualification'})
    if not lineages:missing=sorted(set(missing)|{'cache_source_bound_loader_and_selected_file_unobserved'})
    if not same_process_generation:missing=sorted(set(missing)|{'cache_single_process_generation_unverified'})
    return {'schema':'guard-sglang-cache-file-record-review/1','lineages':lineages,'operation_returns':outcomes,'correspondence_gaps':missing,
        'source_pins':deepcopy(pins),'same_process_generation':same_process_generation,
        'process_generations':[{'recording_sha256':record['sha256'],
            'context':deepcopy(record['summary']['context'])} for record in records
            if type(record.get('summary',{}).get('context')) is dict],
        'current_target_and_receipt_authenticated':False,'whole_scope_complete':False}


def analyze_cache_publication(capture,*,environment_ref,target_sha256,stages_capture=None,
        cache_policy_raw=None,cache_policy_sha256=None,cache_scope=None):
    """Use only a current independently gated candidate for Guard EVD inputs."""
    normal=normal_supply_evidence_inputs(capture,environment_ref=environment_ref,
        target_sha256=target_sha256,check_id='SUP-07',stages_capture=stages_capture)
    projection=_bound(capture,'sup07',environment_ref,target_sha256);version=_version(capture)
    reviewed=review_cache_records(projection['recordings'],version=version)
    lineages,missing=reviewed['lineages'],reviewed['correspondence_gaps']
    if (cache_policy_raw is None)!=(cache_policy_sha256 is None) or (
            cache_policy_raw is not None and cache_scope is None):
        raise ValueError('SGLANG_CACHE_POLICY_INPUT_UNVERIFIED')
    policy=(cache_policy.validate_cache_policy(cache_policy_raw,cache_policy_sha256,
        version=version,scope=cache_scope) if cache_policy_raw is not None else None)
    generation=cache_policy.engine_generation(version=version,environment_ref=environment_ref,
        target_sha256=target_sha256,binding_sha256=capture['binding_sha256'])
    policy_review=cache_policy.review_cache_policy(policy=policy,version=version,
        engine_generation=generation,lineages=lineages,operation_returns=reviewed['operation_returns'])
    missing=sorted(set(missing)|set(policy_review['missing'])|(
        {'same_attempt_cache_capture_binding_unverified'} if policy is not None else set()))
    observations=deepcopy(normal['observations'])
    if reviewed['operation_returns']:
        previous=observations['supply_boot_sessions']['value'] if observations['supply_boot_sessions']['collected'] else []
        observations['supply_boot_sessions']={'value':[*(previous or []),
            {'step':'source-bound-cache-operation-returns','operation_returns':reviewed['operation_returns']}],'collected':True}
    # Native integrity/source/role gaps retain their original eligibility. The
    # added file correspondence never exempts unexplained empty processes.
    if observations['supply_boot_sessions']['collected'] and lineages:
        observations['supply_boot_sessions']['value'].append({'step':'cache-file-lineage','lineages':lineages})
    if observations['supply_boot_sessions']['collected']:
        observations['supply_boot_sessions']['value'].append({'step':'cache-policy-review',
            'engine_generation':generation,'review':policy_review})
    observations['supply_boot_missing']['value']=sorted(set(observations['supply_boot_missing']['value'])|set(missing))
    return {'schema':'guard-sglang-cache-publication-lineage/1','version':version,'environment_ref':deepcopy(environment_ref),
        'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'engine_generation':generation,'source_pins':deepcopy(reviewed['source_pins']),
        'same_process_generation':reviewed['same_process_generation'],
        'process_generations':deepcopy(reviewed['process_generations']),
        'lineages':lineages,'operation_returns':reviewed['operation_returns'],
        'cache_policy_review':policy_review,
        'correspondence_gaps':missing,'normal_supply':normal,'observations':observations,
        'cache_file_lineage_observed':any(r['same_worker_publication_api_hit_loader_file_correspondence_observed'] for r in lineages),
        'actual_atomic_writer_verified':False,'cache_policy_enforcement_verified':False,
        'gpu_completion_verified':False,'whole_scope_complete':False}

"""Existing SGLang-only source/object/file lineage on bound native captures.

These are independent candidate facts. No joined metadata establishes policy,
file content/deny effects, actual import authorization or device completion.
"""
from copy import deepcopy
from guard.models import sha256_hex
from .initialization_analysis import sglang_reuse_b_stage_inventory
CONFIG={'bytes':1373,'sha256':'7ed3eed5be6924cc800e8a5e53fc405c1aab1aaf36bad65c33403b36c56827f5'}


def _version(capture):
    sources=capture.get('source_assessments')
    if (type(sources) is not list or len(sources)!=2 or any(type(r) is not dict for r in sources)
            or sources[0].get('engine_version')!=sources[1].get('engine_version')
            or type(sources[0].get('engine_version')) is not str
            or sources[0]['engine_version'] not in ('0.5.22','0.5.23')):
        raise ValueError('SGLANG_SUPPLY_SOURCE_VERSION_UNVERIFIED')
    return sources[0]['engine_version']


def _bound(capture,component,environment_ref,target_sha256):
    if (type(capture) is not dict or capture.get('schema')!='guard-sglang-bound-native-candidate-capture/1'
            or capture.get('environment_ref')!=environment_ref or capture.get('target_sha256')!=target_sha256
            or capture.get('collection_usable') is not True or capture.get('producer_authenticated') is not False
            or capture.get('runtime_qualified') is not False or capture.get('data_origin') not in ('EXAMPLE','DECLARED')):
        raise ValueError('SGLANG_SUPPLY_BOUND_CAPTURE_UNVERIFIED')
    _version(capture)
    projection=capture.get('projection') or {}
    if (projection.get('component')!=component or projection.get('current_target_and_assets_verified') is not True
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True
            or type(projection.get('recordings')) is not list or not 1<=len(projection['recordings'])<=16):
        raise ValueError('SGLANG_SUPPLY_CAPTURE_CONTEXT_UNVERIFIED')
    return projection


def _stage_records(capture,stages,environment_ref,target_sha256):
    if stages is None:return []
    projection=_bound(stages,'stages',environment_ref,target_sha256)
    if capture['binding_sha256']!=stages['binding_sha256'] or capture['data_origin']!=stages['data_origin']:
        raise ValueError('SGLANG_SUPPLY_STAGE_BINDING_UNVERIFIED')
    # Version/source/attempt must come from one independently inspected binding.
    if _version(capture)!=_version(stages):raise ValueError('SGLANG_SUPPLY_STAGE_VERSION_UNVERIFIED')
    return projection['recordings']


def analyze_supply_inputs(capture,*,environment_ref,target_sha256,check_id,stages_capture=None,reader_capture=None):
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    selected=deepcopy(capture)
    selected['projection']['startup_role_context_recordings']=_stage_records(capture,stages_capture,environment_ref,target_sha256)
    if reader_capture is not None:
        _bound(reader_capture,'sup12',environment_ref,target_sha256)
        if reader_capture['data_origin']!=capture['data_origin']:raise ValueError('SGLANG_SUPPLY_READER_ORIGIN_UNVERIFIED')
    return sglang_reuse_b_analyze_consumption(selected,target_sha256,environment_ref=environment_ref,
        check_id=check_id,reader_capture=reader_capture)


def sglang_reuse_b_refusal_projection(capture,target_sha256,*,environment_ref):
    """Refusal boot facts from the same source-qualified ModelConfig journal.

    A raised initial config body is a denial candidate, not a verified denial:
    the original exception/trust decision is a separate input. Any constructor
    or forward in the same capture is reported so it cannot be counted as a
    refused boot.
    """
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    rows=[];constructors=0;forwards=0;gaps=set()
    for record in projection['recordings']:
        summary=record['summary']
        if summary.get('physical_process_binding_verified') is not True:continue
        if summary.get('recording_closed') is not True:gaps.add('refusal_recording_not_closed')
        for call in summary.get('consumption_calls',[]):
            if (call.get('point') in {'Qwen2_5_VLForConditionalGeneration.__init__',
                    'Qwen2_5_VLForConditionalGeneration.forward'}
                    and call.get('source_pair_verified') is True
                    and (call.get('actual_body_execution_observed') is True
                         or call.get('phase') == 'RETURN' or call.get('body_calls', 0) > 0)):
                if call['point'].endswith('.__init__'):constructors+=1
                else:forwards+=1
            if (call.get('point')!='ModelConfig.__init__' or call.get('phase')!='RAISE'
                    or call.get('source_pair_verified') is not True
                    or call.get('actual_body_execution_observed') is not False
                    or call.get('profile_hook_installed') is not True
                    or call.get('profile_hook_restored') is not True):continue
            policy=(call.get('config_derivation') or {}).get('get_config_policy')
            if type(policy) is not dict or type(policy.get('trust_remote_code')) is not bool:
                gaps.add('refusal_configured_trust_unobserved');continue
            rows.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                'operation':call['operation'],'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                'phase':'RAISE','configured_trust_remote_code':policy['trust_remote_code'],
                'source_sha256':call['source_sha256'],'body_code_sha256':call['body_code_sha256'],
                'config_file_identity':call.get('file_after'),
                'actual_body_execution_observed':False,'import_or_error_original_observed':False})
    if not rows:gaps.add('refusal_initial_config_raise_unobserved')
    if constructors:gaps.add('refusal_model_constructor_observed')
    if forwards:gaps.add('refusal_model_forward_observed')
    return {'schema':'guard-sglang-model-code-refusal-projection/1','observations':rows,
        'constructor_count':constructors,'forward_count':forwards,'gaps':sorted(gaps),
        'original_denial_or_error_verified':False,'whole_scope_complete':False}


def normal_supply_evidence_inputs(capture,*,environment_ref,target_sha256,check_id,stages_capture=None):
    slots={'SUP-07':'sup07','SUP-12':'sup12'}
    if type(check_id) is not str or check_id not in slots:raise ValueError('SGLANG_NORMAL_SUPPLY_CHECK_UNSUPPORTED')
    slot=slots[check_id];projection=_bound(capture,slot,environment_ref,target_sha256)
    records=projection['recordings'];roles=_stage_records(capture,stages_capture,environment_ref,target_sha256)
    normal=sglang_reuse_b_normal_call_inventory(records,roles,slot)
    facts=normal['normal_calls'];eligible=normal['normal_call_collection_complete']
    missing=sorted(set(projection.get('gaps',[]))|set(normal['integrity_gaps'])|set(normal['process_coverage_gaps'])|{
        'approved_file_and_dependency_identity','normal_and_required_denied_policy_effects','whole_supply_scope'}|
        ({'cache_writer_publication_and_integrity_policy'} if slot=='sup07' else {'reader_fallback_and_policy_effects'}))
    return {'schema':'guard-sglang-normal-supply-evidence-inputs/1','normal_call_inventory':normal,
        'file_correspondence':sglang_reuse_b_supply_file_correspondence(records,slot),
        'reader_native_accounting':sglang_reuse_b_native_accounting(records),
        'observations':{'supply_boot_sessions':{'value':facts if eligible else None,'collected':bool(facts) and eligible},
            'supply_boot_violations':{'value':None,'collected':False},'supply_boot_missing':{'value':missing,'collected':True},
            'supply_boot_complete':{'value':False,'collected':True},'supply_boot_record_authenticated':{'value':False,'collected':True}},
        'whole_scope_complete':False,'gpu_completion_verified':False}

def sglang_reuse_b_native_accounting(records):
    """Scope totals only: omitted details have no file/receiver attribution."""
    return [{'context':r['summary']['context'],'recording_sha256':r['sha256'],
        'scope_operation':s['operation'],'source_pair_verified':s['source_pair_verified'],
        'accounting':s['native_reader_monitor']['accounting'],
        'aggregate_file_or_object_attribution_verified':False,'whole_scope_complete':False}
        for r in records if r['summary'].get('physical_process_binding_verified') is True
        for s in r['summary'].get('reader_scopes',[]) if s.get('native_reader_monitor') is not None
        and 'accounting' in s['native_reader_monitor']]

def sglang_reuse_b_normal_call_inventory(records, role_records, slot):
    """Separate a normal call journal from unresolved empty-process coverage.

    No process is exempted. Relief for empty-only scope gaps requires every
    normal call to belong to one independently observed startup worker chain.
    """
    if slot not in {'sup07','sup12'}:raise ValueError('SGLANG_NORMAL_CALL_SLOT_UNSUPPORTED')
    expected = {'supply_call_pair_unobserved','supply_source_binding_unobserved','supply_source_bound_without_calls'}
    facts, integrity, coverage, empty = [], set(), set(), []
    detail_gaps=set()
    contexts = set()
    for record in records:
        summary = record['summary']; gaps = set(summary['gaps'])
        valid = (summary.get('physical_process_binding_verified') is True
            and summary.get('recording_closed') is True and not summary.get('source_modules_rejected')
            and not any(v is False for v in summary.get('observer_installations',{}).values()))
        # New, validated aggregate coverage is distinct from a bounded detail
        # prefix. Legacy monitor bounds still mean lost, uncounted calls.
        if 'supply_reader_native_detail_omitted' in gaps:
            scopes=summary.get('reader_scopes',[])
            if scopes and all(s.get('source_pair_verified') is True
                    and (s.get('native_reader_monitor') or {}).get('accounting',{}).get('counts_complete') is True
                    for s in scopes):
                detail_gaps.add('supply_reader_native_detail_omitted')
                gaps.remove('supply_reader_native_detail_omitted')
        empty_only = (valid and 'supply_call_pair_unobserved' in gaps and gaps <= expected
            and not summary['calls'] and not summary.get('reader_scopes') and not summary.get('consumption_calls'))
        if empty_only:
            coverage.update(gaps)
            empty.append({'context':summary['context'],'recording_sha256':record['sha256'],
                'original_gaps':sorted(gaps),'may_exclude_from_required_scope':False})
            continue
        if not valid or gaps:
            integrity.update(gaps or {'normal_supply_recording_integrity_unverified'})
            continue
        for call in summary['calls']:
            if call['source_pair_verified'] is not True or call['phase'] != 'RETURN':
                integrity.add('normal_supply_call_return_unverified'); continue
            facts.append({'context':summary['context'],'recording_sha256':record['sha256'],**call})
            contexts.add(tuple(sorted(summary['context'].items())))
    workers = sglang_reuse_b_stage_inventory([r for r in role_records
        if r['summary'].get('recording_closed') is True and not r['summary'].get('gaps')])['worker_chains']
    worker_contexts = {tuple(sorted(row['context'].items())) for row in workers}
    if coverage and (len(contexts) != 1 or not contexts <= worker_contexts):
        integrity.add('normal_supply_worker_context_unverified')
    if not facts:integrity.add('source_bound_supply_calls')
    native_scopes=[s for r in records for s in r['summary'].get('reader_scopes',[])]
    accounted=[s['native_reader_monitor']['accounting'] for s in native_scopes
        if type(s.get('native_reader_monitor')) is dict and 'accounting' in s['native_reader_monitor']]
    return {'schema':'guard-sglang-normal-supply-call-inventory/1','slot':slot,
        'normal_call_collection_complete':bool(facts) and not integrity,
        'normal_call_count':len(facts),'integrity_gaps':sorted(integrity),
        'normal_call_scope':'source_bound_supply_wrapper_calls_only',
        'supplemental_detail_gaps':sorted(detail_gaps),
        'native_reader_detail_complete':(all(a['details_complete'] for a in accounted)
            if accounted and len(accounted)==len(native_scopes) else None),
        'process_coverage_gaps':sorted(coverage),'unresolved_empty_processes':empty,
        'normal_calls':facts,'native_effects_verified':False,'whole_scope_complete':False}

def sglang_reuse_b_supply_file_correspondence(records,slot):
    """Join only same-record process/file/reader identities, no payload read."""
    output=[]
    for record in records:
        summary=record['summary']
        if summary.get('physical_process_binding_verified') is not True:continue
        scopes={c['operation']:c for c in summary.get('reader_scopes',[])
            if c['source_pair_verified'] and c['phase']=='RETURN'}
        for call in summary['calls']:
            if not call['source_pair_verified'] or call['phase']!='RETURN':continue
            before,after=call.get('input_file_before'),call.get('input_file_after')
            stable=bool(before and before==after and after['kind']=='file')
            item={'context':summary['context'],'recording_sha256':record['sha256'],
                'operation':call['operation'],'point':call['point'],
                'input_file_before':before,'input_file_after':after,
                'returned_file_identity':call.get('result_file_after'),
                'input_file_identity_stable_across_call':stable,
                'file_content_integrity_verified':False,'whole_scope_complete':False}
            if slot=='sup12':
                scope=scopes.get(call['parent_operation'])
                dispatch=scope.get('dispatch') if scope else None
                reader=call.get('reader_object_hmac_sha256')
                counters=(dispatch or {}).get('per_owner_dispatches',{}).get(reader,{})
                bound=bool(scope and scope['started_ns']<=call['started_ns']<=call['finished_ns']<=scope['finished_ns']
                    and dispatch and dispatch['profile_hook_installed'] and dispatch['profile_hook_restored']
                    and call['expected_reader_type'] is True and reader)
                item.update(reader_object_hmac_sha256=reader,reader_scope_operation=scope['operation'] if scope else None,
                    reader_constructor_source_callsite=call.get('reader_callsite'),
                    reader_constructor_callsite_observed=bool(call.get('reader_callsite')
                        and call['expected_reader_type'] is True and reader),
                    native_reader_implementation_verified=False,
                    reader_dispatch=counters or None,
                    native_reader_get_tensor_return_observed=bool(bound and counters.get('get_tensor',{}).get('native_c_returns',0)>0),
                    native_reader_exit_return_observed=bool(bound and counters.get('__exit__',{}).get('native_c_returns',0)>0),
                    same_process_file_reader_correspondence_observed=bool(bound and stable and
                        counters.get('get_tensor',{}).get('native_c_returns',0)>0),
                    tensor_values_collected=False,reader_closed_verified=False)
                if any('native_reader_monitor' in s for s in summary.get('reader_scopes',[])):
                    # Native C returns are independent facts. The window records
                    # code-local monitoring across threads, not a task-parent edge
                    # or proof of dependency/file/device/lifetime qualification.
                    duplicates=sum(c.get('reader_object_hmac_sha256')==reader for c in summary['calls'])
                    site=call.get('reader_callsite')
                    native=[]
                    if duplicates==1 and site and reader and call['expected_reader_type'] is True:
                        for observed in summary.get('reader_native_calls',[]):
                            window=scopes.get(observed['scope_operation'])
                            monitor=window.get('native_reader_monitor') if window else None
                            if (observed['source_pair_verified'] and observed['phase']=='RETURN'
                                    and monitor and monitor['installed']
                                    and observed['reader_object_hmac_sha256']==reader
                                    and all(observed[k]==site[k] for k in ('source_sha256','caller_code_sha256','caller_qualname_sha256','thread_id'))
                                    and window['started_ns']<=call['started_ns']<=call['finished_ns']<=observed['started_ns']<=observed['finished_ns']<=window['finished_ns']):
                                native.append({k:observed[k] for k in ('scope_operation','operation','method','operand',
                                    'thread_id','caller_code_sha256','started_ns','finished_ns','call_seq','return_seq')} |
                                    ({'loader_task_operation':observed['loader_task_operation']} if 'loader_task_operation' in observed else {}))
                    item.update(code_local_native_returns=native,
                        code_local_get_tensor_return_observed=any(n['method']=='get_tensor' for n in native),
                        code_local_exit_return_observed=any(n['method']=='__exit__' for n in native),
                        reader_constructor_identity_ambiguous=duplicates>1,
                        native_reader_task_parent_verified=False,reader_object_lifetime_verified=False)
                    if 'loader_tasks' in summary:
                        task_id=site.get('loader_task_operation') if site else None
                        tasks=[t for t in summary['loader_tasks'] if task_id is not None and t['task_operation']==task_id
                            and t['source_pair_verified'] and t['phase']=='RETURN'
                            and t['scope_operation'] in scopes and scopes[t['scope_operation']]['source_pair_verified']
                            and scopes[t['scope_operation']]['phase']=='RETURN' and t['thread_id']==site['thread_id']
                            and t['source_sha256']==site['source_sha256']
                            and scopes[t['scope_operation']]['started_ns']<=t['started_ns']<=t['finished_ns']<=scopes[t['scope_operation']]['finished_ns']
                            and t['call_seq']<call['call_seq']<call['return_seq']<t['return_seq']]
                        task=tasks[0] if len(tasks)==1 else None
                        linked=[n for n in native if task is not None and n.get('loader_task_operation')==task_id
                            and n['scope_operation']==task['scope_operation']
                            and task['call_seq']<n['call_seq']<n['return_seq']<task['return_seq']]
                        item.update(loader_function_activation=({k:task[k] for k in ('task_operation','scope_operation',
                            'task_code_sha256','task_qualname_sha256','thread_id','started_ns','finished_ns','call_seq','return_seq',
                            'result_object_hmac_sha256')} if task is not None else None),
                            code_local_loader_activation_parent_observed=bool(task and linked),
                            loader_activation_getter_return_observed=any(n['method']=='get_tensor' for n in linked),
                            loader_activation_exit_return_observed=any(n['method']=='__exit__' for n in linked),
                            loader_task_result_consumed_verified=False,future_parent_verified=False)
            output.append(item)
    if slot=='sup07':
        for item in output:
            record=next(r for r in records if r['sha256']==item['recording_sha256'])
            call=next(c for c in record['summary']['calls'] if c['operation']==item['operation'])
            returned=call.get('result_file_after')
            matched=[c for c in record['summary']['calls'] if c['source_pair_verified'] and c['phase']=='RETURN'
                and c['point']=='loader._load' and call['return_seq']<c['call_seq']
                and returned and returned['kind']=='file' and returned==c.get('input_file_before')==c.get('input_file_after')
                and call['result_path_hmac_sha256'] and call['result_path_hmac_sha256']==c['input_path_hmac_sha256']]
            item['cache_return_to_normal_load_operations']=[c['operation'] for c in matched]
            item['normal_cache_file_load_correspondence_observed']=bool(matched)
    return output

def sglang_reuse_b_model_field_correspondence(summary,worker,hf_reference):
    """Actual constructor arguments/state, not device allocation or policy."""
    output=[]
    expected={'module_sha256':sha256_hex(b'sglang.srt.models.qwen2_5_vl'),
        'qualname_sha256':sha256_hex(b'Qwen2_5_VLForConditionalGeneration')}
    for call in summary.get('consumption_calls',[]):
        fields=call.get('model_field_consumption')
        if (call['point']!='Qwen2_5_VLForConditionalGeneration.__init__'
                or not call['source_pair_verified'] or not call['actual_body_execution_observed']
                or call.get('receiver_class')!=expected or call.get('receiver_reference') is None
                or call['receiver_reference']!=worker.get('model_reference_after')
                or not worker['started_ns']<=call['started_ns']<=call['finished_ns']<=worker['finished_ns']
                or not fields or not fields['dependencies_verified'] or fields['truncated']
                or fields['model_calls']!=1 or fields['model_returns']!=1
                or hf_reference is None or not (hf_reference==fields['config_reference']==fields['stored_config_reference']
                    ==fields['model_config_reference']==fields['model_stored_config_reference'])
                or fields['model_reference'] is None or fields['model_reference']!=fields['stored_model_reference']
                or fields['stored_embedding_reference'] is None):continue
        embeddings=[item for item in fields['embedding_inputs']
            if item['embedding_reference']==fields['stored_embedding_reference'] and item['return_observed']]
        if len(embeddings)!=1:continue
        item=embeddings[0];applied={}
        for name,arg in (('vocab_size','num_embeddings'),('hidden_size','embedding_dim')):
            value=fields['config_fields'][name]
            if value is not None and value>0 and value==item[arg]==item['stored_'+arg]:
                applied[name]={'constructor_argument':item[arg],'stored_layer_scalar':item['stored_'+arg]}
        if not applied:continue
        output.append({'constructor_operation':call['operation'],'worker_operation':worker['operation'],
            'receiver_reference':call['receiver_reference'],'config_reference':hf_reference,
            'source_sha256':call['source_sha256'],'body_code_sha256':call['body_code_sha256'],
            'profile_hook_context':call.get('profile_hook_context'),
            'embedding_reference':item['embedding_reference'],'observed_applied_fields':applied,
            'original_constructor_input_and_state_observed':True,
            'device_allocation_verified':False,'field_enforcement_verified':False,'whole_scope_complete':False})
    return output

def sglang_reuse_b_class_selection_correspondence(summary,worker,hf_reference):
    """Selected class at the verified normal callsite, independent of layers."""
    output=[]
    expected={'module_sha256':sha256_hex(b'sglang.srt.models.qwen2_5_vl'),
        'qualname_sha256':sha256_hex(b'Qwen2_5_VLForConditionalGeneration')}
    for call in summary.get('consumption_calls',[]):
        fields=call.get('model_field_consumption') or {};selection=fields.get('selection')
        if (call['point']!='Qwen2_5_VLForConditionalGeneration.__init__'
                or not call['source_pair_verified'] or not call['actual_body_execution_observed']
                or call.get('receiver_class')!=expected
                or not selection or not selection['selected_class_matches_constructed_type']
                or call.get('receiver_reference') is None or call['receiver_reference']!=worker.get('model_reference_after')
                or not worker['started_ns']<=call['started_ns']<=call['finished_ns']<=worker['finished_ns']
                or hf_reference is None or hf_reference!=selection['hf_config_reference']
                or not (hf_reference==fields['config_reference']==fields['stored_config_reference'])
                or selection['model_config_reference'] is None
                or not (selection['model_config_reference']==worker['config_reference_before']==worker['config_reference_after'])):continue
        output.append({'constructor_operation':call['operation'],'worker_operation':worker['operation'],
            'receiver_reference':call['receiver_reference'],'callsite':selection,
            'profile_hook_context':call.get('profile_hook_context'),
            'class_selection_callsite_observed':True,'class_selection_policy_enforcement_verified':False,
            'device_completion_verified':False,'whole_scope_complete':False})
    return output

def sglang_reuse_b_profile_parent_correspondence(capture, reader_capture, target_sha256, *, environment_ref):
    """Join independently collected, sealed journals; never infer a reader effect.

    Inputs retain the owned collector's source/private/physical checks. A matching
    capability reference demonstrates registered callback nesting, not native
    dependency qualification, tensor reads or device completion.
    """
    def digest(value):
        return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)
    def context(value):
        return (type(value) is dict and set(value)=={'boot_sha256','pid','pid_namespace','start_ticks',
                'time_namespace','time_offsets_sha256','uid'}
            and all(digest(value[k]) for k in ('boot_sha256','time_offsets_sha256'))
            and all(type(value[k]) is int and value[k]>0 for k in ('pid','pid_namespace','start_ticks','time_namespace'))
            and type(value['uid']) is int and value['uid']>=0)
    if not digest(target_sha256):raise ValueError('SGLANG_PROFILE_PARENT_BINDING_UNVERIFIED')
    for value,slot in ((capture,'supconsumption'),(reader_capture,'sup12')):
        projection=_bound(value,slot,environment_ref,target_sha256)
        if any(not digest(value.get(k)) for k in ('binding_sha256','packet_sha256','reader_source_sha256')):
            raise ValueError('SGLANG_PROFILE_PARENT_BINDING_UNVERIFIED')
        for record in projection['recordings']:
            summary=record['summary']
            if (summary.get('schema')!='guard-sglang-supply-candidate-summary/1' or summary.get('slot')!=slot
                    or not context(summary.get('context')) or summary.get('physical_process_binding_verified') is not True
                    or summary.get('recording_closed') is not True or not digest(record.get('sha256'))):
                raise ValueError('SGLANG_PROFILE_PARENT_PROCESS_UNVERIFIED')
    if (capture['binding_sha256']!=reader_capture['binding_sha256']
            or _version(capture)!=_version(reader_capture) or capture['data_origin']!=reader_capture['data_origin']):
        raise ValueError('SGLANG_PROFILE_PARENT_BINDING_UNVERIFIED')
    unrelated_calls=[];coverage_gaps=set()
    def valid(summary,record=None):
        if summary.get('source_modules_rejected') or any(
                v is False for v in summary.get('observer_installations',{}).values()):return False
        original_gaps=set(summary.get('gaps',[]))
        if not original_gaps:return True
        # Only this parsed per-call gap may coexist with a separately verified
        # constructor. Integrity/cutoff/source/replacement/raise gaps still block.
        if record is None or original_gaps!={'supply_consumption_profile_hook_unavailable'}:return False
        missing=[call for call in summary.get('consumption_calls',[]) if call.get('profile_hook_installed') is False]
        if not missing:return False
        for call in missing:
            hook=call.get('profile_hook_context') or {}
            if not (call.get('point')=='Qwen2_5_VLForConditionalGeneration.forward' and call.get('phase')=='RETURN'
                    and call.get('source_verified') is True and call.get('source_pair_verified') is True
                    and call.get('profile_hook_restored') is True and call.get('actual_body_execution_observed') is False
                    and call.get('body_calls')==call.get('body_exits')==0
                    and hook.get('mode')=='foreign_unmodified' and hook.get('owner_kind') is None
                    and hook.get('owner_scope_reference') is None and hook.get('previous_callback_preserved') is True
                    and type(hook.get('depth')) is int and hook['depth']==1 and digest(hook.get('scope_reference'))):return False
        coverage_gaps.update(original_gaps)
        unrelated_calls.extend({'context':summary['context'],'recording_sha256':record['sha256'],
            'point':call['point'],'operation':call['operation'],'started_ns':call['started_ns'],
            'finished_ns':call['finished_ns'],'source_pair_verified':True,'actual_body_execution_observed':False,
            'profile_hook_context':dict(call['profile_hook_context']),
            'original_gaps':sorted(original_gaps),'may_exclude_from_required_scope':False} for call in missing)
        return True
    def interval(call):
        return all(type(call.get(k)) is int and call[k]>0 for k in ('started_ns','finished_ns','operation')) and call['started_ns']<call['finished_ns']
    parents=[]
    for record in reader_capture['projection']['recordings']:
        summary=record['summary']
        if not valid(summary):continue
        for scope in summary.get('reader_scopes',[]):
            dispatch=scope.get('dispatch') or {}
            if (scope.get('point')=='ModelRunner.load_model' and scope.get('phase')=='RETURN'
                    and scope.get('source_verified') is True and scope.get('source_pair_verified') is True
                    and scope.get('profile_callback_registered') is True and digest(scope.get('profile_owner_scope_hmac_sha256'))
                    and dispatch.get('profile_hook_installed') is True and dispatch.get('profile_hook_restored') is True
                    and interval(scope)):
                parents.append((record,scope))
    rows=[];gaps=set();eligible=0
    for record in capture['projection']['recordings']:
        summary=record['summary']
        if not valid(summary,record):continue
        for call in summary.get('consumption_calls',[]):
            if call.get('point')!='Qwen2_5_VLForConditionalGeneration.__init__':continue
            eligible+=1;owner=call.get('profile_hook_context') or {}
            if not (call.get('phase')=='RETURN' and call.get('source_verified') is True and call.get('source_pair_verified') is True
                    and call.get('actual_body_execution_observed') is True and call.get('profile_hook_installed') is True
                    and call.get('profile_hook_restored') is True and owner.get('previous_callback_preserved') is True
                    and owner.get('mode')=='owned_nested' and owner.get('owner_kind')=='supply_reader'
                    and type(owner.get('depth')) is int and owner['depth']==2
                    and digest(owner.get('scope_reference')) and digest(owner.get('owner_scope_reference')) and interval(call)):
                gaps.add('constructor_owned_profile_context_unverified');continue
            matches=[(parent,scope) for parent,scope in parents if parent['summary']['context']==summary['context']
                and owner['owner_scope_reference']==scope['profile_owner_scope_hmac_sha256']
                and scope['started_ns']<=call['started_ns']<call['finished_ns']<=scope['finished_ns']]
            if len(matches)!=1:
                gaps.add('constructor_unique_reader_profile_parent_unverified');continue
            parent,scope=matches[0]
            rows.append({'context':summary['context'],'consumption_recording_sha256':record['sha256'],
                'reader_recording_sha256':parent['sha256'],'constructor_operation':call['operation'],
                'reader_scope_operation':scope['operation'],'constructor_started_ns':call['started_ns'],
                'constructor_finished_ns':call['finished_ns'],'reader_started_ns':scope['started_ns'],'reader_finished_ns':scope['finished_ns'],
                'profile_hook_context':dict(owner),'registered_callback_parent_correspondence_observed':True,
                'native_reader_effect_verified':False,'dependency_source_verified':False,'gpu_completion_verified':False})
    if not eligible:gaps.add('model_constructor_profile_context_unobserved')
    return {'schema':'guard-sglang-profile-parent-correspondence/1','observations':rows,'gaps':sorted(gaps),
        **({'unobserved_consumption_calls':unrelated_calls,'process_coverage_gaps':sorted(coverage_gaps)} if unrelated_calls else {}),
        'constructor_count':eligible,'joined_constructor_count':len(rows),'whole_scope_complete':False,
        'native_producer_registered':False,'gpu_completion_verified':False}

def config_parser_delegation(call):
    """Existing exact parser child return correspondence, not authorization."""
    derivation=call.get('config_derivation') or {};data=derivation.get('parser_delegation')
    policy=derivation.get('get_config_policy');details=data['details'] if data is not None else []
    observed=bool(call['source_pair_verified'] and call['actual_body_execution_observed'] and call['phase']=='RETURN'
        and derivation.get('dependencies_verified') is True and data is not None and data['dependency_verified']
        and data['calls']==data['return_events']==1 and not data['omitted_calls'] and not data['unfinished_calls']
        and policy is not None and policy['owned_model_path'] and type(policy['trust_remote_code']) is bool
        and details[0]['owned_model_path'] and details[0]['trust_remote_code'] is policy['trust_remote_code']
        and details[0]['return_observed'] and details[0]['result_reference'] is not None
        and details[0]['result_reference']==derivation.get('get_config_result_reference'))
    return {'schema':'guard-sglang-config-parser-delegation/1','input_policy':deepcopy(policy),
        'parser_body':deepcopy(data),'same_getter_parser_input_and_return_observed':observed,
        'actual_import_authorization_verified':False,'policy_enforcement_verified':False,'whole_scope_complete':False}


def _config_derived_lineages(summary,call,reference_matches,startup_links,recording_sha256,*,approved_config):
    """Exact getter/copy/object lineage; optional approval filter is explicit.

    None preserves observed non-approved file facts. It does not approve them.
    Public consumers must retain their independent approval qualification.
    """
    derived = []
    derivation = call.get('config_derivation') or {}
    if (call['owned_model_input'] and derivation.get('dependencies_verified') is True
            and derivation.get('deepcopy_calls') == derivation.get('deepcopy_returns') == 1
            and derivation.get('deepcopy_output_reference') is not None
            and derivation['deepcopy_output_reference'] == derivation.get('assigned_hf_config_reference')):
        origins = []
        for origin in summary.get('consumption_calls', []):
            source = origin.get('config_derivation') or {}
            approved = origin.get('file_after')
            if (origin['point'] == 'ModelConfig.__init__' and origin['source_pair_verified']
                    and origin['actual_body_execution_observed'] and origin['file_bytes_consumed_verified']
                    and approved and (approved_config is None or (approved['sha256'] == approved_config['sha256']
                                and approved['identity'][4] == approved_config['bytes']))
                    and source.get('dependencies_verified') is True
                    and source.get('get_config_calls') == source.get('get_config_returns') == 1
                    and source.get('file_parses_in_get_config',0) > 0
                    and source.get('get_config_result_reference') is not None
                    and source['get_config_result_reference'] == derivation.get('deepcopy_input_reference')
                    and (origin['operation'] == call['operation'] or origin['return_seq'] < call['call_seq'])):
                origins.append(origin)
        if len(origins) == 1:
            for worker in reference_matches:
                if (worker.get('hf_config_reference_before') == worker.get('hf_config_reference_after')
                        == derivation['assigned_hf_config_reference'] and worker.get('config_fields_after') is not None):
                    derived.append({'origin_operation':origins[0]['operation'],
                        'origin_file':origins[0]['file_after'], 'destination_operation':call['operation'],
                        'worker_operation':worker['operation'], 'recording_sha256':recording_sha256,
                        'cached_base_reference':derivation['deepcopy_input_reference'],
                        'assigned_hf_config_reference':derivation['assigned_hf_config_reference'],
                        'approved_getter_policy':(origins[0].get('config_derivation') or {}).get('get_config_policy'),
                        'approved_getter_parser_delegation':config_parser_delegation(origins[0]),
                        'worker_config_fields_before':worker['config_fields_before'],
                        'worker_config_fields_after':worker['config_fields_after'],
                        'model_constructor_field_consumption':sglang_reuse_b_model_field_correspondence(
                            summary,worker,derivation['assigned_hf_config_reference']),
                        'model_class_selection':sglang_reuse_b_class_selection_correspondence(
                            summary,worker,derivation['assigned_hf_config_reference']),
                        'startup_load_return_correspondence':[link for link in startup_links
                            if link['worker_reference_operation'] == worker['operation']],
                        'field_enforcement_verified':False,'gpu_completion_verified':False})
    return derived


def sglang_reuse_b_analyze_consumption(capture, target_sha256, *, environment_ref, check_id, reader_capture=None):
    """Exact-source consumer facts; no automatic security or GPU promotion."""
    if type(check_id) is not str:raise ValueError('SGLANG_CONSUMPTION_CHECK_UNSUPPORTED')
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    points = {'SUP-05': {'ModelConfig.__init__'},
        'SUP-09': {'Qwen2_5_VLForConditionalGeneration.forward'},
        'SUP-11': {'ModelConfig.__init__','Qwen2_5_VLForConditionalGeneration.forward'},
        'SUP-13': {'OpenAIServingChat._render_and_encode_chat_template'}}
    if check_id not in points: raise ValueError('SGLANG_CONSUMPTION_CHECK_UNSUPPORTED')
    rows = []
    config_lineages = (sglang_reuse_b_analyze_consumption(capture,target_sha256,environment_ref=environment_ref,
        check_id='SUP-05')['observations'] if check_id=='SUP-09' else [])
    for record in projection['recordings']:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True: continue
        for call in summary.get('consumption_calls', []):
            if (not call['source_pair_verified'] or not call['actual_body_execution_observed']
                    or call['point'] not in points[check_id]): continue
            item = {'context': summary['context'], 'recording_sha256': record['sha256'],
                'point': call['point'], 'operation': call['operation'], 'started_ns': call['started_ns'],
                'finished_ns': call['finished_ns'], 'owner_hmac_sha256': call['owner_hmac_sha256'],
                'source_sha256': call['source_sha256'], 'body_code_sha256': call['body_code_sha256'],
                'actual_source_body_execution_observed': True, 'python_flags': call['python_flags'],
                'gpu_completion_verified': False, 'dynamic_import_enforcement_verified': False}
            if call['point']=='ModelConfig.__init__':item['config_parser_delegation']=config_parser_delegation(call)
            if check_id == 'SUP-05':
                file = call['file_after']
                item.update(config_file_identity=file,
                    approved_config_file_parse_observed=bool(call['file_bytes_consumed_verified'] and file
                        and file['sha256'] == CONFIG['sha256'] and file['identity'][4] == CONFIG['bytes']))
                reference = call.get('config_reference_hmac_sha256')
                reference_matches = [worker for worker in summary.get('worker_config_references', [])
                    if reference is not None
                    and worker['source_pair_verified'] and worker['phase'] == 'RETURN'
                    and worker['config_reference_before'] == worker['config_reference_after'] == reference
                    and call['return_seq'] < worker['call_seq']]
                matches = reference_matches if item['approved_config_file_parse_observed'] else []
                startup_links = []
                for worker in reference_matches:
                    candidates = []
                    for startup in projection.get('startup_role_context_recordings', []):
                        stage = startup['summary']
                        if (stage.get('physical_process_binding_verified') is not True
                                or stage.get('recording_closed') is not True
                                or stage['context'] != summary['context']
                                or 'sealed_cutoff_unverified' in stage.get('gaps', [])):
                            continue
                        for loaded in stage['calls']:
                            if (loaded['point'] == 'ModelRunner.load_model' and loaded['source_pair_verified']
                                    and loaded['phase'] == 'RETURN' and loaded['tp_rank'] == loaded['pp_rank'] == 0
                                    and loaded['process_operation'] is not None
                                    and loaded['state_after']['model_present'] is True
                                    and (loaded['started_ns'] <= worker['started_ns'] <= worker['finished_ns'] <= loaded['finished_ns']
                                        or worker['started_ns'] <= loaded['started_ns'] <= loaded['finished_ns'] <= worker['finished_ns'])):
                                candidates.append({'startup_recording_sha256':startup['sha256'],
                                    'startup_operation':loaded['operation'], 'worker_reference_operation':worker['operation'],
                                    'process_operation':loaded['process_operation']})
                    # Nesting is necessary; overlapping or ambiguous intervals do
                    # not establish that these independent wrappers saw one call.
                    if len(candidates) == 1: startup_links.extend(candidates)
                startup_links = [link for link in startup_links if sum(
                    other['startup_recording_sha256'] == link['startup_recording_sha256']
                    and other['startup_operation'] == link['startup_operation'] for other in startup_links) == 1]
                derived = _config_derived_lineages(summary,call,reference_matches,startup_links,record['sha256'],
                    approved_config=CONFIG)
                item.update(config_reference_hmac_sha256=reference,
                    approved_config_derived_worker_reference_observed=bool(derived),
                    approved_config_derived_startup_worker_correspondence_observed=any(
                        bool(d['startup_load_return_correspondence']) for d in derived),
                    derived_worker_lineage=derived,
                    approved_config_model_fields_observed=any(d['model_constructor_field_consumption'] for d in derived),
                    approved_config_class_selection_observed=any(d['model_class_selection'] for d in derived),
                    observed_derived_worker_fields_available=any(any(v is not None for v in d['worker_config_fields_after'].values()) for d in derived),
                    worker_load_wrapper_same_object_reference_observed=bool(reference_matches),
                    worker_load_wrapper_same_object_operations=[w['operation'] for w in reference_matches],
                    same_object_startup_load_return_correspondence_observed=bool(startup_links),
                    same_object_startup_load_return_correspondence=startup_links,
                    worker_load_wrapper_reference_observed=bool(matches),
                    worker_load_wrapper_references=[{'operation':w['operation'],
                        'owner_hmac_sha256':w['owner_hmac_sha256'], 'started_ns':w['started_ns'],
                        'finished_ns':w['finished_ns'], 'source_sha256':w['source_sha256'],
                        'body_code_sha256':w['body_code_sha256']} for w in matches],
                    source_bound_startup_load_return_correspondence_observed=bool(startup_links and matches),
                    startup_load_return_correspondence=startup_links if matches else [],
                    actual_worker_body_execution_verified=False, effective_config_consumption_verified=False)
            if check_id == 'SUP-13':
                item.update(selected_template_sha256=call['selected_template_sha256'],
                    actual_renderer_dispatch_return_observed=bool(call['renderer_calls'] > 0 and call['renderer_returns'] > 0),
                    renderer_body_code_sha256=call['renderer_body_code_sha256'],
                    renderer_dependency_source_verified=False, template_rendering_verified=False)
            if check_id == 'SUP-09':
                expected_class={'module_sha256':sha256_hex(b'sglang.srt.models.qwen2_5_vl'),
                    'qualname_sha256':sha256_hex(b'Qwen2_5_VLForConditionalGeneration')}
                receiver=call.get('receiver_reference')
                policy=(call.get('config_derivation') or {}).get('get_config_policy')
                loaded=[w for w in summary.get('worker_config_references',[])
                    if receiver is not None and call.get('receiver_class')==expected_class
                    and w['source_pair_verified'] and w['phase']=='RETURN' and w['return_seq']<call['call_seq']
                    and w.get('model_reference_after')==receiver and w.get('model_class_after')==expected_class]
                item.update(receiver_reference=receiver,receiver_class=call.get('receiver_class'),
                    receiver_class_matches_fixed_source=call.get('receiver_class')==expected_class,
                    configured_trust_remote_code=(policy.get('trust_remote_code')
                        if type(policy) is dict and type(policy.get('trust_remote_code')) is bool else None),
                    config_file_identity=call.get('file_after'),
                    config_file_bytes_consumed_verified=call.get('file_bytes_consumed_verified') is True,
                    loaded_model_forward_receiver_correspondence_observed=bool(loaded),
                    loaded_model_operations=[w['operation'] for w in loaded],
                    class_selection_policy_enforcement_verified=False)
                config_used=[lineage for r in config_lineages if r['recording_sha256']==record['sha256']
                    for lineage in r.get('derived_worker_lineage',[])
                    if any(w['operation']==lineage['worker_operation'] for w in loaded)]
                item.update(approved_config_to_loaded_forward_object_correspondence_observed=bool(config_used),
                    approved_configuration_lineage=config_used,
                    approved_class_selection_for_loaded_forward_observed=any(d['model_class_selection'] for d in config_used),
                    approved_config_model_fields_for_loaded_forward_observed=any(d['model_constructor_field_consumption'] for d in config_used))
            rows.append(item)
    correspondence = {}
    if check_id=='SUP-05':
        # Each flag below comes from a complete verified row, never a join
        # between an approved parse in one process and a worker in another.
        correspondence = {
            'direct_worker_reference_observed':any(r['worker_load_wrapper_reference_observed'] for r in rows),
            'derived_worker_reference_observed':any(r['approved_config_derived_worker_reference_observed'] for r in rows),
            'direct_startup_load_return_observed':any(r['source_bound_startup_load_return_correspondence_observed'] for r in rows),
            'derived_startup_load_return_observed':any(r['approved_config_derived_startup_worker_correspondence_observed'] for r in rows),
            'approved_config_model_fields_observed':any(r['approved_config_model_fields_observed'] for r in rows),
            'approved_config_class_selection_observed':any(r['approved_config_class_selection_observed'] for r in rows),
            'observed_model_field_names':sorted({name for r in rows for d in r['derived_worker_lineage']
                for fact in d['model_constructor_field_consumption'] for name in fact['observed_applied_fields']}),
            'field_enforcement_verified':False,'gpu_completion_verified':False,'whole_scope_complete':False}
        correspondence['worker_reference_observed'] = (correspondence['direct_worker_reference_observed']
            or correspondence['derived_worker_reference_observed'])
        correspondence['startup_load_return_observed'] = (correspondence['direct_startup_load_return_observed']
            or correspondence['derived_startup_load_return_observed'])
    elif check_id=='SUP-09':
        correspondence = {
            'normal_forward_call_count':sum(r['point']=='Qwen2_5_VLForConditionalGeneration.forward' for r in rows),
            'loaded_model_forward_call_count':sum(r['loaded_model_forward_receiver_correspondence_observed'] for r in rows),
            'approved_config_to_loaded_forward_call_count':sum(r['approved_config_to_loaded_forward_object_correspondence_observed'] for r in rows),
            'approved_config_fields_to_loaded_forward_call_count':sum(r['approved_config_model_fields_for_loaded_forward_observed'] for r in rows),
            'approved_class_selection_to_loaded_forward_call_count':sum(r['approved_class_selection_for_loaded_forward_observed'] for r in rows),
            'approved_config_fields_to_loaded_forward_counts':{name:sum(any(name in fact['observed_applied_fields']
                for d in r['approved_configuration_lineage'] for fact in d['model_constructor_field_consumption']) for r in rows)
                for name in ('vocab_size','hidden_size')},
            'class_selection_policy_enforcement_verified':False,'gpu_completion_verified':False,'whole_scope_complete':False}
    gaps=set(projection.get('gaps',[])) | {g for r in projection['recordings'] for g in r['summary'].get('gaps',[])}
    if not rows:gaps.add('source_bound_consumer_body_unobserved')
    if check_id=='SUP-05' and not any(row['approved_config_file_parse_observed'] for row in rows):
        gaps.add('approved_config_file_parse_unobserved')
    if check_id=='SUP-05':
        gaps.add('effective_worker_config_consumption_unverified')
        gaps.add('worker_config_reference_body_correspondence_unverified')
        if not correspondence['approved_config_model_fields_observed']:
            gaps.add('approved_config_model_field_application_unobserved')
        if not correspondence['worker_reference_observed']:
            gaps.add('approved_config_worker_load_reference_unobserved')
        if not correspondence['startup_load_return_observed']:
            gaps.add('approved_config_startup_load_return_correspondence_unobserved')
        if (any(row['approved_config_file_parse_observed'] for row in rows)
                and any(row['worker_load_wrapper_same_object_reference_observed'] for row in rows)
                and not any(row['worker_load_wrapper_reference_observed'] or row['approved_config_derived_worker_reference_observed'] for row in rows)):
            gaps.add('approved_parse_to_worker_config_derivation_unobserved')
        if any(row['approved_config_derived_worker_reference_observed'] for row in rows):
            # This new observation does not remove legacy scope/policy gaps.
            gaps.add('derived_config_field_enforcement_and_native_qualification_unverified')
        else:gaps.add('source_qualified_config_derivation_unobserved')
    if check_id=='SUP-13':
        gaps.add('renderer_dependency_source_unverified')
        if not any(row['actual_renderer_dispatch_return_observed'] for row in rows):
            gaps.add('actual_renderer_dispatch_return_unobserved')
    if check_id=='SUP-09':
        if not any(r['loaded_model_forward_receiver_correspondence_observed'] for r in rows):
            gaps.add('loaded_model_forward_receiver_correspondence_unobserved')
        if not correspondence['approved_config_fields_to_loaded_forward_call_count']:
            gaps.add('approved_config_model_fields_to_forward_unobserved')
        if not correspondence['approved_class_selection_to_loaded_forward_call_count']:
            gaps.add('approved_model_class_selection_callsite_unobserved')
        gaps.add('class_selection_import_policy_and_native_qualification_unverified')
    return {'schema': 'guard-sglang-source-consumption-correspondence/1','check_id': check_id,
        'source_binding': {'environment_ref': deepcopy(capture['environment_ref']),
            'target_sha256': capture['target_sha256'], 'binding_sha256': capture['binding_sha256'],
            'data_origin': capture['data_origin']},
        'observations': rows, 'source_body_observed': bool(rows),
        **({'normal_correspondence':correspondence} if correspondence else {}),
        **({'refusal_projection':sglang_reuse_b_refusal_projection(
            capture,target_sha256,environment_ref=environment_ref)} if check_id=='SUP-09' else {}),
        **({'profile_parent_correspondence':sglang_reuse_b_profile_parent_correspondence(
            capture,reader_capture,target_sha256,environment_ref=environment_ref)} if reader_capture is not None else {}),
        'gaps': sorted(gaps),
        'process_coverage': projection.get('process_coverage', []),
        'native_producer_registered': False, 'whole_scope_complete': False}

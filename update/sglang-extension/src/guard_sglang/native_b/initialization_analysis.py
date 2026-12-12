"""Passive startup facts; source identity is separate from physical binding."""

def sglang_reuse_b_stage_resources(call):
    before,after = call.get('host_resources_before'),call.get('host_resources_after')
    def delta(key):
        a,b = (before or {}).get(key),(after or {}).get(key)
        return b-a if type(a) is int and type(b) is int and b>=a else None
    return {'before':before,'after':after,'user_cpu_delta_ns':delta('process_user_cpu_ns'),
        'system_cpu_delta_ns':delta('process_system_cpu_ns'),'peak_scope':'process_lifetime',
        'stage_peak_resources_verified':False,'gpu_memory_verified':False,'cleanup_verified':False}


def sglang_reuse_b_memory_query_inventory(record, operation):
    """Source-bound helper samples, distinct from allocation/peak/completion."""
    summary=record['summary']; observed=summary.get('memory_query_observations')
    if observed is None:return None
    bound=summary.get('physical_process_binding_verified') is True
    calls=[row for row in observed['calls'] if row['load_operation']==operation]
    counters=[row for row in observed['summaries'] if row['load_operation']==operation]
    returns=[row for row in calls if bound and row['source_pair_verified'] and row['phase']=='RETURN' and row['value'] is not None]
    gaps=list(observed['gaps'])
    if not bound:gaps.append('initialization_memory_physical_process_unverified')
    if len(counters)!=1:gaps.append('initialization_memory_load_summary_unobserved')
    if not returns:gaps.append('initialization_memory_helper_return_unobserved')
    # Unknown metadata can compare equal. Distributed returns are minima over
    # an unobserved cpu_group, not samples of this worker's selected device.
    comparison_missing=[]
    if len(returns)<2:comparison_missing.append('memory_comparison_returns_insufficient')
    if any(type(row['device']) is not str or type(row['gpu_id']) is not int
            or row['gpu_id']<0 or type(row['empty_cache_requested']) is not bool
            or type(row['distributed']) is not bool for row in returns):
        comparison_missing.append('memory_comparison_query_scope_unobserved')
    if any(row['distributed'] is True for row in returns):
        comparison_missing.append('memory_comparison_distributed_group_unobserved')
    if returns and any(returns[0][k]!=row[k] for row in returns
            for k in ('device','gpu_id','distributed','empty_cache_requested')):
        comparison_missing.append('memory_comparison_query_scope_changed')
    comparable=not comparison_missing
    return {'recording_sha256':record['sha256'],'process_context':summary['context'],'load_operation':operation,
        'setup':observed['setup'],'queries':calls,'counter':counters[0] if len(counters)==1 else None,
        'source_bound_helper_returns':len(returns),'gaps':sorted(set(gaps)),
        'available_memory_sample_delta_gib':returns[0]['value']-returns[-1]['value'] if comparable else None,
        'sample_comparison_scope':'first_and_last_observed_source_bound_helper_returns',
        'sample_comparison_missing':comparison_missing,
        'sample_query_arguments_comparable':comparable,
        'physical_device_identity_verified':False,
        'delta_is_owned_allocation':False,'stage_peak_verified':False,
        'gpu_completion_verified':False,'budget_enforcement_verified':False,'cleanup_verified':False}


def sglang_reuse_b_startup_failure_inventory(recordings):
    """Same exception object observed in nested source-bound stage exits.

    Object identity is process-local and is joined only along enclosing call
    parents. Reusing an exception in a later independent call creates another
    chain. Caught-and-reused objects cannot establish unbroken propagation.
    This does not prove an engine log cause or process termination.
    """
    output=[]
    for record in recordings:
        summary=record['summary'];by_operation={c['operation']:c for c in summary['calls']}
        bound=summary.get('physical_process_binding_verified') is True
        integrity=(bound and summary.get('recording_closed') is True
            and not summary.get('source_modules_rejected')
            and not any(v is False for v in summary.get('observer_installations',{}).values())
            and not set(summary.get('gaps',[]))-{'initialization_call_raised'})
        groups={}
        for call in summary['calls']:
            if call['phase']!='RAISE':continue
            digest=call.get('exception_object_hmac_sha256');root=call;seen=set()
            if digest:
                while root.get('parent_operation') is not None:
                    parent=by_operation.get(root['parent_operation'])
                    if (parent is None or parent['operation'] in seen or parent['phase']!='RAISE'
                            or parent.get('exception_object_hmac_sha256')!=digest
                            or parent.get('process_operation')!=call.get('process_operation')
                            or not parent['started_ns']<=root['started_ns']<=root['finished_ns']<=parent['finished_ns']):break
                    seen.add(parent['operation']);root=parent
            groups.setdefault(root['operation'],[]).append(call)
        for root_operation,calls in groups.items():
            qualified=integrity and all(c.get('source_pair_verified') is True for c in calls)
            digest=calls[0].get('exception_object_hmac_sha256')
            stages=[]
            for call in calls:
                stage={k:call[k] for k in ('point','operation','parent_operation','process_operation',
                    'tp_rank','pp_rank','started_ns','finished_ns','call_seq','return_seq')}
                # Reuse the exact CALL/RAISE samples. Do not query resources
                # again after failure or sum nested intervals as disjoint work.
                resources=sglang_reuse_b_stage_resources(call) if qualified else None
                missing=[phase+'.'+key for phase in ('before','after')
                    for key in ('rss_bytes','process_peak_rss_bytes','process_user_cpu_ns','process_system_cpu_ns')
                    if resources is not None and (resources[phase] or {}).get(key) is None]
                stage.update(phase='RAISE',stage_completed_normally=False,
                    elapsed_ns=call['finished_ns']-call['started_ns'] if qualified else None,
                    host_resources=resources,resource_interval_source_qualified=bool(qualified),
                    resource_samples_missing=missing if qualified else ['source_or_physical_recording_unqualified'],
                    intervals_can_overlap=True,stage_budget_enforcement_verified=False,
                    actual_gpu_completion_verified=False,resource_reclamation_verified=False)
                if (qualified and call['point']=='ModelRunner.load_model'
                        and 'memory_query_observations' in summary):
                    stage['original_memory_queries']=sglang_reuse_b_memory_query_inventory(record,call['operation'])
                stages.append(stage)
            output.append({'context':summary['context'],'recording_sha256':record['sha256'],
                'root_operation':root_operation,'exception_object_hmac_sha256':digest,
                'nested_same_exception_object_observed':bool(qualified and digest and len(calls)>1),
                'unbroken_exception_propagation_verified':False,
                'source_bound_stage_raise_observed':bool(qualified),
                'stages':stages,
                'original_recording_gaps':summary.get('gaps',[]),
                'engine_log_same_cause_verified':False,'process_termination_verified':False,
                'readiness_state_is_failure_evidence':False,'whole_scope_complete':False})
    return {'schema':'guard-sglang-startup-failure-inventory/1','observations':output,
        'engine_log_same_cause_verified':False,'process_termination_verified':False,'whole_scope_complete':False}


def sglang_reuse_b_process_coverage(recordings, role_recordings=()):
    """Describe coverage without exempting an unexplained empty process.

    Only source-bound calls or the native scheduler process entry establish a
    role. Importing a module, a PID number or absence of calls does not.
    """
    roles = {}
    for record in role_recordings:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        identity = tuple(sorted(summary['context'].items()))
        evidence = roles.setdefault(identity, [])
        for call in summary['calls']:
            if call.get('source_pair_verified') is not True or call['phase'] != 'RETURN':
                continue
            role = ('parent_ready_wait' if call['point'] == 'engine._wait_for_scheduler_ready' else
                    'tokenizer_readiness' if call['point'] == 'TokenizerManager.is_ready' else
                    'scheduler_worker' if call['point'].startswith('Scheduler.') and call.get('process_operation') is not None
                    else None)
            if role:
                evidence.append({'role': role, 'recording_sha256': record['sha256'],
                    'point': call['point'], 'operation': call['operation']})
    output = []
    for record in recordings:
        summary = record['summary']
        bound = summary.get('physical_process_binding_verified') is True
        installations = summary.get('observer_installations', {})
        rejected = summary.get('source_modules_rejected', [])
        calls = [*summary['calls'], *summary.get('consumption_calls', []), *summary.get('reader_scopes', [])]
        role_evidence = roles.get(tuple(sorted(summary['context'].items())), []) if bound else []
        status = ('physical_process_unverified' if not bound else
                  'observer_installation_failed' if any(value is False for value in installations.values()) else
                  'source_or_code_rejected' if rejected else
                  'calls_observed' if calls else
                  'other_source_bound_role_observed_without_calls' if role_evidence else
                  'source_bound_without_calls_role_unverified' if summary.get('source_modules_observed') else
                  'no_source_binding_or_role_observed')
        output.append({'context': summary['context'], 'recording_sha256': record['sha256'],
            'coverage_status': status, 'physical_process_binding_verified': bound,
            'call_pair_count': len(calls), 'source_modules_observed': summary.get('source_modules_observed', []),
            'observer_installations': installations, 'source_modules_rejected': rejected,
            'role_evidence': role_evidence, 'original_gaps': summary['gaps'],
            'may_exclude_from_required_scope': False, 'whole_scope_complete': False})
    return output


def sglang_reuse_b_stage_inventory(recordings):
    """Retain observed startup chains independently of a missing delay trial.

    Roles describe observed calls, never an inferred purpose of an empty PID.
    No interval is a GPU synchronization or an admission enforcement proof.
    """
    processes, chains = [], []
    for record in recordings:
        summary = record['summary']
        context = summary['context']
        bound = summary.get('physical_process_binding_verified') is True
        calls = [c for c in summary['calls'] if bound and c.get('source_pair_verified') is True
                 and c['phase'] == 'RETURN']
        roles = []
        if any(c['point'] == 'engine._wait_for_scheduler_ready' for c in calls):
            roles.append('parent_ready_wait_observed')
        if any(c['point'] == 'TokenizerManager.is_ready' for c in calls):
            roles.append('tokenizer_readiness_observed')
        if any(c['point'].startswith('Scheduler.') and c['process_operation'] is not None for c in calls):
            roles.append('scheduler_worker_observed')
        processes.append({'context': context, 'recording_sha256': record['sha256'],
            'physical_process_binding_verified': bound, 'observed_roles': roles,
            'completed_source_bound_calls': len(calls),
            'source_modules_observed': summary.get('source_modules_observed', []),
            'observer_installations': summary.get('observer_installations', {}),
            'source_modules_rejected': summary.get('source_modules_rejected', []),
            'live_input_metadata': summary.get('live_input_metadata', []),
            'gaps': summary['gaps']})
        def one(point):
            selected = [c for c in calls if c['point'] == point and c['tp_rank'] == 0 and c['pp_rank'] == 0]
            return selected[0] if len(selected) == 1 else None
        model = one('ModelRunner.load_model')
        tp = one('Scheduler.init_tp_model_worker')
        worker = one('Scheduler.init_model_worker')
        ready = one('Scheduler.get_init_info')
        if not (model and tp and worker and ready):
            continue
        if (model['process_operation'] is None
                or len({c['process_operation'] for c in (model, tp, worker, ready)}) != 1
                or model['parent_operation'] != tp['operation'] or tp['parent_operation'] != worker['operation']
                or not tp['owner_hmac_sha256'] or len({c['owner_hmac_sha256'] for c in (tp, worker, ready)}) != 1
                or not worker['started_ns'] <= tp['started_ns'] <= model['started_ns'] <= model['finished_ns']
                    <= tp['finished_ns'] <= worker['finished_ns'] <= ready['started_ns'] <= ready['finished_ns']
                or model['state_after']['model_present'] is not True
                or model['state_after']['startup_weight_load_pending'] is not False
                or tp['state_after']['tp_worker_present'] is not True
                or worker['state_after']['model_worker_present'] is not True
                or ready['state_after']['scheduler_declares_ready'] is not True):
            continue
        chains.append({'context': context, 'recording_sha256': record['sha256'],
            'process_operation': model['process_operation'],
            'operations': {c['point']: c['operation'] for c in (model, tp, worker, ready)},
            'load_elapsed_ns': model['finished_ns'] - model['started_ns'],
            'worker_elapsed_ns': worker['finished_ns'] - worker['started_ns'],
            'model_return_ns': model['finished_ns'], 'scheduler_ready_return_ns': ready['finished_ns'],
            'clock_scope': 'same_process_monotonic_call_return_interval',
            'gpu_completion_verified': False, 'service_admission_verified': False})
    intervals = [{'context': r['summary']['context'], 'recording_sha256': r['sha256'],
        'point': c['point'], 'operation': c['operation'], 'parent_operation': c['parent_operation'],
        'elapsed_ns': c['finished_ns'] - c['started_ns'], 'started_ns': c['started_ns'],
        'finished_ns': c['finished_ns'], 'intervals_can_overlap': True,
        'host_resources':sglang_reuse_b_stage_resources(c),
        **({'original_memory_queries':sglang_reuse_b_memory_query_inventory(r,c['operation'])}
            if c['point']=='ModelRunner.load_model' and 'memory_query_observations' in r['summary'] else {}),
        'gpu_completion_verified': False, 'stage_peak_resources_verified': False}
        for r in recordings if r['summary'].get('physical_process_binding_verified') is True
        for c in r['summary']['calls'] if c.get('source_pair_verified') is True and c['phase'] == 'RETURN']
    return {'processes': processes, 'worker_chains': chains,
            'startup_failure_inventory':sglang_reuse_b_startup_failure_inventory(recordings),
            'process_coverage': sglang_reuse_b_process_coverage(recordings, recordings),
            'source_bound_stage_intervals': intervals,
            'gpu_completion_verified': False, 'whole_scope_complete': False}

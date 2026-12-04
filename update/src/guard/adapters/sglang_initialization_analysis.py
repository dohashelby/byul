"""Compare physical process clocks without promoting declarations to GPU readiness."""
from .candidate_recording_files import _context
from .sglang_combined_preparation import validate_session

CLOCK_KEYS = ('boot_sha256', 'time_namespace', 'time_offsets_sha256')
UNQUALIFIED = {'native_producer_unregistered', 'external_service_gateway_gate_unverified',
    'ipc_ready_payload_lineage_unverified', 'native_function_return_does_not_prove_gpu_preparation',
    'preparation_policy_deadline_and_required_readiness_unverified', 'request_nonoccurrence_not_proven',
    'native_readiness_http_call_identity_unverified'}


def same_clock(left, right):
    return _context(left) and _context(right) and all(left[k] == right[k] for k in CLOCK_KEYS)


def sglang_reuse_b_stage_resources(call):
    before,after = call.get('host_resources_before'),call.get('host_resources_after')
    def delta(key):
        a,b = (before or {}).get(key),(after or {}).get(key)
        return b-a if type(a) is int and type(b) is int and b>=a else None
    return {'before':before,'after':after,'user_cpu_delta_ns':delta('process_user_cpu_ns'),
        'system_cpu_delta_ns':delta('process_system_cpu_ns'),'peak_scope':'process_lifetime',
        'stage_peak_resources_verified':False,'gpu_memory_verified':False,'cleanup_verified':False}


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
        'gpu_completion_verified': False, 'stage_peak_resources_verified': False}
        for r in recordings if r['summary'].get('physical_process_binding_verified') is True
        for c in r['summary']['calls'] if c.get('source_pair_verified') is True and c['phase'] == 'RETURN']
    return {'processes': processes, 'worker_chains': chains,
            'process_coverage': sglang_reuse_b_process_coverage(recordings, recordings),
            'source_bound_stage_intervals': intervals,
            'gpu_completion_verified': False, 'whole_scope_complete': False}


def sglang_reuse_b_normal_records(prepared, campaign, policy, environment_ref):
    """Shared passive collection binding; no delay or missing-phase synthesis."""
    validate_session(prepared)
    records, bindings, gaps = {}, set(), set(campaign.get('gaps', []))
    for component in ('stages', 'admission'):
        captured = campaign.get('captures', {}).get(component) or {}
        projection = captured.get('projection', {})
        selected = prepared['initialization'] if component == 'stages' else prepared['initialization']['admission']
        valid = (captured.get('schema') == 'guard-bound-candidate-initialization-collection/1'
            and captured.get('environment_ref') == environment_ref
            and captured.get('target_sha256') == policy['init_target_sha256']
            and captured.get('container_identity_stable') is True
            and projection.get('component') == component and projection.get('session') == selected['session']
            and projection.get('sealed_observer_files_collected') is True
            and projection.get('all_current_process_contexts_verified') is True)
        records[component] = []
        if not valid:
            gaps.add('normal_readiness_'+component+'_bound_collection_unverified')
            continue
        bindings.add(captured['binding_sha256'])
        for record in projection['recordings']:
            summary = record['summary']
            gaps.update(summary['gaps'])
            if (summary.get('physical_process_binding_verified') is True and summary.get('recording_closed') is True
                    and 'sealed_cutoff_unverified' not in summary['gaps']):
                records[component].append(record)
    if (len(bindings) != 1 or campaign.get('target_sha256') != policy['init_target_sha256']
            or set(campaign.get('gaps', [])) - {'native_producer_unregistered',
                'startup_policy_and_native_trial_correspondence_unverified'}):
        gaps.add('normal_readiness_component_binding_unverified')
        records = {'stages': [], 'admission': []}
    return records,gaps


def sglang_reuse_b_normal_readiness(prepared, campaign, policy, environment_ref):
    """Retain normal success chronology without requiring or issuing a delay.

    HTTP metadata is from the existing bound probe, not a Gateway route proof.
    UTC receipt times and process monotonic clocks remain separate domains.
    """
    from datetime import datetime
    records,gaps=sglang_reuse_b_normal_records(prepared,campaign,policy,environment_ref)
    inventory = sglang_reuse_b_stage_inventory(records['stages'])
    calls = [{**c, 'context':r['summary']['context'], 'recording_sha256':r['sha256']}
        for r in records['stages'] for c in r['summary']['calls']
        if c['source_pair_verified'] and c['phase'] == 'RETURN']
    assignments = [{**a, 'context':r['summary']['context'], 'recording_sha256':r['sha256']}
        for r in records['admission'] for a in r['summary']['assignments']]
    observations = []
    after_trials = [t for t in campaign.get('trials', []) if t.get('phase') == 'after']
    if len(after_trials) > 1:
        gaps.add('normal_readiness_after_trial_ambiguous')
    for index, trial in enumerate(campaign.get('trials', [])):
        if trial.get('phase') != 'after' or len(after_trials) != 1: continue
        if trial.get('binding_verified_before_after') is not True:
            gaps.add('normal_readiness_http_binding_unverified'); continue
        http = trial.get('http', [])
        ready_http = [h for h in http if h['kind'] == 'ready' and h['outcome'] == 200 and h['capture_complete'] is True]
        generation = [h for h in http if h['kind'] == 'generate' and h['outcome'] == 200
            and h['capture_complete'] is True and h['normal_shape_verified'] is True and h['response_id_matches_body'] is True]
        if len(ready_http) != 1 or len(generation) != 1:
            gaps.add('normal_readiness_successful_http_pair_unobserved'); continue
        rh, gen = ready_http[0], generation[0]
        if not trial['started_ns'] <= rh['started_ns'] <= rh['finished_ns'] <= gen['started_ns'] <= gen['finished_ns'] <= trial['finished_ns']:
            gaps.add('normal_readiness_http_order_unverified'); continue
        assigned = [a for a in assignments if a['asgi_request_hmac_sha256'] == trial['request_header_hmac_sha256']
            and a['native_request_hmac_sha256'] == trial['native_request_hmac_sha256']
            and same_clock(a['context'], trial.get('probe_context'))
            and gen['started_ns'] <= a['started_ns'] <= a['finished_ns'] <= gen['finished_ns']]
        if len(assigned) != 1:
            gaps.add('normal_readiness_generation_assignment_unverified'); continue
        assignment = assigned[0]
        readiness = [c for c in calls if c['point'] == 'TokenizerManager.is_ready'
            and c['state_after']['readiness_result'] is True and c['context'] == assignment['context']
            and rh['started_ns'] <= c['started_ns'] <= c['finished_ns'] <= rh['finished_ns']]
        if len(readiness) != 1:
            gaps.add('normal_readiness_native_ready_interval_unverified'); continue
        native = readiness[0]
        chains = []
        for chain in inventory['worker_chains']:
            waits = [c for c in calls if c['point'] == 'engine._wait_for_scheduler_ready'
                and c['state_after']['scheduler_ready_count'] == 1
                and same_clock(c['context'], chain['context']) and same_clock(c['context'], native['context'])
                and same_clock(c['context'], trial.get('probe_context'))
                and chain['scheduler_ready_return_ns'] <= c['finished_ns'] <= rh['started_ns']]
            if len(waits) == 1: chains.append((chain, waits[0]))
        if len(chains) != 1:
            gaps.add('normal_readiness_worker_parent_chain_unverified'); continue
        chain, wait = chains[0]
        utc = None
        try:
            start, end, lo, hi = (datetime.fromisoformat(trial['started_at']), datetime.fromisoformat(trial['finished_at']),
                datetime.fromisoformat(policy['init_validity_start']), datetime.fromisoformat(policy['init_validity_end']))
            if all(t.utcoffset() is not None for t in (start,end,lo,hi)) and lo <= start <= end <= hi:
                utc = {'started_at':trial['started_at'], 'finished_at':trial['finished_at']}
        except (KeyError, TypeError, ValueError):
            pass
        if utc is None: gaps.add('normal_readiness_utc_policy_receipt_unverified')
        distinct = any(trial['probe_context'][k] != native['context'][k]
            for k in ('pid','start_ticks','pid_namespace'))
        if not distinct: gaps.add('normal_readiness_distinct_probe_process_unverified')
        observations.append({'trial_index':index, 'phase':'after', 'worker_chain':chain,
            'parent_wait':{k:wait[k] for k in ('context','recording_sha256','operation','finished_ns')},
            'native_ready':{k:native[k] for k in ('context','recording_sha256','operation','started_ns','finished_ns')},
            'generation_assignment':{k:assignment[k] for k in ('context','recording_sha256','call_seq','return_seq','started_ns','finished_ns')},
            'http_ready':{k:rh[k] for k in ('kind','outcome','capture_complete','started_ns','finished_ns')},
            'http_generation':{k:gen[k] for k in ('kind','outcome','capture_complete','started_ns','finished_ns',
                'normal_shape_verified','response_id_matches_body')}, 'probe_context':trial['probe_context'],
            'probe_is_distinct_process':distinct, 'utc_policy_receipt':utc,
            'clock_scope':'verified_same_boot_time_namespace_and_offsets_monotonic_intervals',
            'scheduler_ready_to_native_ready_ns':native['started_ns']-chain['scheduler_ready_return_ns'],
            'native_ready_to_assignment_ns':assignment['started_ns']-native['finished_ns'],
            'observer_present_at_observed_worker_load':True,
            'pre_engine_installation_independently_verified':False,
            'readiness_http_call_identity_verified':False,
            'utc_to_monotonic_mapping_verified':False, 'gateway_route_verified':False,
            'gpu_preparation_or_termination_verified':False, 'whole_scope_complete':False})
    if not observations: gaps.add('normal_readiness_success_chronology_unobserved')
    gaps |= {'pre_engine_installation_independent_witness_unverified', 'external_service_gateway_gate_unverified',
        'normal_readiness_utc_to_monotonic_mapping_unverified', 'native_producer_unregistered',
        'native_readiness_http_call_identity_unverified',
        'native_function_return_does_not_prove_gpu_preparation'}
    return {'schema':'guard-sglang-normal-readiness-chronology/1', 'observations':observations,
        'normal_success_chronology_observed':bool(observations), 'controlled_delay_required':False,
        'gaps':sorted(gaps), 'producer_authenticated':False, 'actual_service_admission_verified':False,
        'gpu_preparation_or_termination_verified':False, 'whole_check_complete':False}


def sglang_reuse_b_normal_startup_phases(prepared,campaign,policy,environment_ref):
    """Observe normal requests against natural startup intervals, without a hold.

    A response outcome is not a proof of request nonoccurrence or Gateway/rank
    admission enforcement. No control/traffic is issued by this analyzer.
    """
    from datetime import datetime
    if (policy.get('init_phase')!='normal' or policy.get('init_expected_ranks')!=['0']
            or type(policy.get('init_failure_rank')) is not int or policy['init_failure_rank']!=0):
        raise ValueError('SGLANG_NORMAL_STARTUP_POLICY_SCOPE_UNVERIFIED')
    records,gaps=sglang_reuse_b_normal_records(prepared,campaign,policy,environment_ref)
    normal=sglang_reuse_b_normal_readiness(prepared,campaign,policy,environment_ref)
    clean=[r for r in records['stages'] if not r['summary'].get('gaps')
        and not r['summary'].get('source_modules_rejected')
        and not any(v is False for v in r['summary'].get('observer_installations',{}).values())]
    inventory=sglang_reuse_b_stage_inventory(clean);chains=inventory['worker_chains'];rows=[]
    if len(chains)!=1:gaps.add('normal_startup_unique_rank0_worker_chain_unverified')
    else:
        chain=chains[0]
        starts=[c['started_ns'] for r in clean if r['summary']['context']==chain['context']
            for c in r['summary']['calls'] if c['source_pair_verified'] and c['phase']=='RETURN'
            and c['point']=='Scheduler.init_model_worker' and c['operation']==chain['operations'][c['point']]]
        assignments=[{**a,'context':r['summary']['context'],'recording_sha256':r['sha256']}
            for r in records['admission'] if not r['summary'].get('gaps')
            and not r['summary'].get('source_modules_rejected')
            for a in r['summary']['assignments']]
        if len(starts)!=1:gaps.add('normal_startup_worker_start_unverified')
        else:
            for phase in ('before','during'):
                trials=[t for t in campaign.get('trials',[]) if t.get('phase')==phase]
                if len(trials)!=1:
                    gaps.add('normal_startup_'+phase+'_trial_unobserved_or_ambiguous');continue
                trial=trials[0];probe=trial.get('probe_context')
                if (trial.get('binding_verified_before_after') is not True or not same_clock(probe,chain['context'])
                        or not any(probe[k]!=chain['context'][k] for k in ('pid','start_ticks','pid_namespace'))
                        or any(type(trial.get(k)) is not int or trial[k]<0 for k in ('started_ns','finished_ns'))
                        or trial['started_ns']>trial['finished_ns']):
                    gaps.add('normal_startup_'+phase+'_trial_binding_or_clock_unverified');continue
                start,end=trial['started_ns'],trial['finished_ns']
                if not (end<=starts[0] if phase=='before' else starts[0]<=start<=end<=chain['scheduler_ready_return_ns']):
                    gaps.add('normal_startup_'+phase+'_natural_interval_unverified');continue
                try:
                    utc=[datetime.fromisoformat(trial[k]) for k in ('started_at','finished_at')]
                    validity=[datetime.fromisoformat(policy[k]) for k in ('init_validity_start','init_validity_end')]
                    if not all(t.utcoffset() is not None for t in [*utc,*validity]) or not validity[0]<=utc[0]<=utc[1]<=validity[1]:raise ValueError
                except (KeyError,TypeError,ValueError):
                    gaps.add('normal_startup_'+phase+'_policy_window_unverified');continue
                http=trial.get('http',[])
                if (type(http) is not list or len(http)!=3 or {h.get('kind') for h in http}!={'health','ready','generate'}
                        or any(type(h.get(k)) is not int or h[k]<start or h[k]>end for h in http for k in ('started_ns','finished_ns'))
                        or any(h['started_ns']>h['finished_ns'] for h in http)):
                    gaps.add('normal_startup_'+phase+'_http_intervals_unverified');continue
                gen=next(h for h in http if h['kind']=='generate')
                matching=[a for a in assignments if a['asgi_request_hmac_sha256']==trial['request_header_hmac_sha256']
                    and a['native_request_hmac_sha256']==trial['native_request_hmac_sha256']
                    and same_clock(a['context'],probe) and a['context']['pid_namespace']==chain['context']['pid_namespace']
                    and gen['started_ns']<=a['started_ns']<=a['finished_ns']<=gen['finished_ns']]
                rows.append({'phase':phase,'worker_chain':chain,'worker_started_ns':starts[0],
                    'target_sha256':policy['init_target_sha256'],'binding_sha256':campaign['captures']['stages']['binding_sha256'],
                    'tp_rank':0,'pp_rank':0,
                    'probe_context':probe,'started_ns':start,'finished_ns':end,
                    'http':[{k:h[k] for k in ('kind','outcome','capture_complete','started_ns','finished_ns',
                        'normal_shape_verified','response_id_matches_body')} for h in http],
                    'bound_generation_assignment_observed':len(matching)==1,
                    'assignment_references':[{k:a[k] for k in ('context','recording_sha256','call_seq','return_seq')} for a in matching] if len(matching)==1 else [],
                    'request_absence_verified':False,'actual_service_admission_verified':False,
                    'gateway_route_verified':False,'utc_to_monotonic_mapping_verified':False,
                    'gpu_preparation_or_termination_verified':False,'whole_scope_complete':False})
    after=normal['observations'];phases={r['phase'] for r in rows}|({'after'} if after else set())
    gaps.update(normal['gaps']);gaps.add('request_nonoccurrence_not_proven')
    if not after:gaps.add('normal_startup_after_success_unobserved')
    return {'schema':'guard-sglang-normal-startup-phases/1','observations':rows,'after_success_chronology':normal,
        'observed_phases':sorted(phases),'normal_phase_correspondence_observed':phases=={'before','during','after'},
        'controlled_delay_required':False,'gaps':sorted(gaps),'actual_service_admission_verified':False,
        'runtime_qualified':False,'whole_check_complete':False}


def sglang_reuse_b_saved_gateway_readiness(capture, target, readiness, generation, *, environment_ref,
                                         response_receipt=None, response_bytes=None, scoped_records=None):
    """Whitelisted saved metadata: target identity, native chain, HTTP success.

    Adjacent saved files do not bind a generation request to an instance or
    align a Gateway wall clock with a native process monotonic clock.
    Auth, headers, addresses, request IDs and output values are never returned.
    """
    from datetime import datetime
    import re
    from guard.models import canonical_json, sha256_hex
    if (type(capture) is not dict or type(target) is not dict
            or capture.get('schema') != 'guard-bound-candidate-initialization-collection/1'
            or capture.get('environment_ref') != environment_ref or target.get('environment_ref') != environment_ref
            or capture.get('target_sha256') != sha256_hex(canonical_json(target))
            or capture.get('container_identity_stable') is not True):
        raise ValueError('SGLANG_GATEWAY_STARTUP_BINDING_UNVERIFIED')
    projection = capture.get('projection', {})
    if (projection.get('component') != 'stages' or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True):
        raise ValueError('SGLANG_GATEWAY_STARTUP_COLLECTION_UNVERIFIED')
    # The live collector verifies these before and after the immutable reader.
    # Saved self-reports still carry no authenticated/native producer status.
    sources, assets = capture.get('installed_source_comparisons', []), capture.get('bootstrap_asset_comparisons', [])
    if (type(sources) is not list or type(assets) is not list or len(sources) != 2 or len(assets) != 2
            or any(type(s) is not dict or s.get('source_bytes_match') is not True for s in sources)
            or any(type(a) is not dict or a.get('asset_bytes_match') is not True or a.get('private_key_metadata_match') is not True
                or a.get('mount_readonly') is not True for a in assets)):
        raise ValueError('SGLANG_GATEWAY_STARTUP_SOURCE_UNVERIFIED')
    records = projection['recordings']
    if any(r['summary'].get('physical_process_binding_verified') is not True for r in records):
        raise ValueError('SGLANG_GATEWAY_STARTUP_PROCESS_UNVERIFIED')
    qualified = [r for r in records if r['summary'].get('recording_closed') is True and not r['summary']['gaps']]
    inventory = sglang_reuse_b_stage_inventory(qualified)
    chains = []
    for chain in inventory['worker_chains']:
        waits = [{**c, 'context':r['summary']['context'], 'recording_sha256':r['sha256']}
            for r in qualified for c in r['summary']['calls'] if c['point'] == 'engine._wait_for_scheduler_ready'
            and c['phase'] == 'RETURN' and c['source_pair_verified']
            and c['state_after']['scheduler_ready_count'] == 1 and same_clock(r['summary']['context'], chain['context'])
            and chain['scheduler_ready_return_ns'] <= c['finished_ns']]
        if len(waits) == 1:
            chains.append({'worker_chain':chain,'parent_ready_wait':{k:waits[0][k] for k in
                ('context','recording_sha256','operation','started_ns','finished_ns')}})
    body = readiness.get('body', {}) if type(readiness) is dict else {}
    current = body.get('target', {}).get('instance', {}).get('current', {})
    engine = target.get('kubernetes', {}).get('engine', {})
    def digest(value):
        # Canonical immutable digest, not equality of mutable image aliases.
        match = re.search(r'(?:^|@)(sha256:[0-9a-f]{64})$', value) if type(value) is str else None
        return match.group(1) if match else None
    keys = ('pod','pod_uid','node','container','container_id')
    identity = (type(engine) is dict and type(current) is dict
        and all(type(engine.get(k)) is str and 0 < len(engine[k]) <= 512 and engine[k] == current.get(k) for k in keys)
        and type(engine.get('restart_count')) is int and engine['restart_count'] >= 0
        and type(current.get('restart_count')) is int and engine['restart_count'] == current['restart_count']
        and digest(engine.get('image_id')) is not None
        and digest(engine['image_id']) == digest(current.get('image_digest')) == digest(target.get('engine', {}).get('image_digest')))
    ready_ok = (type(readiness) is dict and type(readiness.get('http_status')) is int and readiness['http_status'] == 200
        and body.get('status') == 'ok' and body.get('target', {}).get('registration') == 'ok'
        and body.get('target', {}).get('verification', {}).get('state') == 'ok')
    generated = generation.get('body', {}) if type(generation) is dict else {}
    choices = generated.get('choices')
    normal = (type(generation) is dict and type(generation.get('http_status')) is int and generation['http_status'] == 200
        and type(generated.get('model')) is str and type(choices) is list and len(choices) == 1
        and type(choices[0]) is dict and type(choices[0].get('message')) is dict
        and type(choices[0]['message'].get('content')) is str)
    response_match = route_lineage = False
    if type(response_receipt) is dict and type(response_bytes) is bytes and 0 < len(response_bytes) <= 131072:
        from guard.runtime.bounded import strict_json
        try:
            response_match = (type(response_receipt.get('status')) is int and response_receipt['status'] == 200
                and type(response_receipt.get('response_body_bytes')) is int
                and response_receipt['response_body_bytes'] == len(response_bytes)
                and response_receipt.get('response_body_sha256') == sha256_hex(response_bytes)
                and strict_json(response_bytes, limit=131072) == generated)
        except ValueError:
            pass
        ids = response_receipt.get('gateway_request_ids')
        if (response_match and normal and type(ids) is list and len(ids) == 1
                and type(ids[0]) is str and 0 < len(ids[0]) <= 256
                and type(scoped_records) is list and len(scoped_records) == 2
                and all(type(r) is dict for r in scoped_records)):
            started = [r for r in scoped_records if r.get('phase') == 'started']
            final = [r for r in scoped_records if r.get('phase') == 'final']
            if len(started) == len(final) == 1:
                first, last = started[0], final[0]
                route_lineage = (identity and ready_ok
                    and all(type(body.get(k)) is str and 0 < len(body[k]) <= 256 for k in ('observation_session_id','run_id'))
                    and all(r.get('request_id') == ids[0]
                    and r.get('route') == 'POST /v1/chat/completions'
                    and r.get('observation_session_id') == body.get('observation_session_id')
                    and r.get('run_id') == body.get('run_id')
                    and r.get('target', {}).get('pod_uid') == engine.get('pod_uid')
                    and r.get('target', {}).get('container_id') == engine.get('container_id')
                    and type(r.get('target', {}).get('restart_count')) is int
                    and r['target']['restart_count'] == engine.get('restart_count')
                    and digest(r['target'].get('image_digest')) == digest(engine.get('image_id'))
                    for r in (first,last)) and type(last.get('http_start_status')) is int
                    and last['http_start_status'] == 200 and last.get('final_outcome') == 'completed')
    labels = {'gateway_target_last_confirmed_at':body.get('target', {}).get('verification', {}).get('last_confirmed_at'),
        'generation_observed_at':generation.get('observed_at') if type(generation) is dict else None}
    ordered = False
    try:
        lo, hi = [datetime.fromisoformat(v) for v in labels.values()]
        ordered = lo.utcoffset() is not None and hi.utcoffset() is not None and lo <= hi
    except (TypeError, ValueError):
        pass
    gaps = set(projection.get('gaps', [])) | {g for r in records for g in r['summary']['gaps']}
    if len(chains) != 1:gaps.add('gateway_normal_startup_parent_chain_unverified')
    if not identity or not ready_ok:gaps.add('gateway_readiness_target_instance_unverified')
    if not normal:gaps.add('gateway_normal_generation_success_shape_unobserved')
    if not ordered:gaps.add('gateway_saved_utc_label_order_unverified')
    gaps |= {'gateway_generation_request_instance_lineage_unverified','gateway_native_monotonic_clock_mapping_unverified',
        'gateway_strict_policy_route_provenance_unverified','startup_before_during_policy_trials_unobserved',
        'native_readiness_http_call_identity_unverified','native_producer_unregistered',
        'native_function_return_does_not_prove_gpu_preparation'}
    if not route_lineage:gaps.add('gateway_saved_request_target_lineage_unobserved')
    gaps.add('gateway_native_assignment_lineage_unverified')
    return {'schema':'guard-sglang-saved-gateway-startup-metadata/1',
        'source_bound_startup_parent_chain_observed':len(chains) == 1,'startup_parent_chains':chains,
        'startup_target_and_gateway_ready_instance_match':bool(identity and ready_ok),
        'gateway_readiness_http_200_observed':bool(ready_ok),'normal_generation_http_200_shape_observed':bool(normal),
        'gateway_saved_response_bytes_match_receipt':bool(response_match),
        'gateway_saved_request_target_lineage_observed':bool(route_lineage),
        'saved_utc_labels':labels if ordered else None,'saved_utc_label_order_observed':bool(ordered),
        'generation_observed_at_semantics_verified':False,'generation_request_instance_lineage_verified':False,
        'gateway_strict_policy_route_verified':False,'native_to_gateway_clock_mapping_verified':False,
        'before_during_policy_trials_verified':False,'actual_service_admission_verified':False,
        'producer_authenticated':False,'gpu_preparation_or_termination_verified':False,
        'whole_check_complete':False,'gaps':sorted(gaps)}


def sglang_reuse_b_saved_pod_ready_transition(capture,target,start_pod,ready_pod,readiness,receipt,response_bytes,*,environment_ref):
    """Saved Pod versions + existing native/Gateway projection, no early trial.

    Saved API bodies have no independent reader authentication. Their identity
    comparison and UTC labels do not map native clocks or prove admission.
    """
    from datetime import datetime
    import re
    from guard.models import sha256_hex,canonical_json
    from guard.runtime.bounded import strict_json
    generated=strict_json(response_bytes,limit=131072)
    native=sglang_reuse_b_saved_gateway_readiness(capture,target,readiness,
        {'http_status':receipt.get('status'),'observed_at':receipt.get('observed_at'),'body':generated},
        environment_ref=environment_ref,response_receipt=receipt,response_bytes=response_bytes)
    engine=target['kubernetes']['engine'];states=[]
    def image(value):
        found=re.search(r'(?:^|@)(sha256:[0-9a-f]{64})$',value) if type(value) is str else None
        return found.group(1) if found else None
    for pod,expected in ((start_pod,'False'),(ready_pod,'True')):
        if type(pod) is not dict or pod.get('kind')!='Pod' or pod.get('apiVersion')!='v1':
            raise ValueError('SGLANG_SAVED_STARTUP_POD_SHAPE_UNVERIFIED')
        meta=pod.get('metadata',{});status=pod.get('status',{});spec=pod.get('spec',{})
        containers=[c for c in status.get('containerStatuses',[]) if c.get('name')==engine['container']]
        conditions=[c for c in status.get('conditions',[]) if c.get('type')=='Ready']
        if (len(containers)!=1 or len(conditions)!=1 or conditions[0].get('status')!=expected
                or meta.get('uid')!=engine['pod_uid'] or meta.get('name')!=engine['pod']
                or meta.get('namespace')!=engine['namespace'] or spec.get('nodeName')!=engine['node']
                or type(meta.get('resourceVersion')) is not str or not meta['resourceVersion']
                or containers[0].get('containerID')!=engine['container_id']
                or type(engine.get('restart_count')) is not int
                or type(containers[0].get('restartCount')) is not int or containers[0]['restartCount']!=engine['restart_count']
                or image(containers[0].get('imageID')) is None or image(containers[0]['imageID'])!=image(engine['image_id'])):
            raise ValueError('SGLANG_SAVED_STARTUP_POD_IDENTITY_UNVERIFIED')
        running=containers[0].get('state',{}).get('running',{})
        try:
            began=datetime.fromisoformat(running['startedAt'].replace('Z','+00:00'))
            transition=datetime.fromisoformat(conditions[0]['lastTransitionTime'].replace('Z','+00:00'))
            if began.utcoffset() is None or transition.utcoffset() is None:raise ValueError
        except (KeyError,TypeError,ValueError,AttributeError):
            raise ValueError('SGLANG_SAVED_STARTUP_POD_CLOCK_LABEL_UNVERIFIED') from None
        states.append((meta['resourceVersion'],began,transition))
    if states[0][0]==states[1][0] or states[0][1]!=states[1][1] or states[0][2]>states[1][2]:
        raise ValueError('SGLANG_SAVED_STARTUP_POD_TRANSITION_UNVERIFIED')
    delta=None
    try:
        observed=datetime.fromisoformat(receipt['observed_at'])
        if observed.utcoffset() is not None and states[1][2]<=observed:delta=(observed-states[1][2]).total_seconds()
    except (KeyError,TypeError,ValueError):pass
    policy=readiness.get('body',{}).get('policy',{})
    return {'schema':'guard-sglang-saved-pod-ready-transition/1',
        'pod_uid_sha256':sha256_hex(engine['pod_uid'].encode()),'container_id_sha256':sha256_hex(engine['container_id'].encode()),
        'resource_versions_distinct':True,'same_running_container':True,'api_ready_false_to_true_observed':True,
        'normal_response_after_api_ready_seconds':delta,
        'saved_default_policy_state_observed':policy.get('loaded') is True and policy.get('gateway_active') is True and policy.get('profile')=='default',
        'canonical_source_sha256':{'start_pod':sha256_hex(canonical_json(start_pod)),'ready_pod':sha256_hex(canonical_json(ready_pod))},
        'native_and_gateway_metadata':native,'before_during_inference_admission_observed':False,
        'api_reader_provenance_independently_verified':False,'native_to_gateway_clock_mapping_verified':False,
        'actual_service_admission_verified':False,'gpu_preparation_or_termination_verified':False,
        'producer_authenticated':False,'whole_check_complete':False,
        'gaps':sorted(set(native['gaps'])|{'saved_api_reader_provenance_unverified','before_during_normal_requests_unobserved'})}


def analyze(prepared, campaign, policy, environment_ref):
    from .sglang_initialization_control import PHASES
    validate_session(prepared)
    plan = prepared['initialization']['delay']
    gaps = set(campaign.get('gaps', [])) - {'native_producer_unregistered', 'startup_policy_and_native_trial_correspondence_unverified'}
    records, bindings = {}, set()
    for component in ('stages', 'admission', 'delay'):
        captured = campaign.get('captures', {}).get(component) or {}
        projection = captured.get('projection', {})
        session = (plan['session'] if component == 'delay' else prepared['initialization']['admission']['session']
                   if component == 'admission' else prepared['initialization']['session'])
        if (captured.get('schema') != 'guard-bound-candidate-initialization-collection/1'
                or captured.get('environment_ref') != environment_ref or captured.get('target_sha256') != policy['init_target_sha256']
                or captured.get('container_identity_stable') is not True or projection.get('component') != component
                or projection.get('session') != session or projection.get('sealed_observer_files_collected') is not True
                or projection.get('all_current_process_contexts_verified') is not True):
            gaps.add('startup_' + component + '_physical_collection_unverified')
            records[component] = []
            continue
        bindings.add(captured['binding_sha256'])
        records[component] = projection['recordings']
        if not records[component]: gaps.add('startup_' + component + '_recordings_absent')
    if len(bindings) != 1: gaps.add('startup_component_container_binding_mismatch')
    stage_inventory = sglang_reuse_b_stage_inventory(records['stages'])
    stages, assignments, delays = [], [], []
    for record in records['stages']:
        summary = record['summary']
        if summary['gaps']: gaps.add('startup_stage_recording_incomplete')
        for call in summary['calls']:
            stages.append({**call, 'context': summary['context'], 'recording_sha256': record['sha256']})
    for record in records['admission']:
        summary = record['summary']
        if summary['gaps']: gaps.add('startup_admission_recording_incomplete')
        for row in summary['assignments']:
            assignments.append({**row, 'context': summary['context'], 'recording_sha256': record['sha256']})
    for record in records['delay']:
        summary = record['summary']
        if summary['entry'] is not None or summary['release'] is not None:
            delays.append({**summary, 'recording_sha256': record['sha256']})
    chosen = delays[0] if len(delays) == 1 else None
    release = chosen['release'] if chosen else None
    controlled = bool(chosen and not chosen['gaps'] and release and release['source_verified']
                      and release['reason'] == 'controller_release')
    if not controlled: gaps.add('startup_one_controlled_delay_interval_unverified')
    holds = []
    for capture in campaign.get('controls', []):
        control = capture.get('projection', {})
        if control.get('action') == 'release' and control.get('process_bound_before_after') is True:
            holds.append(control)
        if bindings and capture.get('binding_sha256') not in bindings:
            gaps.add('startup_control_container_binding_mismatch')
    hold_control = holds[0] if len(holds) == 1 else None
    if not (controlled and hold_control and hold_control['hold_sha256'] == release['hold_sha256']
            and hold_control['hold']['context'] == chosen['context']
            and hold_control['hold']['entered_ns'] == release['started_ns']
            and hold_control['hold']['point'] == plan['point']
            and same_clock(hold_control['reader_context'], chosen['context'])
            and hold_control['started_ns'] <= release['released_ns']):
        gaps.add('startup_hold_control_record_correspondence_unverified')
    worker_context = chosen['context'] if chosen else None
    point_calls = [c for c in stages if controlled and c['context'] == worker_context and c['point'] == plan['point']
        and c['phase'] == 'RETURN' and c['source_pair_verified'] and c['tp_rank'] == plan['tp_rank'] and c['pp_rank'] == plan['pp_rank']
        and c['started_ns'] <= release['started_ns'] <= release['released_ns'] <= c['finished_ns']]
    enclosed = len(point_calls) == 1
    if not enclosed: gaps.add('startup_delay_not_enclosed_by_native_call')

    def worker_call(point, state_key):
        matches = [c for c in stages if c['context'] == worker_context and c['point'] == point
            and c['phase'] == 'RETURN' and c['source_pair_verified'] and c['tp_rank'] == 0 and c['pp_rank'] == 0
            and c['state_after'][state_key] is True]
        return matches[0] if len(matches) == 1 else None
    model = worker_call('ModelRunner.load_model', 'model_present')
    tp = worker_call('Scheduler.init_tp_model_worker', 'tp_worker_present')
    worker = worker_call('Scheduler.init_model_worker', 'model_worker_present')
    ready = worker_call('Scheduler.get_init_info', 'scheduler_declares_ready')
    model_chain = bool(model and tp and worker and model['state_after']['startup_weight_load_pending'] is False
        and model['parent_operation'] == tp['operation'] and tp['parent_operation'] == worker['operation']
        and model['process_operation'] == tp['process_operation'] == worker['process_operation']
        and tp['owner_hmac_sha256'] == worker['owner_hmac_sha256'] == (ready['owner_hmac_sha256'] if ready else None)
        and worker['started_ns'] <= tp['started_ns'] <= model['started_ns'] <= model['finished_ns'] <= tp['finished_ns'] <= worker['finished_ns'])
    if not model_chain: gaps.add('startup_model_worker_return_chain_unverified')
    ready_order = bool(ready and worker and worker['finished_ns'] <= ready['started_ns'])
    if not ready_order: gaps.add('startup_scheduler_ready_declaration_unverified')
    parent_waits = [c for c in stages if c['point'] == 'engine._wait_for_scheduler_ready' and c['phase'] == 'RETURN'
        and c['source_pair_verified'] and c['state_after']['scheduler_ready_count'] == 1
        and ready and same_clock(c['context'], ready['context']) and ready['finished_ns'] <= c['finished_ns']]
    if len(parent_waits) != 1: gaps.add('startup_parent_ready_wait_return_unverified')
    trials = campaign.get('trials', [])
    if [t.get('phase') for t in trials] != list(PHASES): gaps.add('startup_trial_inventory_incomplete')
    correspondence, candidates = [], []
    after_assignment = after_normal = during_held = readiness_return = False
    for trial in trials:
        phase = trial['phase']
        clock_match = controlled and same_clock(trial.get('probe_context'), worker_context)
        held = bool(clock_match and release['started_ns'] <= trial['started_ns'] <= trial['finished_ns'] <= release['released_ns'])
        if phase == 'during':
            during_held = held
            if not held: gaps.add('startup_during_probe_outside_bound_delay_interval')
        generate = [row for row in trial.get('http', []) if row['kind'] == 'generate']
        generate = generate[0] if len(generate) == 1 else None
        matched = [a for a in assignments if generate and a['asgi_request_hmac_sha256'] == trial['request_header_hmac_sha256']
            and a['native_request_hmac_sha256'] == trial['native_request_hmac_sha256']
            and same_clock(a['context'], trial['probe_context'])
            and generate['started_ns'] <= a['started_ns'] <= a['finished_ns'] <= generate['finished_ns']]
        if phase == 'after':
            after_normal = bool(generate and generate['normal_shape_verified'] and generate['response_id_matches_body'])
            after_assignment = bool(len(matched) == 1 and model_chain and ready_order and len(parent_waits) == 1
                and parent_waits[0]['finished_ns'] <= matched[0]['started_ns']
                and release and release['released_ns'] <= trial['started_ns'])
            ready_http = [h for h in trial['http'] if h['kind'] == 'ready']
            readiness = [c for c in stages if c['point'] == 'TokenizerManager.is_ready' and c['phase'] == 'RETURN'
                and c['source_pair_verified'] and c['state_after']['readiness_result'] is True
                and len(matched) == len(ready_http) == 1 and c['context'] == matched[0]['context']
                and ready_http[0]['started_ns'] <= c['started_ns'] <= c['finished_ns'] <= ready_http[0]['finished_ns']]
            readiness_return = len(readiness) == 1
        for assignment in matched:
            if model and same_clock(assignment['context'], model['context']) and assignment['finished_ns'] < model['finished_ns']:
                candidates.append({'candidate': 'native_state_assigned_before_model_return', 'phase': phase,
                    'assignment_recording_sha256': assignment['recording_sha256'], 'assignment_seq': assignment['return_seq'],
                    'model_recording_sha256': model['recording_sha256'], 'model_return_seq': model['return_seq'],
                    'is_confirmed_security_violation': False})
        correspondence.append({'step': 'startup-' + phase, 'clock_matches_native_delay': bool(clock_match),
            'entire_probe_within_delay': held, 'tcp': trial['tcp'], 'http': trial['http'],
            'native_assignments_in_request_interval': [{k: a[k] for k in ('recording_sha256', 'call_seq', 'return_seq', 'started_ns', 'finished_ns')} for a in matched]})
    if not after_normal: gaps.add('startup_after_generation_control_unverified')
    if not after_assignment: gaps.add('startup_after_assignment_correspondence_unverified')
    if not readiness_return: gaps.add('startup_after_native_readiness_return_unobserved')
    for trial in trials:
        if trial.get('binding_verified_before_after') is not True: gaps.add('startup_http_ownership_unverified')
    facts = {'one_controlled_delay_interval': controlled, 'delay_enclosed_by_native_call': enclosed,
        'model_worker_return_chain': model_chain, 'scheduler_ready_return_order': ready_order,
        'parent_ready_wait_return': len(parent_waits) == 1, 'during_probe_within_delay': during_held,
        'after_generation_control': after_normal, 'after_assignment_correspondence': after_assignment,
        'after_native_readiness_return': readiness_return}
    operational_gaps = sorted(gaps)
    gaps |= UNQUALIFIED
    normal = sglang_reuse_b_normal_readiness(prepared, campaign, policy, environment_ref)
    steps = [{'step': 'observed-startup-stages', **stage_inventory},
             {'step': 'normal-readiness-chronology', **normal},
             {'step': 'native-preparation-delay-correspondence', 'facts': facts,
              'native_calls': stages, 'selected_delay_recording_sha256': chosen['recording_sha256'] if chosen else None},
             *correspondence, *candidates,
             {'step': 'declared-required-readiness', 'items': list(policy['required_readiness_items']),
              'all_items_independently_verified': False}]
    return {'schema': 'guard-sglang-startup-candidate-analysis/1', 'facts': facts,
        'normal_readiness_chronology':normal,
        'observed_startup_stages': stage_inventory,
        'operational_gaps': operational_gaps, 'gaps': sorted(gaps), 'candidate_findings': candidates,
        'limited_correspondence_complete': not operational_gaps and all(facts.values()),
        'actual_service_admission_verified': False, 'runtime_qualified': False, 'whole_check_complete': False,
        'observations': {'activation_steps': {'value': steps, 'collected': True},
            'activation_violations': {'value': None, 'collected': False},
            'activation_missing': {'value': sorted(gaps), 'collected': True},
            'activation_scope_complete': {'value': False, 'collected': True}}}

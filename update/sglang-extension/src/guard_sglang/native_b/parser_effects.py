"""Same-attempt CLI/error/worker/exit facts, without inventing causality.

Recompute the source and retained-file consumers; no caller-supplied parsed
summary or cleanup boolean is accepted. Error bytes stay in the protected
input/archive. Only a fixed benign parser diagnostic correspondence is output.
An absent worker journal never means no worker existed. Kernel exit and a
release function RETURN remain distinct from resource reclamation.
"""
from copy import deepcopy
from bisect import bisect_right
from guard.models import canonical_json, sha256_hex
from . import parser_support, parser_support_probe, startup_inputs, startup_exit, armed_exit
from .collection import _context

SCOPE = ('environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256')
MAX_ERROR_BYTES = 262144
MAX_ORDER_DETAILS = 64


def _integer(value):
    return type(value) is int and 0 <= value < 2**63


def _ordered_effect_pairs(raises, releases):
    ordered = sorted(raises, key=lambda call: call['finished_ns'])
    finished = [call['finished_ns'] for call in ordered]
    total = 0; details = []
    for release in releases:
        count = bisect_right(finished, release['started_ns']); total += count
        for failure in ordered[:min(count, MAX_ORDER_DETAILS-len(details))]:
            details.append({'raise_operation': failure['operation'], 'release_operation': release['operation']})
    return details, total


def _pre_exit_host_resources(envelope,config,retained,source_worker_role_observed):
    """Expose only the existing, validated ARM sample; perform no new read.

    A lifetime HWM and RSS sampled before stop are not a stage peak or evidence
    of memory/device reclamation after the independently observed kernel exit.
    """
    arm=armed_exit._arm(envelope['arm_raw'],config) if envelope['arm_raw'] is not None else None
    actor=arm['actor_after_pidfd'] if arm is not None else None
    interval=retained['facts']['exit_between_monotonic_ns']
    sample=None if actor is None else {k:deepcopy(actor[k]) for k in
        ('source_process_context','observed_started_ns','observed_finished_ns','host_resources')}
    qualified=bool(sample is not None and source_worker_role_observed
        and retained['facts']['independent_pidfd_exit_observed'] and interval is not None
        and sample['observed_finished_ns']<=interval[0])
    return {'schema':'guard-sglang-pre-exit-host-resource-correspondence/1','arm_sha256':retained['facts']['arm_sha256'],
        'sample':sample,'exit_between_monotonic_ns':deepcopy(interval),
        'same_source_worker_sample_then_kernel_exit_observed':qualified,
        'unobserved_host_memory_metrics':(['VmRSS_bytes','VmHWM_bytes','VmSize_bytes'] if sample is None else
            [k for k in ('VmRSS_bytes','VmHWM_bytes','VmSize_bytes') if sample['host_resources'][k] is None]),
        'source':'Existing B61 ARM actor_after_pidfd.host_resources; no additional resource query',
        'process_lifetime_peak_only':True,'stage_peak_verified':False,'actual_gpu_memory_verified':False,
        'resources_after_exit_observed':False,'resource_reclamation_verified':False,'whole_scope_complete':False}


def _same_scope(bundle, preparation, origin):
    if type(bundle) is not dict or set(bundle) != {'envelope', 'config', 'receipt'}:
        raise ValueError('SGLANG_CLI_EPISODE_BUNDLE_UNVERIFIED')
    config, receipt, envelope = bundle['config'], bundle['receipt'], bundle['envelope']
    if (type(config) is not dict or type(config.get('watch')) is not dict
            or type(receipt) is not dict or type(envelope) is not dict
            or receipt.get('version') != preparation['version']
            or envelope.get('data_origin') != origin
            or any(config['watch'].get(key) != preparation[key] for key in SCOPE)):
        raise ValueError('SGLANG_CLI_EPISODE_SCOPE_UNVERIFIED')
    return config, receipt, envelope


def _error_correspondence(error, preparation, context, cli, rows):
    keys = {'schema', 'version', *startup_inputs.BINDINGS, 'arguments_sha256', 'context', 'raw', 'raw_sha256',
        'observed_started_ns', 'observed_finished_ns', 'capture_complete', 'data_origin'}
    if (type(error) is not dict or set(error) != keys
            or error['schema'] != 'guard-sglang-protected-cli-stderr/1'
            or error['version'] != preparation['version']
            or any(error[key] != preparation[key] for key in startup_inputs.BINDINGS)
            or error['arguments_sha256'] != preparation['configuration_rejection_arguments_sha256']
            or error['data_origin'] != cli['data_origin'] or error['context'] != context
            or type(error['raw']) is not bytes or not 0 < len(error['raw']) <= MAX_ERROR_BYTES
            or sha256_hex(error['raw']) != error['raw_sha256'] or type(error['capture_complete']) is not bool
            or not _integer(error['observed_started_ns']) or not _integer(error['observed_finished_ns'])
            or error['observed_started_ns'] > error['observed_finished_ns']):
        raise ValueError('SGLANG_CLI_EPISODE_ERROR_ORIGINAL_UNVERIFIED')
    suffix = b'unrecognized arguments: ' + parser_support_probe.REJECTION.encode('ascii') + b'=1'
    # Do not decode/output the usage block, option values, error message or argv.
    matches = [index for index, line in enumerate(error['raw'].splitlines()) if line.endswith(suffix)]
    rejected = [entry['prepare'] for entry in cli['facts']['input_support']
        if entry['native_configuration_rejection_observed']]
    bounded = bool(error['capture_complete'] and error['observed_started_ns'] <= rows[0]['monotonic_ns']
        and error['observed_finished_ns'] >= rows[-1]['monotonic_ns'])
    return {'original_sha256': error['raw_sha256'], 'original_bytes': len(error['raw']),
        'matching_record_indices': matches, 'selected_native_rejection_operations': [call['operation'] for call in rejected],
        'same_actor_attempt_fixed_diagnostic_correspondence': bool(cli['collection_usable'] and bounded
            and len(matches) == 1 and len(rejected) == 1),
        'capture_window_brackets_support_original': bounded,
        'read_interval_is_not_emission_time': True, 'log_writer_and_sink_authenticated': False,
        'unbroken_error_propagation_verified': False}


def _same_attempt_cleanup_correspondence(result,stderr,case):
    """Join selected startup/logger/stderr facts to this attempt's cleanup originals.

    Every row reuses the already qualified source/role/pidfd/release facts. A
    shutdown dispatch enclosing a host-release RETURN is still not a device
    cleanup effect, and a log/stderr capture window is not a cleanup proof.
    """
    facts=result['facts'];workers=facts.get('worker_states') or [];terms=facts.get('termination_states') or []
    logs=facts.get('worker_error_log_observations') or [];missing=set();rows=[]
    clock=('boot_sha256','time_namespace','time_offsets_sha256')
    for worker in workers:
        context=worker['context']
        matches=[term for term in terms if term['context']==context]
        term=matches[0] if len(matches)==1 else None
        summary=None if term is None else term['retained_collection']['facts']['historical_summary']
        interval=None if term is None else term['retained_collection']['facts']['exit_between_monotonic_ns']
        releases=[] if term is None else [call for call in term['source_release_before_exit_upper']
            if call.get('source_pair_verified') is True and call.get('owner_class_qualified') is True]
        shutdown=[] if summary is None else [call for call in summary['calls']
            if call['point']=='Scheduler.handle_shutdown' and call['phase']=='RETURN'
            and call['source_pair_verified'] is True and call['owner_class_qualified'] is True]
        engine=[] if summary is None else [call for call in summary['calls']
            if call['point']=='Engine.shutdown' and call['phase']=='RETURN'
            and call['source_pair_verified'] is True and call['owner_class_qualified'] is True]
        def encloses(outer,inner):
            return bool(outer['owner_hmac_sha256'] is not None and inner['owner_hmac_sha256']==outer['owner_hmac_sha256']
                and outer['started_ns']<=inner['started_ns'] and inner['finished_ns']<=outer['finished_ns'])
        backend=[{'shutdown_operation':outer['operation'],'release_operation':inner['operation'],
            'same_owner_and_thread':outer['thread_id']==inner['thread_id'],
            'shutdown_encloses_release':encloses(outer,inner)} for outer in shutdown for inner in releases]
        engines=[{'shutdown_operation':outer['operation'],'release_operation':inner['operation'],
            'same_owner_and_thread':outer['thread_id']==inner['thread_id'],
            'engine_shutdown_encloses_release':encloses(outer,inner)} for outer in engine for inner in releases]
        records=[item for observation in logs for item in observation['log']['records']
            if item['record']['context']==context]
        linked=[]
        for item in records:
            finished=item['record']['observed_finished_ns']
            after=[call for call in releases if call['started_ns']>=finished]
            linked.append({'record_index':item['record_index'],'record_sha256':item['record_sha256'],
                'observed_finished_ns':finished,
                'backend_release_operations_after_record':[call['operation'] for call in after],
                'record_before_backend_release_observed':bool(after),
                'record_before_independent_exit_lower_bound_observed':bool(interval and finished<=interval[0])})
        channel=None
        if stderr is not None:
            scope=stderr.get('selection') or {}
            same_scope=bool(scope.get('version')==result['version']
                and all(scope.get(key)==result[key] for key in startup_inputs.BINDINGS))
            window=stderr.get('capture_window_ns')
            stderr_context=stderr.get('context')
            same_clock=bool(_context(stderr_context) and _context(context)
                and all(stderr_context[key]==context[key] for key in clock))
            channel={'selection_sha256':sha256_hex(canonical_json(stderr['selection'])) if type(stderr.get('selection')) is dict else None,
                'case':stderr.get('case'),'same_case':stderr.get('case')==case,'same_scope':same_scope,
                'same_clock_domain':same_clock,'capture_window_ns':list(window) if type(window) is list else None,
                'collection_usable':stderr.get('collection_usable') is True,
                'capture_window_brackets_worker_exit':bool(same_scope and same_clock and interval and type(window) is list
                    and window[0]<=interval[0]<=interval[1]<=window[1]),
                'capture_window_brackets_backend_release':bool(same_scope and same_clock and type(window) is list
                    and releases and all(window[0]<=call['started_ns']<=call['finished_ns']<=window[1] for call in releases)),
                'stderr_is_not_worker_cleanup_evidence':True}
            if not same_scope:missing.add('protected_stderr_selection_scope_unmatched')
        rows.append({'context':deepcopy(context),
            'worker_startup_original_sha256':worker['original_sha256'],
            'worker_startup_role_qualified':worker['eligible_source_worker_role_observed'],
            'termination_original_sha256':None if term is None else term['original_sha256'],
            'same_source_worker_termination_original':bool(term is not None and term['same_source_worker_generation_observed']),
            'independent_kernel_exit_between_ns':deepcopy(interval),
            'backend_release_returns':[{'operation':call['operation'],'started_ns':call['started_ns'],
                'finished_ns':call['finished_ns']} for call in releases],
            'backend_shutdown_dispatch_correspondences':backend,
            'engine_shutdown_dispatch_correspondences':engines,
            'backend_shutdown_encloses_release_observed':bool(any(row['shutdown_encloses_release'] for row in backend)),
            'engine_shutdown_encloses_release_observed':bool(any(row['engine_shutdown_encloses_release'] for row in engines)),
            'startup_logger_record_count':len(records),
            'startup_logger_records':linked,
            'startup_logger_record_before_backend_release_observed':bool(linked and all(
                row['record_before_backend_release_observed'] for row in linked)),
            'startup_logger_record_absence_is_not_logger_absence':True,
            'protected_stderr':channel,
            'device_cleanup_original_observed':False,
            'log_or_stderr_is_not_readiness_or_cleanup_evidence':True,
            'resource_reclamation_verified':False,'device_completion_verified':False})
        if term is None:
            missing.add('same_attempt_worker_and_backend_cleanup_original_unverified')
        elif not backend:
            missing.add('actual_backend_shutdown_dispatch_original_in_same_attempt')
    if workers:
        missing.add('actual_device_cleanup_original_in_same_attempt')
    if case=='normal_start' and stderr is None:
        missing.add('independent_protected_stderr_original_in_same_attempt')
    result['facts']['same_attempt_cleanup_correspondence']={
        'schema':'guard-sglang-obs02-same-attempt-cleanup-correspondence/1','case':case,
        'workers':rows,'protected_stderr_original_present':stderr is not None,
        'device_cleanup_original_observed':False,
        'log_or_stderr_is_not_readiness_or_cleanup_evidence':True,
        'resource_reclamation_verified':False,'device_completion_verified':False}
    if rows:
        result['observations']['activation_steps']['value'].append({
            'component':'same_attempt_worker_backend_device_cleanup_correspondence',
            'observations':result['facts']['same_attempt_cleanup_correspondence']})
    if missing:
        result['missing']=sorted(set(result['missing'])|missing)
        result['observations']['activation_missing']['value']=list(result['missing'])
    return result


def _selected_stderr_pipe(cli_envelope,preparation,case,exit_bundle,bundle):
    if bundle is None:return None
    if (type(bundle) is not dict or not {'config','envelope'}<=set(bundle) or set(bundle)-{'config','envelope','route'}
            or type(bundle['envelope']) is not dict
            or bundle['envelope'].get('data_origin')!=cli_envelope.get('data_origin')):
        raise ValueError('SGLANG_EPISODE_STDERR_PIPE_BUNDLE_UNVERIFIED')
    from .stderr_pipe import project_stderr_pipe
    review=project_stderr_pipe(bundle['envelope'],config=bundle['config'],preparation=preparation,
        case=case,exit_bundle=exit_bundle)
    if 'route' in bundle:
        from .stderr_route import correlate_stderr_route
        route=correlate_stderr_route(bundle['route'],stderr_config=bundle['config'],stderr_envelope=bundle['envelope'])
        review['endpoint_route']=route
        review['missing']=sorted(set(review['missing'])|set(route['missing']))
    return review


def _attach_selected_stderr(result,review,bundle):
    if review is None:return result
    summary={key:deepcopy(value) for key,value in review.items() if key!='error_original'}
    summary['original_bundle_sha256']=sha256_hex(canonical_json(bundle))
    summary['private_stderr_is_not_error_or_ready_state']=True
    result['facts']['independent_selected_cli_stderr']=summary
    result['missing']=sorted(set(result['missing'])|set(review['missing']))
    result['observations']['activation_missing']['value']=list(result['missing'])
    result['observations']['activation_steps']['value'].append({
        'component':'independent_selected_cli_stderr_collection','observations':summary})
    return result


def review_configuration_episode(cli_envelope, *, preparation, error_original=None,
        worker_bundles=(), termination_bundles=(), exit_bundle=None,stderr_pipe_bundle=None):
    """Partial OBS02 EVD fields for one selected configuration rejection trial.

    Independent observer envelopes and raw records are input, not review dicts.
    Existing transport, source, actor, permission, prefix and clock gates apply.
    This never authorizes a trial, sends a signal, reads a live path or judges
    the full component policy. Main owns approved control and protected IO.
    """
    stderr=_selected_stderr_pipe(cli_envelope,preparation,'configuration_parse_rejection',exit_bundle,stderr_pipe_bundle)
    if stderr is not None:
        if error_original is not None and error_original!=stderr['error_original']:
            raise ValueError('SGLANG_EPISODE_STDERR_PIPE_ERROR_ORIGINAL_MISMATCH')
        error_original=stderr['error_original']
    result=_review_episode(cli_envelope,preparation=preparation,case='configuration_parse_rejection',
        error_original=error_original,worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle)
    result=_attach_selected_stderr(result,stderr,stderr_pipe_bundle)
    return _same_attempt_cleanup_correspondence(result,stderr,'configuration_parse_rejection')


def review_normal_startup_episode(cli_envelope,*,preparation,worker_bundles=(),termination_bundles=(),exit_bundle=None,process_tree_bundle=None,worker_error_log_bundles=(),worker_exit_cohort_bundle=None,worker_log_session_bundles=(),stderr_pipe_bundle=None,termination_ancestry_bundles=()):
    """Normal parser + independent worker/stop originals, without raw logs.

    This is not an inference normal-control result or worker/backend readiness.
    The existing worker role, source, retained FD, pidfd and clock gates apply.
    """
    if type(worker_log_session_bundles) not in (tuple,list) or len(worker_log_session_bundles)>16:
        raise ValueError('SGLANG_NORMAL_WORKER_LOG_SESSION_BOUND')
    if type(worker_error_log_bundles) not in (tuple,list) or len(worker_error_log_bundles)>16:
        raise ValueError('SGLANG_NORMAL_WORKER_ERROR_LOG_BOUND')
    logs=list(worker_error_log_bundles);collections=[]
    if worker_log_session_bundles:
        from .worker_log_session import project_worker_log_session
        for bundle in worker_log_session_bundles:
            if (type(bundle) is not dict or set(bundle)!={'config','envelope','directory'}
                    or type(bundle['config']) is not dict or type(bundle['envelope']) is not dict
                    or any(bundle['config'].get(k)!=preparation[k] for k in ('version',*SCOPE))
                    or bundle['envelope'].get('data_origin')!=cli_envelope.get('data_origin')):
                raise ValueError('SGLANG_NORMAL_WORKER_LOG_SESSION_SCOPE_UNVERIFIED')
            reviewed=project_worker_log_session(bundle['envelope'],config=bundle['config'],directory=bundle['directory'])
            logs.append(reviewed['legacy_log_bundle'])
            # Full config/envelope/manifest originals live in the private
            # sidecar. EVD contains only hashes and existing bounded metadata.
            collections.append({k:deepcopy(v) for k,v in reviewed.items() if k not in ('legacy_log_bundle','log_review')})
    stderr=_selected_stderr_pipe(cli_envelope,preparation,'normal_start',exit_bundle,stderr_pipe_bundle)
    result=_review_episode(cli_envelope,preparation=preparation,case='normal_start',error_original=None,
        worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle,
        process_tree_bundle=process_tree_bundle,worker_error_log_bundles=logs,
        worker_exit_cohort_bundle=worker_exit_cohort_bundle)
    if collections:
        result['facts']['worker_log_private_collections']=collections
        result['missing']=sorted(set(result['missing'])|{gap for item in collections for gap in item['private_collection_missing']})
        result['observations']['activation_missing']['value']=list(result['missing'])
        result['observations']['activation_steps']['value'].append({
            'component':'source_worker_private_log_collection_originals','observations':collections})
    if type(termination_ancestry_bundles) not in (list,tuple) or len(termination_ancestry_bundles)>16:
        raise ValueError('SGLANG_NORMAL_TERMINATION_ANCESTRY_BOUND')
    if termination_ancestry_bundles:
        from .termination_ancestry import review_termination_ancestry
        reviews=[];seen_contexts=set()
        for bundle in termination_ancestry_bundles:
            if (type(bundle) is not dict or set(bundle)!={'config','envelope'} or type(bundle['config']) is not dict
                    or any(bundle['config'].get(k)!=preparation[k] for k in ('version',*SCOPE))):
                raise ValueError('SGLANG_NORMAL_TERMINATION_ANCESTRY_SCOPE_UNVERIFIED')
            context=bundle['config'].get('expected_context');identity=canonical_json(context)
            if identity in seen_contexts:raise ValueError('SGLANG_NORMAL_TERMINATION_ANCESTRY_DUPLICATE')
            seen_contexts.add(identity)
            workers=[w for w in worker_bundles if w['config']['watch']['expected']['source_process_context']==context]
            terms=[t for t in termination_bundles if t['config']['watch']['expected']['source_process_context']==context]
            if len(workers)!=1 or len(terms)!=1:
                raise ValueError('SGLANG_NORMAL_TERMINATION_ANCESTRY_ORIGINALS_REQUIRED')
            reviews.append(review_termination_ancestry(bundle,worker_bundle=workers[0],termination_bundle=terms[0]))
        result['facts']['termination_execution_ancestry']=reviews
        result['missing']=sorted(set(result['missing'])|{g for v in reviews for g in v['missing']})
        result['observations']['activation_missing']['value']=list(result['missing'])
        result['observations']['activation_steps']['value'].append({
            'component':'source_termination_execution_ancestry','observations':reviews})
    result=_attach_selected_stderr(result,stderr,stderr_pipe_bundle)
    return _same_attempt_cleanup_correspondence(result,stderr,'normal_start')


def _review_episode(cli_envelope,*,preparation,case,error_original,worker_bundles,termination_bundles,exit_bundle,process_tree_bundle=None,worker_error_log_bundles=(),worker_exit_cohort_bundle=None):
    cli = parser_support.project_parser_support(cli_envelope, preparation=preparation,
        case=case, exit_bundle=exit_bundle)
    if case=='normal_start':
        cli['missing']=[gap for gap in cli['missing'] if gap!='independent_protected_same_cause_error_original']
        cli['observations']['activation_missing']['value']=list(cli['missing'])
    config = parser_support.prepare_parser_support_input(preparation,case)
    rows, _, _, _, _ = parser_support._rows(cli_envelope['records_raw'], config)
    parent_context = rows[0]['payload']['context']
    if (type(worker_bundles) not in (list, tuple) or len(worker_bundles) > 64
            or type(termination_bundles) not in (list, tuple) or len(termination_bundles) > 64):
        raise ValueError('SGLANG_CLI_EPISODE_COMPONENT_BOUND')
    missing = set(cli['missing'])
    error = _error_correspondence(error_original, preparation, parent_context, cli, rows) if error_original is not None else None
    if error is not None and error['same_actor_attempt_fixed_diagnostic_correspondence']:
        missing.discard('independent_protected_same_cause_error_original')
    if case=='configuration_parse_rejection':missing.add('actual_error_writer_sink_and_parent_worker_cause_link')
    else:
        # No rejection diagnostic is expected in a normal-start trial. This
        # removes only that case-specific expectation, not normal log/state
        # or inference/ready evidence required by the original component policy.
        missing.discard('independent_protected_same_cause_error_original')
        missing.update({'actual_normal_component_ready_state_and_log_correspondence',
            'actual_normal_inference_result_where_required'})
    workers = []; seen = set()
    for bundle in worker_bundles:
        cfg, receipt, envelope = _same_scope(bundle, preparation, cli['data_origin'])
        retained = startup_exit.project_startup_exit(envelope, config=cfg, receipt=receipt)
        summary = retained['facts']['historical_recording_summary']
        context = cfg['watch']['expected']['source_process_context']
        identity = canonical_json(context)
        if identity in seen: raise ValueError('SGLANG_CLI_EPISODE_DUPLICATE_WORKER')
        seen.add(identity)
        same_clock = bool(_context(context) and all(context[key] == parent_context[key] for key in
            ('boot_sha256', 'time_namespace', 'time_offsets_sha256')))
        roles = [] if summary is None else [role for role in summary['process_contexts']
            if role['source_verified'] and role['source_module'] in summary['source_modules_observed']
            and summary['observer_installations'].get(role['source_module']) is True
            and role['tp_rank'] is not None and role['pp_rank'] is not None
            and 'scheduler_rank_context_unverified' not in summary['gaps']]
        qualified = bool(retained['collection_usable'] and same_clock and roles)
        role_operations = {role['operation'] for role in roles}
        failed = [] if summary is None else [call for call in summary['calls']
            if call['source_pair_verified'] and call['phase'] == 'RAISE'
            and call['process_operation'] in role_operations]
        worker_fact={'context': deepcopy(context),'physical_process_identity':deepcopy(cfg['watch']['expected']),
            'original_sha256': retained['facts']['original_recording_sha256'],
            'receipt_sha256': cfg['receipt_sha256'], 'retained_collection': retained,
            'source_worker_roles': roles, 'same_clock_domain_as_cli': same_clock,
            'eligible_source_worker_role_observed': qualified, 'source_stage_raises': failed,
            'parent_cli_rejection_proves_worker_failure': False, 'failure_cause_link_verified': False}
        if case=='normal_start':
            from . import initialization,historical_cause
            if receipt['schema']==initialization.CAUSE_SCHEMA:
                # Recompute the existing source-pair/HMAC/retained-prefix
                # consumer. No raw messages/key or supplied review is needed.
                cause=historical_cause.review_historical_startup_cause(envelope,config=cfg,receipt=receipt)
                missing.update(cause['missing'])
                worker_fact['historical_caught_failure']=cause
                worker_fact['caught_failure_same_trial_worker_role_qualified']=bool(qualified and cause['historical_collection']['collection_usable'])
                worker_fact['source_process_returned_after_caught_failure_formatting']=any(
                    end['eligible_historical_source_pair'] and end['observed_return_meaning']=='returned_after_caught_exception_formatting'
                    for end in cause['source_function_exits'])
                worker_fact['process_function_return_proves_normal_boot']=False
                worker_fact['formatted_exception_proves_actual_log_sink_or_exit_cause']=False
        workers.append(worker_fact)
    terms = []; seen = set()
    for bundle in termination_bundles:
        cfg, receipt, envelope = _same_scope(bundle, preparation, cli['data_origin'])
        retained = armed_exit.project_armed_exit(envelope, config=cfg, receipt=receipt)
        if case=='normal_start':missing.update(retained['missing'])
        context = cfg['watch']['expected']['source_process_context']; identity = canonical_json(context)
        if identity in seen: raise ValueError('SGLANG_CLI_EPISODE_DUPLICATE_TERMINATION')
        seen.add(identity)
        context_matches = [worker for worker in workers if worker['context'] == context
            and worker['eligible_source_worker_role_observed']]
        role_matches = [worker for worker in context_matches
            if worker['physical_process_identity']==cfg['watch']['expected']]
        if context_matches and not role_matches:
            missing.add('worker_release_exit_source_physical_identity_unverified')
        summary = retained['facts']['historical_summary']
        release = [] if summary is None else [call for call in summary['calls']
            if call['point'] == 'Scheduler.release_host_resources' and call['phase'] == 'RETURN'
            and call['source_pair_verified'] and call['owner_class_qualified']]
        # A recorded release RAISE, a missing end and an absent call have
        # different meanings. Keep them even if independent collection failed;
        # only the unchanged retained/source/physical gates qualify the join.
        release_raises = [] if summary is None else [call for call in summary['calls']
            if call['point'] == 'Scheduler.release_host_resources' and call['phase'] == 'RAISE'
            and call['source_pair_verified'] and call['owner_class_qualified']]
        release_pending = [] if summary is None else [call for call in summary.get('pending_calls', [])
            if call['point'] == 'Scheduler.release_host_resources'
            and call['source_at_call_verified'] and call['owner_class_qualified']]
        if release_raises:missing.add('same_worker_source_release_raised')
        if release_pending:missing.add('same_worker_source_release_end_unobserved')
        eligible = bool(retained['collection_usable'] and len(role_matches) == 1)
        interval = retained['facts']['exit_between_monotonic_ns']
        ordered = [call for call in release if interval and call['finished_ns'] <= interval[1]]
        raises = role_matches[0]['source_stage_raises'] if len(role_matches) == 1 else []
        failure_order, order_total = _ordered_effect_pairs(raises, ordered)
        terms.append({'context': deepcopy(context),'physical_process_identity':deepcopy(cfg['watch']['expected']),
            'source_worker_context_matches':len(context_matches),
            'source_worker_physical_identity_matches':len(role_matches),
            'original_sha256': retained['facts']['original_recording_sha256'],
            'retained_collection': retained, 'same_source_worker_generation_observed': eligible,
            'source_release_returns': release, 'source_release_before_exit_upper': ordered,
            'source_release_raises': release_raises,
            'source_release_unclosed_calls': release_pending,
            'release_outcomes_original_sha256':retained['facts']['original_recording_sha256'],
            'release_outcomes_same_physical_worker_bound':bool(eligible),
            'recorded_release_exception_is_not_collection_error':bool(release_raises),
            'unclosed_release_call_is_not_a_recorded_exception':bool(release_pending),
            'release_outcomes_are_not_resource_effect_or_policy_violation':True,
            'stage_raise_then_release_pairs': failure_order,
            'stage_raise_then_release_pair_total': order_total,
            'stage_raise_then_release_pair_details_omitted': order_total-len(failure_order),
            'pre_exit_host_resources':_pre_exit_host_resources(envelope,cfg,retained,len(role_matches)==1),
            'independent_same_source_worker_kernel_exit_observed':bool(len(role_matches)==1
                and retained['facts']['independent_pidfd_exit_observed']),
            'same_worker_source_release_and_kernel_exit_observed': bool(eligible and ordered
                and retained['facts']['actual_OS_exit_interval_observed']),
            'temporal_order_is_not_cause': True, 'resource_reclamation_verified': False,
            'device_completion_verified': False, 'release_return_is_not_cleanup_effect': True})
    if not workers: missing.add('actual_source_worker_inventory_or_independent_absence_probe')
    if case=='normal_start' and any(worker['source_stage_raises'] for worker in workers):
        missing.add('same_attempt_worker_failure_log_and_actual_cause_correspondence')
    if workers and not all(worker['eligible_source_worker_role_observed'] for worker in workers):
        missing.add('actual_worker_source_role_or_retained_collection_unverified')
    if not terms: missing.add('same_worker_armed_exit_and_release_originals_where_claimed')
    if terms and not all(term['same_worker_source_release_and_kernel_exit_observed'] for term in terms):
        missing.add('same_worker_source_release_and_exit_link_unverified')
    missing.update({'original_OBS02_component_policy_and_Guard_result_consumer',
        'independent_worker_receipt_to_selected_PLAN_policy_binding',
        'independent_resource_effect_only_where_component_claims_cleanup'})
    facts = {'cli': cli, 'error_correspondence': error, 'worker_states': workers, 'termination_states': terms,
        'absent_worker_record_is_not_worker_absence': True, 'whole_component_scope_complete': False}
    if process_tree_bundle is not None:
        from .process_tree import project_process_tree
        if (case!='normal_start' or type(process_tree_bundle) is not dict or set(process_tree_bundle)!={'config','envelope'}):
            raise ValueError('SGLANG_NORMAL_PROCESS_TREE_BUNDLE_UNVERIFIED')
        tree_config,tree_envelope=process_tree_bundle['config'],process_tree_bundle['envelope']
        tree=project_process_tree(tree_envelope,config=tree_config)
        if (tree['data_origin']!=cli['data_origin'] or tree['version']!=preparation['version']
                or any(tree[key]!=preparation[key] for key in SCOPE)
                or tree_config['watch']['expected']['source_process_context']!=parent_context):
            raise ValueError('SGLANG_NORMAL_PROCESS_TREE_SCOPE_UNVERIFIED')
        matches=[]
        for row in tree['observed_descendants']:
            context=row['identity']['source_process_context']
            context_matches=[worker for worker in workers if worker['context']==context and worker['eligible_source_worker_role_observed']]
            role_matches=[worker for worker in context_matches if all(row['identity'][k]==v
                for k,v in worker['physical_process_identity'].items())]
            if context_matches and not role_matches:
                missing.add('worker_parent_snapshot_source_physical_identity_unverified')
            term_matches=[term for term in terms if term['context']==context
                and term['same_worker_source_release_and_kernel_exit_observed']]
            process_exits=[term for term in terms if term['context']==context
                and term['independent_same_source_worker_kernel_exit_observed']]
            snapshot_end=row['identity']['observed_finished_ns']
            ordered_releases=[]
            if len(term_matches)==1:
                interval=term_matches[0]['retained_collection']['facts']['exit_between_monotonic_ns']
                if interval and snapshot_end<=interval[0]:
                    ordered_releases=[call['operation'] for call in term_matches[0]['source_release_before_exit_upper']
                        if snapshot_end<=call['started_ns']]
            same_worker=bool(row['eligible_same_parent_snapshot_fact'] and len(role_matches)==1)
            snapshot_then_exit=bool(same_worker and len(process_exits)==1 and snapshot_end<=
                process_exits[0]['retained_collection']['facts']['exit_between_monotonic_ns'][0])
            matches.append({'context':deepcopy(context),'same_source_worker_role_and_parent_snapshot_observed':
                same_worker,'process_state':row['identity']['process_state'],
                'same_generation_snapshot_then_kernel_exit_observed':snapshot_then_exit,
                'same_generation_snapshot_then_source_release_and_kernel_exit_observed':bool(same_worker and ordered_releases),
                'source_release_operations_after_snapshot':ordered_releases,
                'snapshot_state_is_not_readiness_or_exit':True,'control_cause_or_resource_reclamation_verified':False})
        facts['independent_process_tree']={'review':tree,'source_worker_correspondences':matches,
            'empty_snapshot_does_not_exempt_missing_worker_originals':True}
        missing.update(tree['missing'])
    if worker_exit_cohort_bundle is not None:
        from . import worker_exit_cohort,worker_exit_cohort_evidence
        if case!='normal_start' or process_tree_bundle is None:
            raise ValueError('SGLANG_NORMAL_WORKER_EXIT_COHORT_TREE_REQUIRED')
        worker_exit_cohort_evidence._check(worker_exit_cohort_bundle)
        cohort=worker_exit_cohort_bundle['cohort']
        review=worker_exit_cohort.review_worker_exit_cohort(cohort,process_tree_bundle,
            worker_exit_cohort_bundle['receipt'],worker_exit_cohort_bundle['envelopes'])
        if (review['version']!=preparation['version'] or review['data_origin']!=cli['data_origin']
                or any(review[k]!=preparation[k] for k in SCOPE)):
            raise ValueError('SGLANG_NORMAL_WORKER_EXIT_COHORT_SCOPE_UNVERIFIED')
        # Private original bundles are archived separately. Observations carry
        # only existing qualified summaries, hashes, explicit selection/gaps.
        review.pop('termination_bundles')
        for index,row in enumerate(review['facts']):
            if row['retained_collection'] is not None and len([t for t in terms if t['context']==row['context']
                    and t['retained_collection']==row['retained_collection']])!=1:
                review['missing'].append('worker_exit_'+str(index)+'_original_not_in_episode_termination')
        facts['worker_exit_cohort']=review
        missing.update(review['missing'])
    if case=='normal_start':facts.update(normal_parser_return_is_not_worker_ready=True,
        independent_exit_is_not_device_cleanup=True,normal_inference_control_verified=False)
    if type(worker_error_log_bundles) not in (list,tuple) or len(worker_error_log_bundles)>16:
        raise ValueError('SGLANG_NORMAL_WORKER_ERROR_LOG_BOUND')
    if worker_error_log_bundles:
        from . import worker_error_log
        log_facts=[];seen=set()
        for bundle in worker_error_log_bundles:
            if case!='normal_start' or type(bundle) is not dict or set(bundle)!={'config','envelope'}:
                raise ValueError('SGLANG_NORMAL_WORKER_ERROR_LOG_BUNDLE_UNVERIFIED')
            config,envelope=bundle['config'],bundle['envelope']
            log=worker_error_log.project_worker_error_log(envelope,config=config)
            if (log['version']!=preparation['version'] or log['data_origin']!=cli['data_origin']
                    or any(log[k]!=preparation[k] for k in SCOPE)):
                raise ValueError('SGLANG_NORMAL_WORKER_ERROR_LOG_SCOPE_UNVERIFIED')
            identity=canonical_json(config['expected_context'])
            if identity in seen:raise ValueError('SGLANG_NORMAL_WORKER_ERROR_LOG_DUPLICATE_WORKER')
            seen.add(identity)
            matches=[worker for worker in worker_bundles
                if worker['config']['watch']['expected']['source_process_context']==config['expected_context']]
            joined=(worker_error_log.correlate_worker_error_log(envelope,config=config,worker_bundle=matches[0])
                if len(matches)==1 else None)
            missing.update(joined['missing'] if joined is not None else log['missing'])
            if joined is None:missing.add('worker_error_log_matching_source_worker_original_unobserved')
            # Same-actor formatting/filter metadata and an independent pidfd
            # exit interval are separate originals. Join them only after both
            # existing source/role/target/clock consumers qualify their facts.
            # Even a guaranteed temporal order is not a shutdown cause or an
            # observation of resource reclamation/primary log sink writes.
            exit_links=[]
            term_matches=[term for term in terms if term['context']==config['expected_context']]
            term=term_matches[0] if len(term_matches)==1 else None
            interval=None if term is None else term['retained_collection']['facts']['exit_between_monotonic_ns']
            for item in log['records']:
                links=[] if joined is None else [link for link in joined['correspondences']
                    if link['record_index']==item['record_index'] and link['record_sha256']==item['record_sha256']
                    and link['unique_source_formatted_error_to_logrecord_filter_correspondence']]
                qualified=bool(len(links)==1 and item['eligible_source_logrecord_filter_fact']
                    and term is not None and term['independent_same_source_worker_kernel_exit_observed'] and interval)
                exit_links.append({'record_index':item['record_index'],'record_sha256':item['record_sha256'],
                    'context':deepcopy(config['expected_context']),
                    'unique_source_formatted_error_to_logrecord_filter_correspondence':len(links)==1,
                    'source_formatter_operations':[] if len(links)!=1 else deepcopy(links[0]['matching_formatter_operations']),
                    'filter_observed_finished_ns':item['record']['observed_finished_ns'],
                    'exit_original_sha256':None if term is None else term['original_sha256'],
                    'exit_arm_sha256':None if term is None else term['retained_collection']['facts']['arm_sha256'],
                    'exit_between_monotonic_ns':deepcopy(interval),
                    'same_source_worker_filter_before_exit_lower_bound_observed':bool(qualified
                        and item['record']['observed_finished_ns']<=interval[0]),
                    'same_source_worker_filter_before_exit_upper_bound_observed':bool(qualified
                        and item['record']['observed_finished_ns']<=interval[1]),
                    'temporal_order_is_not_cause':True,'actual_termination_cause_verified':False,
                    'resource_reclamation_verified':False,'original_primary_log_sink_write_verified':False})
            log_facts.append({'log':log,'cause_correspondence':joined,
                'same_source_error_then_independent_exit_correspondences':exit_links,
                'original_primary_log_sink_write_verified':False,'filter_visit_is_not_resource_or_exit_cause':True})
        facts['worker_error_log_observations']=log_facts
    steps = [{'component': 'actual_source_cli_support', 'observations': cli['facts']}]
    for component, value in (('fixed_cli_error_correspondence', error), ('same_attempt_worker_states', workers),
            ('same_worker_release_exit', terms)):
        if value: steps.append({'component': component, 'observations': value})
    if 'independent_process_tree' in facts:
        steps.append({'component':'independent_selected_parent_process_snapshot','observations':facts['independent_process_tree']})
    if 'worker_error_log_observations' in facts:
        steps.append({'component':'source_worker_hash_only_error_log_records','observations':facts['worker_error_log_observations']})
    if 'worker_exit_cohort' in facts:
        steps.append({'component':'independent_selected_worker_exit_cohort','observations':facts['worker_exit_cohort']})
    return {'schema': ('guard-sglang-configuration-episode-review/1' if case=='configuration_parse_rejection'
            else 'guard-sglang-normal-startup-episode-review/1'), 'version': preparation['version'],
        'data_origin': cli['data_origin'], **{key: preparation[key] for key in startup_inputs.BINDINGS},
        'preparation_sha256': sha256_hex(canonical_json(preparation)), 'facts': facts, 'missing': sorted(missing),
        'observations': {'activation_steps': {'value': steps, 'collected': True},
            'activation_missing': {'value': sorted(missing), 'collected': True},
            'activation_violations': {'value': None, 'collected': False},
            'activation_scope_complete': {'value': False, 'collected': True}},
        'producer_authenticated': False, 'whole_check_verified': False}

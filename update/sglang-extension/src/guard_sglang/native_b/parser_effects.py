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


def review_configuration_episode(cli_envelope, *, preparation, error_original=None,
        worker_bundles=(), termination_bundles=(), exit_bundle=None):
    """Partial OBS02 EVD fields for one selected configuration rejection trial.

    Independent observer envelopes and raw records are input, not review dicts.
    Existing transport, source, actor, permission, prefix and clock gates apply.
    This never authorizes a trial, sends a signal, reads a live path or judges
    the full component policy. Main owns approved control and protected IO.
    """
    return _review_episode(cli_envelope,preparation=preparation,case='configuration_parse_rejection',
        error_original=error_original,worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle)


def review_normal_startup_episode(cli_envelope,*,preparation,worker_bundles=(),termination_bundles=(),exit_bundle=None,process_tree_bundle=None,worker_error_log_bundles=(),worker_exit_cohort_bundle=None):
    """Normal parser + independent worker/stop originals, without raw logs.

    This is not an inference normal-control result or worker/backend readiness.
    The existing worker role, source, retained FD, pidfd and clock gates apply.
    """
    return _review_episode(cli_envelope,preparation=preparation,case='normal_start',error_original=None,
        worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle,
        process_tree_bundle=process_tree_bundle,worker_error_log_bundles=worker_error_log_bundles,
        worker_exit_cohort_bundle=worker_exit_cohort_bundle)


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
        worker_fact={'context': deepcopy(context), 'original_sha256': retained['facts']['original_recording_sha256'],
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
        role_matches = [worker for worker in workers if worker['context'] == context
            and worker['eligible_source_worker_role_observed']]
        summary = retained['facts']['historical_summary']
        release = [] if summary is None else [call for call in summary['calls']
            if call['point'] == 'Scheduler.release_host_resources' and call['phase'] == 'RETURN'
            and call['source_pair_verified'] and call['owner_class_qualified']]
        eligible = bool(retained['collection_usable'] and len(role_matches) == 1)
        interval = retained['facts']['exit_between_monotonic_ns']
        ordered = [call for call in release if interval and call['finished_ns'] <= interval[1]]
        raises = role_matches[0]['source_stage_raises'] if len(role_matches) == 1 else []
        failure_order, order_total = _ordered_effect_pairs(raises, ordered)
        terms.append({'context': deepcopy(context), 'original_sha256': retained['facts']['original_recording_sha256'],
            'retained_collection': retained, 'same_source_worker_generation_observed': eligible,
            'source_release_returns': release, 'source_release_before_exit_upper': ordered,
            'stage_raise_then_release_pairs': failure_order,
            'stage_raise_then_release_pair_total': order_total,
            'stage_raise_then_release_pair_details_omitted': order_total-len(failure_order),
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
            role_matches=[worker for worker in workers if worker['context']==context and worker['eligible_source_worker_role_observed']]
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
            log_facts.append({'log':log,'cause_correspondence':joined,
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

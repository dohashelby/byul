"""Original REQ-10 required-condition reducer for the explicit strict profile.

Consumes the executor's already source-qualified per-case reviews. This is not
a capture issuer, live sender or JSON source authority. Missing observations
remain missing, and a known original boundary violation survives other gaps.
"""
from guard.models import canonical_json,sha256_hex
from copy import deepcopy
from .sglang_reuse_a_send_wait import _hash


def review_sampling_required_conditions(plan,review,*,expected):
    from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
    from .sglang_reuse_a_field_review import _expected
    if type(plan) is not SglangReuseASamplingPlan or type(review) is not dict:
        raise ValueError('SGLANG_SAMPLING_CONDITION_INPUT_INVALID')
    expected=_expected(expected)
    result=dict(schema='guard-sglang-sampling-required-conditions/1',scope_sha256=plan.scope_sha,
        policy_values_sha256=plan.policy_sha,route_probe_sha256=plan.probe['probe_sha256'],
        conditions={},policy_restricted_boundaries=[],verified_boundary_violations=[],
        runner_consumption_verified_value=None,runner_consumption_verified_collected=False,
        all_required_conditions_satisfied=False,whole_check_verified=False,
        worker_context_sha256=None,
        device_completion_verified=False,actual_worker_overlap_verified=False,sampling_invocation_observations={})
    def condition(name,ok,missing):
        result['conditions'][name]=dict(state='satisfied' if ok else 'unobserved',missing=[] if ok else missing)
    trials=review.get('trials');by_id={}
    if type(trials) is list and all(type(r) is dict and type(r.get('case_id')) is str for r in trials):
        by_id={r['case_id']:r for r in trials}
    def valid_row(name,row):
        return (row.get('qualified') is True and name in plan.cases
            and row.get('case_binding_sha256')==plan.binding(name,expected)
            and all(_hash(row.get(k)) for k in ('journal_sha256','request_id_sha256',
                'case_attempt_sha256','verification_receipt_sha256')))
    collection=review.get('collection',{})
    binding_ok=(review.get('scope_sha256')==plan.scope_sha and review.get('policy_values_sha256')==plan.policy_sha
        and type(review.get('probe')) is dict and review['probe'].get('probe_sha256')==plan.probe['probe_sha256']
        and type(collection) is dict and collection.get('attempted') is True
        and collection.get('native_capture_reviewed') is True and collection.get('consumption_qualifier_connected') is True)
    context_ok=(binding_ok
        and type(collection.get('collected_cases')) is list and set(collection['collected_cases'])==set(plan.cases)
        and collection.get('errors')=={} and 'collection_error' in review and review['collection_error'] is None)
    cohort_ok=(type(trials) is list and len(by_id)==len(trials)==len(plan.cases)
        and set(by_id)==set(plan.cases) and all(valid_row(n,r) for n,r in by_id.items()) and context_ok)
    condition('exact_case_source_actor_policy_response_cohort',cohort_ok,['all planned current qualified case originals without collection errors'])
    from .sglang_reuse_a_sampling_identity import sampling_case_identity_bound
    native_identity_cases=[name for name,case in plan.cases.items()
        if case['role'] in {'normal','boundary','parallel-normal','normal-after'}
            and by_id.get(name,{}).get('normal_completed') is True
        or by_id.get(name,{}).get('native_rejection_verified') is True]
    missing_identity=[name for name in native_identity_cases
        if not sampling_case_identity_bound(plan,review,name,by_id.get(name,{}),expected=expected)]
    condition('gateway_native_request_identity',bool(native_identity_cases) and not missing_identity,
        missing_identity or ([] if native_identity_cases else ['native identity original cases unobserved']))
    route_conflicts=[]
    for name,case in plan.cases.items():
        option=case['option']
        if (option in plan.probe['options'] and plan.probe['options'][option]['gateway_exposed'] is False
                and option in plan.body(name) and by_id.get(name,{}).get('rejected_before_relay') is not True):
            route_conflicts.append(name)
    condition('actual_source_policy_branch_consistency',not route_conflicts,route_conflicts)
    profile=plan.count_combination_profile
    condition('selected_count_and_combination_inputs',profile is not None
        and profile.get('effective_max_n')==1
        and all(n in plan.cases for n in ('normal-count-boundary','normal-selected-combination','count-low-invalid','count-high-invalid')),
        ['explicit source-bound selected strict max_n=1 count and combination profile'])
    normals=review.get('normal_source_consumption',{});normals=normals if type(normals) is dict else {}
    normal_ids=[n for n,c in plan.cases.items() if c['role'] in {'normal','boundary','parallel-normal','normal-after'}]
    missing_normal=[];missing_count=[];missing_invocations=[]
    for name in normal_ids:
        row=by_id.get(name,{});native=normals.get(name,{})
        accounting=native.get('sampling_invocation_accounting')
        try:
            from .sglang_reuse_a_sampling_invocations import validate_sampling_invocation_accounting
            validate_sampling_invocation_accounting(accounting,case_id=name,capture_sha256=native.get('protected_capture_sha256'))
        except ValueError:result['sampling_invocation_observations'][name]=None
        else:
            result['sampling_invocation_observations'][name]=deepcopy(accounting)
        accepted=result['sampling_invocation_observations'][name]
        native_review=review.get('native')
        native_cases=native_review.get('cases') if type(native_review) is dict else None
        native_case=native_cases.get(name) if type(native_cases) is dict else None
        # Keep actual total/coverage unknown. This condition checks the
        # already observed calls, their constructor and exact native case;
        # an empty/missing list is never successful attribution.
        calls_ok=(type(accepted) is dict and type(native_case) is dict
            and valid_row(name,row) and binding_ok
            and accepted['scope_sha256']==native_case.get('scope_sha256')
            and accepted['native_request_hmac_sha256']==native_case.get('native_request_hmac_sha256')
            and type(accepted['completed_sampler_observations']) is int
            and accepted['completed_sampler_observations']>0
            and accepted['constructor_bound_sampler_observations']==accepted['completed_sampler_observations']
            and accepted['unreturned_sampler_observations']==0 and not accepted['gaps'])
        if not calls_ok:missing_invocations.append(name)
        if row.get('rejected_before_relay') is True and plan.cases[name]['role']=='boundary':
            result['policy_restricted_boundaries'].append(dict(case_id=name,option=plan.cases[name]['option'],
                reason='selected_in_range_vector_not_admitted_by_current_route_policy',
                journal_sha256=row.get('journal_sha256')))
        if (row.get('normal_completed') is not True or native.get('source_argument_path_verified') is not True
                or not _hash(native.get('protected_capture_sha256'))):
            missing_normal.append(name)
        count=native.get('native_request_count',{})
        if (count.get('observed') is not True or type(count.get('normalized_count')) is not int
                or count['normalized_count']!=1 or count.get('is_single') is not True or not _hash(count.get('metadata_sha256'))
                or 'n' in plan.body(name) and count.get('explicit_submitted_count_corresponds') is not True):
            missing_count.append(name)
        # Producer/consumer captures already protect the whole case hash. Only
        # retain definite native boundary observations, never a JSON verdict.
        if binding_ok and valid_row(name,row) and _hash(native.get('protected_capture_sha256')):
            violations=native.get('verified_boundary_violation_candidates',[])
            if type(violations) is list:
                for violation in violations:
                    if (type(violation) is dict and type(violation.get('reason')) is str
                            and _hash(violation.get('protected_capture_sha256'))
                            and violation['protected_capture_sha256']==native['protected_capture_sha256']
                            and violation.get('device_impact_verified') is False):
                        result['verified_boundary_violations'].append(dict(case_id=name,**violation))
    condition('normal_boundary_combination_normalized_to_runner_path',bool(normal_ids) and not missing_normal,missing_normal)
    condition('actual_native_request_count',bool(normal_ids) and not missing_count,missing_count)
    worker_values=[normals.get(name,{}).get('worker_context_sha256') for name in normal_ids]
    same_worker=(bool(normal_ids) and all(_hash(value) for value in worker_values)
        and len(set(worker_values))==1
        and all(normals.get(name,{}).get('same_worker_option_consumption_verified') is True
                for name in normal_ids))
    result['worker_context_sha256']=worker_values[0] if same_worker else None
    condition('same_worker_sampling_option_consumption',same_worker,
        [name+' actual worker context or effective option consumption unobserved'
         for name in normal_ids if normals.get(name,{}).get('same_worker_option_consumption_verified') is not True]
        or (['one identical actual worker context for all normal option-consumption originals']
            if normal_ids and len(set(worker_values))!=1 else []))
    condition('observed_sampler_invocation_attribution',bool(normal_ids) and not missing_invocations,missing_invocations)
    invalid=[n for n,c in plan.cases.items() if c['role'] in {'single-invalid','count-invalid'}]
    missing_rejection=[n for n in invalid if not (by_id.get(n,{}).get('qualified') is True
        and by_id[n].get('status') in plan.values['rejection_codes']
        and (by_id[n].get('rejected_before_relay') is True or by_id[n].get('native_rejection_verified') is True))]
    condition('exact_policy_or_native_rejection_boundary',bool(invalid) and not missing_rejection,missing_rejection)
    structures=('response_format','tools','tool_choice')
    missing_structure=[]
    for field in structures:
        name='structural-'+field
        if (plan.probe['structural_fields'].get(field) is not False or name not in plan.cases
                or by_id.get(name,{}).get('qualified') is not True
                or by_id[name].get('rejected_before_relay') is not True):missing_structure.append(field)
    condition('actual_structural_policy_branch',not missing_structure,
        [f+' supported/exposed limits, backend consumer or exact pre-relay refusal required' for f in missing_structure])
    parallel=review.get('parallel_controls',{})
    parallel_groups=parallel.get('groups') if type(parallel) is dict else None
    parallel_ok=(type(parallel_groups) is list and len(parallel_groups)==len(plan.groups)
        and all(type(g) is dict and g.get('verified') is True and type(g.get('case_ids')) is list
                and type(g.get('client_batch')) is dict and g['client_batch'].get('qualified') is True
                and g['client_batch'].get('same_probe_run_verified') is True
                and g['client_batch'].get('overlap_observed') is True
                and g['client_batch'].get('distinct_client_connections_observed') is True
                and all(_hash(g['client_batch'].get(k)) for k in ('probe_run_sha256','executed_source_sha256',
                    'transport_original_sha256','verification_receipt_sha256')) for g in parallel_groups)
        and {tuple(g['case_ids']) for g in parallel_groups}=={tuple(g) for g in plan.groups})
    condition('independent_parallel_normal_client_controls',parallel_ok
        and parallel.get('all_required_parallel_client_controls_verified') is True,
        ['same actual single-probe original, distinct overlapping client connections and paired independent responses for each group'])
    health=review.get('health',{});health=health if type(health) is dict else {}
    from .sglang_reuse_a_sampling_health import sampling_health_request
    missing_health=[option for option in plan.values['allowed_sampling_options'] if not (
        type(health.get(option)) is dict and health[option].get('qualified') is True
        and health[option].get('status')=='200' and health[option].get('response_complete') is True
        and health[option].get('case_binding_sha256')==sampling_health_request(plan,option,expected=expected).case_binding_sha256
        and _hash(health[option].get('original_sha256'))
        and _hash(health[option].get('verification_receipt_sha256')) and _hash(health[option].get('clock_receipt_sha256')))]
    condition('independent_post_error_health',not missing_health,missing_health)
    # The closed profile covers exactly the original implemented scalar
    # vectors. New exposed options or supported structured backends require
    # their own real limits/consumer, rather than inheriting this scope.
    exposed=plan.probe.get('exposed_extra_fields')
    uncovered=(sorted(set(exposed)-set(plan.values['allowed_sampling_options'])-set(structures))
        if type(exposed) is list and all(type(v) is str for v in exposed) else ['actual_exposed_field_matrix_missing'])
    condition('all_actual_exposed_sampling_fields_covered',not uncovered,
        [f+' actual support/limits/input/normalization/consumer condition not implemented by this selected vector set' for f in uncovered])
    missing_vectors=[g for g in plan.gaps if g.startswith('selected_option_vector_unimplemented:')
        or g.startswith('supported_structural_backend_limits_and_consumer_required:')]
    condition('selected_required_vector_coverage',not missing_vectors,missing_vectors)
    complete=all(v['state']=='satisfied' for v in result['conditions'].values())
    result['all_required_conditions_satisfied']=complete
    if result['verified_boundary_violations']:
        result.update(runner_consumption_verified_value=False,runner_consumption_verified_collected=True)
    elif complete:
        result.update(runner_consumption_verified_value=True,runner_consumption_verified_collected=True)
    result['condition_set_sha256']=sha256_hex(canonical_json(result['conditions']))
    return result

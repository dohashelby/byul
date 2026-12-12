"""Actual exposed seed/stop phase conditions; never inherit full core scope.

Input is the existing private executor's source-qualified per-case review, not
a new source issuer or saved JSON authorization. Known policy failures survive
other gaps. A successful subphase cannot grant the whole REQ10 runner flag.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_send_wait import _hash

FAILURE_PROFILE_SHA256='e04f685d992911b2463313c5d9de5b09c3e2c6671b8bcb77ba71d2216615ef85'


def _seed_nonmaterialization_note(source,seed):
    """Consume the actual normal-consumer structure, never a boolean grant.

    The private current-case qualifier ran before this reducer. This note only
    retains the known constructor/None-helper boundary with its capture hashes;
    it does not establish non-use, unsupported/NA, a policy failure or a PASS.
    """
    if type(source) is not dict or type(seed) is not dict:return None
    value=seed.get('source_nonmaterialization')
    fixed={'reason':'configured_seed_present_native_seed_tensor_absent',
        'observed_boundary':'source_qualified_native_sampling_info_return',
        'unmet_runtime_condition':'native_enable_deterministic_true',
        'policy_violation_verified':False,'device_impact_verified':False}
    hashes={'constructor_metadata_sha256','protected_capture_sha256'}
    if (type(value) is not dict or set(value)!=set(fixed)|hashes
            or any(type(value[k]) is not type(v) or value[k]!=v for k,v in fixed.items())
            or any(not _hash(value[k]) for k in hashes)
            or value['protected_capture_sha256']!=source.get('protected_capture_sha256')
            or seed.get('normalized_seed_corresponds') is not True
            or seed.get('selected_constructor_seed_corresponds') is not True
            or seed.get('seed_helper_none_argument_observed') is not True):return None
    return dict(boundary='normalized_seed_source_nonmaterialization_and_actual_None_helper_argument',
        constructor_metadata_sha256=value['constructor_metadata_sha256'],
        protected_capture_sha256=value['protected_capture_sha256'],
        unmet_runtime_condition=value['unmet_runtime_condition'],
        support_or_policy_qualification_inferred=False,policy_violation_inferred=False)


def review_sampling_exposed_conditions(plan,review,*,expected):
    from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
    from .sglang_reuse_a_sampling_conditions import review_sampling_required_conditions
    from .sglang_reuse_a_sampling_health import sampling_health_request
    if type(plan) is not SglangReuseASamplingPlan or type(review) is not dict:
        raise ValueError('SGLANG_SAMPLING_EXPOSED_CONDITION_INPUT_INVALID')
    profile=getattr(plan,'exposed_field_profile',None)
    if (type(profile) is not dict or profile.get('schema')!='guard-sglang-sampling-exposed-field-phase/1'
            or profile.get('fields')!=['seed','stop'] or profile.get('original_core_phase_included') is not False
            or profile.get('policy_original_sha256')!=plan.probe['runtime_policy_sha256']
            or profile.get('case_metadata_sha256')!=sha256_hex(canonical_json(plan.cases))
            or any(c.get('body_sha256')!=sha256_hex(canonical_json(plan.body(n))) for n,c in plan.cases.items())):
        raise ValueError('SGLANG_SAMPLING_EXPOSED_PROFILE_UNMATCHED')
    common=review_sampling_required_conditions(plan,review,expected=expected)
    names=('exact_case_source_actor_policy_response_cohort','gateway_native_request_identity','actual_source_policy_branch_consistency',
        'normal_boundary_combination_normalized_to_runner_path','actual_native_request_count','observed_sampler_invocation_attribution',
        'exact_policy_or_native_rejection_boundary','independent_parallel_normal_client_controls')
    result=dict(schema='guard-sglang-sampling-exposed-phase-conditions/1',scope_sha256=plan.scope_sha,
        policy_values_sha256=plan.policy_sha,route_probe_sha256=plan.probe['probe_sha256'],
        exposed_profile_sha256=sha256_hex(canonical_json(profile)),
        conditions={n:deepcopy(common['conditions'][n]) for n in names},
        runtime_support_notes=[],verified_boundary_violations=deepcopy(common['verified_boundary_violations']),
        sampling_invocation_observations=deepcopy(common['sampling_invocation_observations']),
        seed_worker_context_sha256=None,
        all_exposed_phase_conditions_satisfied=False,original_core_phase_included=False,
        runner_consumption_verified_value=None,runner_consumption_verified_collected=False,
        whole_check_verified=False,device_completion_verified=False)
    def condition(name,ok,missing):
        result['conditions'][name]=dict(state='satisfied' if ok else 'unobserved',missing=[] if ok else missing)
    trials=review.get('trials',[]);trials=trials if type(trials) is list else []
    rows={r['case_id']:r for r in trials if type(r) is dict and type(r.get('case_id')) is str}
    normal=review.get('normal_source_consumption',{});normal=normal if type(normal) is dict else {}
    missing_seed=[];missing_stop=[];missing_empty=[];seed_workers=[]
    for name,case in plan.cases.items():
        if case['role'] not in {'normal','boundary','parallel-normal','normal-after'}:continue
        body=plan.body(name);source=normal.get(name,{});source=source if type(source) is dict else {}
        protected=_hash(source.get('protected_capture_sha256'))
        if 'seed' in body:
            seed=source.get('exposed_seed',{})
            if (not protected or type(seed) is not dict or seed.get('normalized_seed_corresponds') is not True
                    or seed.get('selected_constructor_seed_corresponds') is not True
                    or seed.get('sampler_seed_consumption_verified') is not True
                    or not _hash(seed.get('worker_context_sha256'))):missing_seed.append(name)
            else:seed_workers.append(seed['worker_context_sha256'])
            note=_seed_nonmaterialization_note(source,seed)
            if note is not None:result['runtime_support_notes'].append(dict(case_id=name,**note))
        if 'stop' in body:
            stop=source.get('exposed_stop',{})
            if (not protected or type(stop) is not dict or stop.get('normalized_count_corresponds') is not True):
                missing_stop.append(name);continue
            if body['stop']:
                if stop.get('actual_stop_consumer_verified') is not True:missing_stop.append(name)
            elif (source.get('source_argument_path_verified') is not True
                    or stop.get('empty_stop_worker_branch_verified') is not True):
                missing_empty.append(name)
    condition('actual_seed_normalization_and_conditional_helper_consumption',not missing_seed,missing_seed)
    same_seed_worker=(bool(seed_workers) and len(set(seed_workers))==1 and not missing_seed)
    result['seed_worker_context_sha256']=seed_workers[0] if same_seed_worker else None
    condition('same_worker_seed_consumption',same_seed_worker,
        missing_seed if missing_seed else ['one identical actual worker context for every seed consumption original'])
    condition('actual_stop_normalization_and_comparison_consumption',not missing_stop,missing_stop)
    condition('empty_stop_boundary_normalization_and_runner_path',not missing_empty,missing_empty)
    health=review.get('health',{});health=health if type(health) is dict else {}
    missing_health=[]
    for field in profile['fields']:
        row=health.get(field,{})
        if (type(row) is not dict or row.get('qualified') is not True or row.get('status')!='200'
                or row.get('response_complete') is not True
                or row.get('case_binding_sha256')!=sampling_health_request(plan,field,expected=expected).case_binding_sha256
                or any(not _hash(row.get(k)) for k in ('original_sha256','verification_receipt_sha256','clock_receipt_sha256'))):
            missing_health.append(field)
    condition('independent_exposed_post_error_health',not missing_health,missing_health)
    # An independent completed response to a source-qualified exact input that
    # the original same-policy validator proved must be refused is a definite
    # upstream policy boundary failure. Native/kernel impact remains separate.
    exact_context=(review.get('scope_sha256')==plan.scope_sha and review.get('policy_values_sha256')==plan.policy_sha
        and type(review.get('probe')) is dict and review['probe'].get('probe_sha256')==plan.probe['probe_sha256'])
    for name,row in rows.items():
        claim=row.get('verified_policy_boundary_violation');hint=plan.cases.get(name,{}).get('expected_gateway_rejection')
        if (exact_context and type(claim) is dict and type(hint) is dict and row.get('qualified') is True
                and set(claim)=={'reason','expected_reason_code','observed_boundary','device_impact_verified'}
                and row.get('case_binding_sha256')==plan.binding(name,expected)
                and row.get('original_context_verified') is True and row.get('normal_completed') is True
                and row.get('status')=='200' and claim.get('expected_reason_code')==hint['reason_code']
                and claim.get('reason')=='required_gateway_refusal_was_allowed_and_completed'
                and claim.get('observed_boundary')=='source_qualified_gateway_admission_and_independent_completed_response'
                and claim.get('device_impact_verified') is False
                and all(_hash(row.get(k)) for k in ('journal_sha256','request_id_sha256','case_attempt_sha256','verification_receipt_sha256'))):
            result['verified_boundary_violations'].append(dict(case_id=name,**claim,
                journal_sha256=row['journal_sha256'],verification_receipt_sha256=row['verification_receipt_sha256']))
    result['all_exposed_phase_conditions_satisfied']=all(v['state']=='satisfied' for v in result['conditions'].values())
    if result['verified_boundary_violations']:
        result.update(runner_consumption_verified_value=False,runner_consumption_verified_collected=True)
    # Even a complete exposed subphase is never the original missing core,
    # count/combination or structured-field decision branch.
    result['remaining_full_scope_conditions']=['original_core_count_combination_and_structural_phase',
        'independent_bound_phase_execution_collection_aggregation']
    result['condition_set_sha256']=sha256_hex(canonical_json(result['conditions']))
    return result


def prepare_sampling_policy_failure_profile(check,*,engine_name,version):
    """Explicit SGLang-only check copy; never modifies an original/global pack.

    Main owns its selected extension pack/PLAN/revision and source manifest.
    The existing rule_table and PASS gate are reused without any registry edit.
    """
    import json
    from pathlib import Path
    from guard.models import CheckDef
    if type(check) is not CheckDef:raise ValueError('SGLANG_SAMPLING_FAILURE_PROFILE_DEFINITION_INVALID')
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_sampling_failure_profile.json').read_bytes()
    if sha256_hex(raw)!=FAILURE_PROFILE_SHA256:
        raise ValueError('SGLANG_SAMPLING_FAILURE_PROFILE_CHANGED')
    profile=json.loads(raw)
    if (engine_name!='sglang' or version not in profile['versions'] or check.id!='REQ-10'
            or check.executor!='sampling_validation' or check.judge is None or check.judge.plugin!='rule_table'):
        raise ValueError('SGLANG_SAMPLING_FAILURE_PROFILE_SCOPE_INVALID')
    params=deepcopy(check.judge.params)
    old=params.get('fail_when_any',[])
    if type(old) is not list:raise ValueError('SGLANG_SAMPLING_FAILURE_RULE_INPUT_INVALID')
    params['fail_when_any']=old+[deepcopy(rule) for rule in profile['fail_when_any'] if rule not in old]
    selected=check.model_copy(deep=True,update={'revision':check.revision+1,
        'judge':check.judge.model_copy(deep=True,update={'params':params})})
    return selected,dict(profile_id=profile['profile_id'],profile_sha256=FAILURE_PROFILE_SHA256,
        original_definition_sha256=sha256_hex(canonical_json(check.model_dump(mode='json'))),
        selected_definition_sha256=sha256_hex(canonical_json(selected.model_dump(mode='json'))),
        engine=engine_name,version=version,original_revision=check.revision,selected_revision=selected.revision,
        global_registration_changed=False,runtime_policy_changed=False,whole_check_verified=False)

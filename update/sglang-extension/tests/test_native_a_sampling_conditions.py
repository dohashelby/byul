"""Declared reducer specimens plus real local validator/executor missing lane.

Positive reducer inputs below are hypothetical derived EXAMPLE reviews, not
captures/engine evidence. They cannot enter the protected live factory as JSON.
No actual policy, server, request transport or engine is changed or run.
"""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_sampling_conditions import review_sampling_required_conditions
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingPlan,SglangReuseASamplingTrialsExecutor,SglangReuseASamplingTrialCollector)
from guard_sglang.native_a.sglang_reuse_a_sampling_health import sampling_health_request
from test_native_a_sampling_count_profile import specimen,original as local_original
from test_native_a_sampling_trials import source_files,definition


def declared(tmp_path,version='0.5.23',*,expose_min=True):
    _,base,_,_,raw,expected,_=specimen(tmp_path,version)
    doc=json.loads(raw)
    if expose_min:
        # Separate OWN reducer specimen only; production EXAMPLE policy and
        # Runtime are immutable. A positive predicate must be testable without
        # treating the actual strict route's min_tokens denial as permission.
        doc['extra_fields']['min_tokens']=dict(mode='validate',type='integer',min=0,max=1)
        # Explicit hypothetical selected-only reducer input, not actual policy.
        doc['extra_fields'].pop('seed',None);doc['extra_fields'].pop('stop',None)
    raw=canonical_json(doc)
    plan=SglangReuseASamplingPlan(base.scope,base.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),include_count_and_combination=True)
    if expose_min:
        # Synthetic reducer input only. V3 exposes seed/stop even when the
        # policy omits them. Keep that real negative case separate below.
        assert set(plan.probe['exposed_extra_fields']) == {'temperature','top_p','min_tokens','seed','stop'}
        plan.probe = {**plan.probe, 'exposed_extra_fields': sorted(doc['extra_fields']),
                      'source_bytes_matched': False, 'schema': 'EXAMPLE-selected-only-reducer'}
        del plan.probe['probe_sha256']
        plan.probe['probe_sha256'] = sha256_hex(canonical_json(plan.probe))
    expected={**expected,'runtime_policy_sha256':sha256_hex(raw)}
    review=plan.public();review.update(trials=[],collection_error=None,normal_source_consumption={},health={})
    review['collection']=dict(attempted=True,collected_cases=list(plan.cases),errors={},native_capture_reviewed=True,
        consumption_qualifier_connected=True)
    for name,case in plan.cases.items():
        normal=case['role'] in {'normal','boundary','parallel-normal','normal-after'}
        restricted=(case['option'] in plan.probe['options'] and not plan.probe['options'][case['option']]['gateway_exposed']
            and case['option'] in plan.body(name))
        row=dict(case_id=name,qualified=True,case_binding_sha256=plan.binding(name,expected),
            journal_sha256=sha256_hex(('declared-journal-'+name).encode()),
            request_id_sha256=sha256_hex(('declared-request-'+name).encode()),
            case_attempt_sha256=sha256_hex(('declared-attempt-'+name).encode()),
            verification_receipt_sha256=sha256_hex(('declared-receipt-'+name).encode()),
            normal_completed=normal and not restricted,status='200' if normal and not restricted else '400',
            rejected_before_relay=not normal or restricted,native_rejection_verified=False)
        review['trials'].append(row)
        if normal:
            review['normal_source_consumption'][name]=dict(source_argument_path_verified=not restricted,
                protected_capture_sha256=sha256_hex(('declared-normal-'+name).encode()),
                native_request_count=dict(observed=not restricted,normalized_count=1 if not restricted else None,
                    is_single=True,metadata_sha256=sha256_hex(('declared-count-'+name).encode()),
                    explicit_submitted_count_corresponds=True if 'n' in plan.body(name) else None),
                verified_boundary_violation_candidates=[])
    review['parallel_controls']=dict(all_required_parallel_client_controls_verified=True,groups=[
        dict(case_ids=list(group),verified=True,client_batch=dict(qualified=True,same_probe_run_verified=True,
            overlap_observed=True,distinct_client_connections_observed=True,
            probe_run_sha256='a'*64,executed_source_sha256='b'*64,transport_original_sha256='c'*64,
            verification_receipt_sha256='d'*64)) for group in plan.groups])
    for option in plan.values['allowed_sampling_options']:
        review['health'][option]=dict(qualified=True,status='200',response_complete=True,
            case_binding_sha256=sampling_health_request(plan,option,expected=expected).case_binding_sha256,
            original_sha256='a'*64,verification_receipt_sha256='b'*64,clock_receipt_sha256='c'*64)
    from test_native_a_sampling_identity_condition import declared_identity_reviews
    declared_identity_reviews(plan,review)
    from test_native_a_sampling_call_conditions import add_declared_accounting,DECLARED_WORKER_SHA256
    add_declared_accounting(review)
    for row in review['normal_source_consumption'].values():
        row.update(worker_context_sha256=DECLARED_WORKER_SHA256,same_worker_option_consumption_verified=True)
    return plan,expected,review


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_all_original_required_predicates_can_close_only_together_without_claiming_field_or_device_qualification(version,tmp_path):
    plan,expected,review=declared(tmp_path,version)
    result=review_sampling_required_conditions(plan,review,expected=expected)
    assert result['all_required_conditions_satisfied'] and result['runner_consumption_verified_collected']
    assert result['runner_consumption_verified_value'] is True
    assert result['conditions']['same_worker_sampling_option_consumption']['state']=='satisfied'
    assert not result['whole_check_verified'] and not result['device_completion_verified']
    assert not result['actual_worker_overlap_verified']


@pytest.mark.parametrize('damage',['scope','policy','cohort','capture-flag','case-binding','missing-case','unqualified',
    'normal','native-count','count-metadata','explicit-n','worker','rejection','structural','parallel','overlap','connection',
    'group','health','health-clock','health-binding','source-consumption','error'])
def test_missing_full_required_condition_never_inherits_a_true_runner_flag_from_partial_helpers(damage,tmp_path):
    plan,expected,review=declared(tmp_path);normal=review['normal_source_consumption']['normal-count-boundary']
    if damage=='scope':review['scope_sha256']='0'*64
    elif damage=='policy':review['policy_values_sha256']='0'*64
    elif damage=='cohort':review['collection']['collected_cases'].pop()
    elif damage=='capture-flag':review['collection']['native_capture_reviewed']=False
    elif damage=='case-binding':review['trials'][0]['case_binding_sha256']='0'*64
    elif damage=='missing-case':review['trials'].pop()
    elif damage=='unqualified':review['trials'][0]['qualified']=False
    elif damage=='normal':review['trials'][0]['normal_completed']=False
    elif damage=='native-count':normal['native_request_count']['observed']=False
    elif damage=='count-metadata':normal['native_request_count']['metadata_sha256']=None
    elif damage=='explicit-n':normal['native_request_count']['explicit_submitted_count_corresponds']=None
    elif damage=='worker':normal['same_worker_option_consumption_verified']=False
    elif damage=='rejection':
        row=next(r for r in review['trials'] if plan.cases[r['case_id']]['role']=='single-invalid');row['rejected_before_relay']=False
    elif damage=='structural':next(r for r in review['trials'] if r['case_id']=='structural-tools')['rejected_before_relay']=False
    elif damage=='parallel':review['parallel_controls']['all_required_parallel_client_controls_verified']=False
    elif damage=='overlap':review['parallel_controls']['groups'][0]['client_batch']['overlap_observed']=False
    elif damage=='connection':review['parallel_controls']['groups'][0]['client_batch']['distinct_client_connections_observed']=False
    elif damage=='group':review['parallel_controls']['groups'].pop()
    elif damage=='health':review['health'].pop(plan.values['allowed_sampling_options'][0])
    elif damage=='health-clock':next(iter(review['health'].values()))['clock_receipt_sha256']=None
    elif damage=='health-binding':next(iter(review['health'].values()))['case_binding_sha256']='0'*64
    elif damage=='source-consumption':normal['protected_capture_sha256']=None
    else:review['collection_error']='DECLARED-EXAMPLE-MISSING'
    result=review_sampling_required_conditions(plan,review,expected=expected)
    assert not result['all_required_conditions_satisfied'] and not result['runner_consumption_verified_collected']
    assert result['runner_consumption_verified_value'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_current_strict_route_minimum_boundary_denial_is_not_silently_excluded_or_made_applicable(version,tmp_path):
    plan,expected,review=declared(tmp_path,version,expose_min=False)
    result=review_sampling_required_conditions(plan,review,expected=expected)
    assert result['policy_restricted_boundaries'] and any(r['option']=='min_tokens' for r in result['policy_restricted_boundaries'])
    assert set(plan.probe['exposed_extra_fields'])=={'seed','stop','temperature','top_p'}
    coverage=result['conditions']['all_actual_exposed_sampling_fields_covered']
    assert coverage['state']=='unobserved' and any(m.startswith('seed ') for m in coverage['missing']) and any(m.startswith('stop ') for m in coverage['missing'])
    assert not result['all_required_conditions_satisfied'] and not result['runner_consumption_verified_collected']
    assert 'min_tokens-boundary' in result['conditions']['normal_boundary_combination_normalized_to_runner_path']['missing']
    # A normal flag pasted onto the policy-denied vector cannot close it.
    row=next(r for r in review['trials'] if r['case_id']=='min_tokens-boundary');row.update(normal_completed=True,rejected_before_relay=False)
    assert review_sampling_required_conditions(plan,review,expected=expected)['conditions']['actual_source_policy_branch_consistency']['state']=='unobserved'


@pytest.mark.parametrize('damage',['none','other-capture','wrong-scope'])
def test_known_source_boundary_violation_survives_other_missing_evidence_but_unmatched_claim_does_not(damage,tmp_path):
    plan,expected,review=declared(tmp_path);native=review['normal_source_consumption']['normal-count-boundary']
    native['verified_boundary_violation_candidates']=[dict(reason='actual_native_request_count_exceeds_selected_policy',
        protected_capture_sha256=native['protected_capture_sha256'],device_impact_verified=False)]
    review['health']={};review['collection_error']='OTHER-CASE-MISSING'
    if damage=='other-capture':native['verified_boundary_violation_candidates'][0]['protected_capture_sha256']='0'*64
    elif damage=='wrong-scope':review['scope_sha256']='0'*64
    result=review_sampling_required_conditions(plan,review,expected=expected)
    assert result['runner_consumption_verified_collected']==(damage=='none')
    assert result['runner_consumption_verified_value'] is (False if damage=='none' else None)
    assert not result['all_required_conditions_satisfied'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_executor_records_missing_real_native_and_clock_producers_in_original_observation_and_review(version,tmp_path):
    plan,expected,review=declared(tmp_path,version,expose_min=False)
    # Use real Runtime validator/record construction, only own in-memory bodies.
    _,actual,_,state,raw,old_expected,target=specimen(tmp_path,version)
    sent=[]
    def send(request):
        sent.append(request.case_id);original=local_original(tmp_path,actual,state,old_expected,target,request.case_id)
        rid=sha256_hex(request.case_id.encode())[:32];rows=[json.loads(line) for line in original.journal.splitlines()]
        for row in rows:row['request_id']=row['upstream_request_id']=rid
        journal=b'\n'.join(canonical_json(row) for row in rows)
        cap=replace(original.capture,journal_sha256=sha256_hex(journal),request_id_sha256=sha256_hex(rid.encode()),
            case_attempt_sha256=sha256_hex(('attempt-'+request.case_id).encode()),
            verification_receipt_sha256=sha256_hex(('source-'+request.case_id).encode()))
        return replace(original,journal=journal,capture=cap)
    collector=SglangReuseASamplingTrialCollector(expected=old_expected,send_case=send)
    executor=SglangReuseASamplingTrialsExecutor(actual.scope,policy_values_sha256=actual.policy_sha,model_alias='owned-model',
        policy_original=raw,installed_gateway_files=source_files(),expected=old_expected,collector=collector,
        include_count_and_combination=True,local_example=True)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(actual.scope['environment_ref']))
    draft=executor.run(definition(),env,actual.values,None,tmp_path/'draft')
    assert len(sent)==len(set(sent))==len(actual.cases)
    assert draft.data_origin==DataOrigin.EXAMPLE and not draft.observations['runner_consumption_verified'].collected
    result=json.loads(draft.artifacts[0].path.read_bytes())['required_conditions']
    assert result['runner_consumption_verified_value'] is None and result['policy_restricted_boundaries']
    assert not result['whole_check_verified']


def test_different_collector_actor_or_policy_fails_before_any_sender_callback(tmp_path):
    _,plan,_,_,raw,expected,_=specimen(tmp_path);sent=[]
    collector=SglangReuseASamplingTrialCollector(expected={**expected,'principal_sha256':'0'*64},send_case=lambda r:sent.append(r))
    with pytest.raises(ValueError,match='COLLECTOR_ACTOR_POLICY_SCOPE_MISMATCH'):
        SglangReuseASamplingTrialsExecutor(plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',
            policy_original=raw,installed_gateway_files=source_files(),expected=expected,collector=collector,include_count_and_combination=True)
    assert sent==[]

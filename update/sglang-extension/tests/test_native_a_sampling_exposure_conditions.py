"""Declared predicate originals, original Guard report and bounded parser tests.

No actual sender/Runtime store, engine request, failure injection or GPU proof.
"""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import review_sampling_exposed_conditions
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import review_sampling_case,SglangReuseASamplingTrialsExecutor
from guard_sglang.native_a.sglang_reuse_a_sampling_health import sampling_health_request
from test_native_a_sampling_exposure_inputs import phase


def declared(tmp_path,version='0.5.23'):
    base,plan,prepared,raw,expected,validator=phase(tmp_path,version)
    review=plan.public();review.update(trials=[],collection_error=None,normal_source_consumption={},health={})
    review['collection']=dict(attempted=True,collected_cases=list(plan.cases),errors={},native_capture_reviewed=True,
        consumption_qualifier_connected=True)
    for name,case in plan.cases.items():
        normal='expected_gateway_rejection' not in case
        review['trials'].append(dict(case_id=name,qualified=True,original_context_verified=True,
            case_binding_sha256=plan.binding(name,expected),journal_sha256=sha256_hex(('EXAMPLE-journal-'+name).encode()),
            request_id_sha256=sha256_hex(name.encode()),case_attempt_sha256='1'*64,verification_receipt_sha256='2'*64,
            normal_completed=normal,status='200' if normal else '400',rejected_before_relay=not normal,native_rejection_verified=False))
        if normal:
            body=plan.body(name)
            review['normal_source_consumption'][name]=dict(source_argument_path_verified=True,protected_capture_sha256='3'*64,
                native_request_count=dict(observed=True,normalized_count=1,is_single=True,metadata_sha256='4'*64,
                    explicit_submitted_count_corresponds=None),verified_boundary_violation_candidates=[],
                exposed_seed=dict(normalized_seed_corresponds=True,selected_constructor_seed_corresponds=True,
                    sampler_seed_consumption_verified=True,source_nonmaterialization=False,seed_helper_none_argument_observed=False),
                exposed_stop=dict(normalized_count_corresponds=True,actual_stop_consumer_verified=bool(body.get('stop')),
                    empty_stop_worker_branch_verified=body.get('stop')==[]))
    review['parallel_controls']=dict(all_required_parallel_client_controls_verified=True,groups=[
        dict(case_ids=list(group),verified=True,client_batch=dict(qualified=True,same_probe_run_verified=True,
            overlap_observed=True,distinct_client_connections_observed=True,probe_run_sha256='a'*64,
            executed_source_sha256='b'*64,transport_original_sha256='c'*64,verification_receipt_sha256='d'*64)) for group in plan.groups])
    for field in ('seed','stop'):
        review['health'][field]=dict(qualified=True,status='200',response_complete=True,
            case_binding_sha256=sampling_health_request(plan,field,expected=expected).case_binding_sha256,
            original_sha256='5'*64,verification_receipt_sha256='6'*64,clock_receipt_sha256='7'*64)
    from test_native_a_sampling_identity_condition import declared_identity_reviews
    declared_identity_reviews(plan,review)
    from test_native_a_sampling_call_conditions import add_declared_accounting,DECLARED_WORKER_SHA256
    add_declared_accounting(review)
    for name,row in review['normal_source_consumption'].items():
        row.update(worker_context_sha256=DECLARED_WORKER_SHA256,same_worker_option_consumption_verified=True)
        if 'seed' in plan.body(name):
            row['exposed_seed']['worker_context_sha256']=DECLARED_WORKER_SHA256
    return plan,expected,review,raw,validator


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_complete_declared_exposed_predicates_still_do_not_grant_missing_core_or_whole_runner_flag(version,tmp_path):
    plan,expected,review,*_=declared(tmp_path,version)
    result=review_sampling_exposed_conditions(plan,review,expected=expected)
    assert result['all_exposed_phase_conditions_satisfied']
    assert result['conditions']['same_worker_seed_consumption']['state']=='satisfied'
    assert result['runner_consumption_verified_value'] is None and not result['runner_consumption_verified_collected']
    assert not result['original_core_phase_included'] and not result['whole_check_verified']
    assert 'original_core_count_combination_and_structural_phase' in result['remaining_full_scope_conditions']


@pytest.mark.parametrize('damage',['seed','None-seed','worker','stop','empty-stop','health','parallel','row','scope','source','profile','body'])
def test_missing_real_normalization_helper_receiver_or_phase_original_never_closes_condition(damage,tmp_path):
    plan,expected,review,*_=declared(tmp_path)
    if damage=='seed':review['normal_source_consumption']['seed-normal-boundary']['exposed_seed']['sampler_seed_consumption_verified']=False
    elif damage=='worker':
        review['normal_source_consumption']['seed-normal-boundary']['exposed_seed']['worker_context_sha256']=None
    elif damage=='None-seed':
        seed=review['normal_source_consumption']['seed-normal-boundary']['exposed_seed']
        seed.update(sampler_seed_consumption_verified=False,source_nonmaterialization=dict(
            reason='configured_seed_present_native_seed_tensor_absent',
            observed_boundary='source_qualified_native_sampling_info_return',
            constructor_metadata_sha256='4'*64,protected_capture_sha256='3'*64,
            unmet_runtime_condition='native_enable_deterministic_true',
            policy_violation_verified=False,device_impact_verified=False),seed_helper_none_argument_observed=True)
    elif damage=='stop':review['normal_source_consumption']['stop-count-length-boundary']['exposed_stop']['actual_stop_consumer_verified']=False
    elif damage=='empty-stop':review['normal_source_consumption']['stop-empty-boundary']['source_argument_path_verified']=False
    elif damage=='health':review['health'].pop('stop')
    elif damage=='parallel':review['parallel_controls']['groups'][0]['client_batch']['overlap_observed']=False
    elif damage=='row':review['trials'][0]['case_binding_sha256']='0'*64
    elif damage=='scope':review['scope_sha256']='0'*64
    elif damage=='source':review['normal_source_consumption']['seed-normal-boundary']['protected_capture_sha256']=None
    elif damage=='profile':plan.exposed_field_profile['original_core_phase_included']=True
    else:plan._bodies['seed-normal-boundary']['seed']=123
    if damage in {'profile','body'}:
        with pytest.raises(ValueError):review_sampling_exposed_conditions(plan,review,expected=expected)
    else:
        result=review_sampling_exposed_conditions(plan,review,expected=expected)
        assert not result['all_exposed_phase_conditions_satisfied'] and not result['runner_consumption_verified_collected']
        if damage=='None-seed':
            assert len(result['runtime_support_notes'])==1
            assert not result['runtime_support_notes'][0]['policy_violation_inferred']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('qualified',[True,False])
def test_independent_source_bound_policy_refusal_contradiction_is_kept_without_native_or_other_phase_completion(version,qualified,tmp_path):
    plan,expected,review,*_=declared(tmp_path,version)
    name='seed-low-invalid';row=next(r for r in review['trials'] if r['case_id']==name)
    row.update(qualified=qualified,normal_completed=True,status='200',rejected_before_relay=False,
        verified_policy_boundary_violation=dict(reason='required_gateway_refusal_was_allowed_and_completed',
            expected_reason_code=plan.cases[name]['expected_gateway_rejection']['reason_code'],
            observed_boundary='source_qualified_gateway_admission_and_independent_completed_response',device_impact_verified=False))
    review['collection']['native_capture_reviewed']=False;review['health']={}
    result=review_sampling_exposed_conditions(plan,review,expected=expected)
    assert bool(result['verified_boundary_violations']) is qualified
    assert result['runner_consumption_verified_collected'] is qualified
    assert result['runner_consumption_verified_value'] is (False if qualified else None)
    assert not result['all_exposed_phase_conditions_satisfied']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_parser_only_records_contradiction_with_current_source_actor_target_policy_and_complete_body(version,tmp_path):
    from test_native_a_sampling_live_target import specimen
    plan,expected,review,*_=declared(tmp_path,version)
    _,_,mode,_,original=specimen(tmp_path,version)
    rows=[json.loads(line) for line in original.journal.splitlines()]
    for row in rows:
        row['target']={'instance_id':'EXAMPLE'}
        row['policy']['sha256']=expected['runtime_policy_sha256']
    raw=b'\n'.join(canonical_json(r) for r in rows);name='seed-low-invalid'
    cap=replace(original.capture,case_binding_sha256=plan.binding(name,expected),journal_sha256=sha256_hex(raw))
    original=replace(original,journal=raw,capture=cap,response_capture=replace(original.response_capture,case_binding_sha256=cap.case_binding_sha256))
    result=review_sampling_case(plan,name,original,expected=expected)
    assert result['qualified'] and result['normal_completed'] and result['status']=='200'
    assert result['verified_policy_boundary_violation']['device_impact_verified'] is False
    missing=review_sampling_case(plan,name,replace(original,capture=None),expected=expected)
    assert not missing['qualified'] and 'verified_policy_boundary_violation' not in missing
    altered=deepcopy(rows);altered[0]['auth']['principal_id']='OTHER-EXAMPLE'
    changed=b'\n'.join(canonical_json(r) for r in altered)
    mismatch=review_sampling_case(plan,name,replace(original,journal=changed,
        capture=replace(cap,journal_sha256=sha256_hex(changed))),expected=expected)
    assert not mismatch['qualified'] and 'verified_policy_boundary_violation' not in mismatch


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('contradiction',[False,True])
@pytest.mark.parametrize('selected_profile',[False,True])
def test_exposed_executor_original_Guard_EVD_RES_RPT_keeps_missing_evidence_and_known_policy_failure_separate(version,contradiction,selected_profile,tmp_path):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow,DataOrigin
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    from test_native_a_sampling_trials import definition,source_files
    planned,expected,review,raw,validator=declared(tmp_path,version)
    check=definition()
    if selected_profile:
        from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import prepare_sampling_policy_failure_profile
        check,profile_receipt=prepare_sampling_policy_failure_profile(check,engine_name='sglang',version=version)
    pack=Pack(manifest=dict(pack_id='PACK-A-EXPOSED-EXAMPLE',revision=1,engines=['sglang'],
        checks=['REQ-10'],files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-10':check})
    env=Environment(id='ENV-A-EXPOSED-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    policy=Policy(id='POL-A-EXPOSED-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
        values={'REQ-10':planned.values}).seal()
    official=Plan(id='PLAN-A-EXPOSED-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':policy.ref(),'environments':[env.ref()]},inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-10',check_revision=check.revision,applicability='UNDETERMINED',
            reason='Own original evidence plumbing test only',selected=True,priority='HIGH')]).seal()
    scope=deepcopy(planned.scope);scope.update(plan_ref=official.ref().model_dump(mode='json'),
        policy_ref=policy.ref().model_dump(mode='json'),environment_ref=env.ref().model_dump(mode='json'),
        attempt_id='EXAMPLE-exposed')
    def collect(actual):
        if not contradiction:return {}
        from test_native_a_sampling_live_target import specimen
        _,_,mode,_,original=specimen(tmp_path,version)
        rows=[json.loads(line) for line in original.journal.splitlines()]
        for row in rows:
            row['target']={'instance_id':'EXAMPLE'};row['policy']['sha256']=expected['runtime_policy_sha256']
        wire=b'\n'.join(canonical_json(r) for r in rows);name='seed-low-invalid'
        cap=replace(original.capture,case_binding_sha256=actual.binding(name,expected),journal_sha256=sha256_hex(wire))
        return {name:replace(original,journal=wire,capture=cap,
            response_capture=replace(original.response_capture,case_binding_sha256=cap.case_binding_sha256))}
    executor=SglangReuseASamplingTrialsExecutor(scope,policy_values_sha256=planned.policy_sha,
        model_alias='owned-model',policy_original=raw,installed_gateway_files=source_files(),expected=expected,
        collector=collect,local_example=True,exposed_field_phase=True,policy_validator=validator)
    draft=executor.run(check,env,planned.values,None,tmp_path/'draft')
    parsed=json.loads(draft.artifacts[0].path.read_bytes())
    assert 'exposed_required_conditions' in parsed
    assert not parsed['exposed_required_conditions']['all_exposed_phase_conditions_satisfied']
    assert draft.observations['runner_consumption_verified'].collected is contradiction
    if contradiction:assert draft.observations['runner_consumption_verified'].value is False
    store=Store(tmp_path/'store')
    for obj in (env,policy,official):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evidence=Evidence(id='EVD-A-EXPOSED-EXAMPLE',data_origin=draft.data_origin,plan=official.ref(),check_id='REQ-10',
        side='single',environment=env.ref(),execution=dict(status=draft.status,attempt_id='EXAMPLE-exposed',
            executor=dict(name=executor.name,version=executor.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evidence)
    result=judge_evidence(check,evidence,policy,utcnow(),plan=official);store.put(result)
    report=build_report(store,pack,official,as_of=result.as_of,attempt_id='EXAMPLE-exposed',evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL'
    if not contradiction:
        assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
        assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    elif selected_profile:
        assert parsed['exposed_required_conditions']['verified_boundary_violations']
        assert 'CONFIRMED_VIOLATION' in result.security_failure_tags
    else:
        # Observed limitation of the unchanged original PASS-only rule table,
        # retained explicitly; no common rule/classification was rewritten.
        assert parsed['exposed_required_conditions']['verified_boundary_violations']
        assert 'CONDITIONS_UNMET' in result.security_failure_tags
        assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert report.execution_attempt_id=='EXAMPLE-exposed' and evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_SGLang_profile_changes_only_new_revision_and_original_fail_predicate(version):
    from test_native_a_sampling_trials import definition
    from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import prepare_sampling_policy_failure_profile
    check=definition();original=canonical_json(check.model_dump(mode='json'))
    selected,receipt=prepare_sampling_policy_failure_profile(check,engine_name='sglang',version=version)
    assert canonical_json(check.model_dump(mode='json'))==original
    assert selected.revision==check.revision+1 and selected.id==check.id
    expected=check.model_dump(mode='json');actual=selected.model_dump(mode='json')
    actual['revision']=expected['revision'];actual['judge']['params'].pop('fail_when_any')
    assert actual==expected and not receipt['runtime_policy_changed']
    assert selected.required_observations==check.required_observations and selected.challenge_steps==check.challenge_steps
    for engine,bad_version in [('vllm',version),('sglang','0.5.24')]:
        with pytest.raises(ValueError):prepare_sampling_policy_failure_profile(check,engine_name=engine,version=bad_version)

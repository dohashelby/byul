"""Declared EXAMPLE phase composition, no installed actor or engine evidence."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json,types
import pytest
from guard.models import canonical_json,sha256_hex,ExecStatus,DataOrigin
from guard.executors.base import EvidenceDraft,DraftArtifact
from guard_sglang.native_a.sglang_reuse_a_sampling_phases import (
    review_sampling_phase_pair,SglangReuseASamplingPhasedExecutor,
    SglangReuseASamplingPhaseLease,SglangReuseASamplingPhaseSeal,_lease,_seal)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingPlan,SglangReuseASamplingTrialsExecutor,SglangReuseASamplingTrialCollector,
    prepare_strict_sampling_cohort)
from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_inputs import prepare_sampling_exposure_phase
from guard_sglang.native_a.sglang_reuse_a_sampling_health import sampling_health_request
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_sampling_trials import source_files,definition
from test_native_a_sampling_conditions import declared as core_declared
from test_native_a_sampling_exposure_conditions import declared as exposed_declared


def pair(tmp_path,version='0.5.23',*,expose_min=True):
    left=tmp_path/'core';right=tmp_path/'exposed';left.mkdir();right.mkdir()
    old_core,expected,a=core_declared(left,version,expose_min=expose_min)
    old_exposed,_,b,exposed_raw,validator=exposed_declared(right,version)
    # Hypothetical reducer-only profile combines these own normal fixtures.
    # No production policy is edited or activated.
    raw=json.loads(exposed_raw)
    if expose_min:raw['extra_fields']['min_tokens']=dict(mode='validate',type='integer',min=0,max=1)
    raw=canonical_json(raw);expected={**expected,'runtime_policy_sha256':sha256_hex(raw)}
    scope=deepcopy(old_core.scope);scope['attempt_id']='OWNED-core-phase'
    core=SglangReuseASamplingPlan(scope,old_core.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),include_count_and_combination=True)
    scope=deepcopy(scope);scope['attempt_id']='OWNED-exposed-phase'
    exposed=prepare_sampling_exposure_phase(scope,core.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),policy_validator=validator)
    for plan,review in ((core,a),(exposed,b)):
        review.update(plan.public())
        assert {r['case_id'] for r in review['trials']}==set(plan.cases)
        for row in review['trials']:row['case_binding_sha256']=plan.binding(row['case_id'],expected)
        for field,row in review['health'].items():
            row['case_binding_sha256']=sampling_health_request(plan,field,expected=expected).case_binding_sha256
        review['native']={**review.get('native',{}),'original_pair':{'OWNED-EXAMPLE-pair':sha256_hex(plan.scope['attempt_id'].encode())}}
        from test_native_a_sampling_identity_condition import declared_identity_reviews
        declared_identity_reviews(plan,review)
        from test_native_a_sampling_call_conditions import add_declared_accounting
        add_declared_accounting(review)
    return core,a,exposed,b,expected,raw,validator


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_two_partial_stages_close_only_the_matching_original_condition_set(version,tmp_path):
    core,a,exposed,b,expected,*_=pair(tmp_path,version)
    from guard_sglang.native_a.sglang_reuse_a_sampling_conditions import review_sampling_required_conditions
    partial=review_sampling_required_conditions(core,a,expected=expected)
    assert not partial['all_required_conditions_satisfied']
    assert partial['conditions']['all_actual_exposed_sampling_fields_covered']['state']=='unobserved'
    joined=review_sampling_phase_pair(core,a,exposed,b,expected=expected)
    assert joined['all_required_conditions_satisfied'] and joined['runner_consumption_verified_value'] is True
    assert joined['runner_consumption_verified_collected']
    assert joined['conditions']['core/same_worker_option_and_seed_consumption']['state']=='satisfied'
    assert not joined['whole_check_verified'] and not joined['device_completion_verified']
    assert not joined['producer_authenticated']


@pytest.mark.parametrize('damage',['version','attempt','target','source','PLAN','actor','policy','model','probe','extra','core-native','empty-worker','seed','worker','count'])
def test_foreign_context_or_any_required_gap_cannot_be_closed_by_other_phase(damage,tmp_path):
    core,a,exposed,b,expected,*_=pair(tmp_path)
    if damage=='version':exposed.scope['version']='0.5.22'
    elif damage=='attempt':exposed.scope['attempt_id']=core.scope['attempt_id']
    elif damage=='target':exposed.scope['target_sha256']='0'*64
    elif damage=='source':exposed.scope['source_manifest_sha256']='0'*64
    elif damage=='PLAN':exposed.scope['plan_ref']['sha256']='0'*64
    elif damage=='actor':expected['principal_sha256']='0'*64
    elif damage=='policy':expected['runtime_policy_sha256']='0'*64
    elif damage=='model':exposed._bodies[next(iter(exposed.cases))]['model']='other-owned-model'
    elif damage=='probe':exposed.probe['gateway_catalog_sha256']='0'*64
    elif damage=='extra':
        core.probe['exposed_extra_fields'].append('uncovered');exposed.probe['exposed_extra_fields'].append('uncovered')
    elif damage=='core-native':a['normal_source_consumption']['normal-before']['source_argument_path_verified']=False
    elif damage=='empty-worker':b['normal_source_consumption']['stop-empty-boundary']['exposed_stop']['empty_stop_worker_branch_verified']=False
    elif damage=='seed':b['normal_source_consumption']['seed-normal-boundary']['exposed_seed']['sampler_seed_consumption_verified']=False
    elif damage=='worker':b['normal_source_consumption']['seed-normal-boundary']['exposed_seed']['worker_context_sha256']='0'*64
    else:a['normal_source_consumption']['normal-count-boundary']['native_request_count']['normalized_count']=2
    if damage in {'version','attempt','target','source','PLAN','policy','model','probe'}:
        with pytest.raises(ValueError):review_sampling_phase_pair(core,a,exposed,b,expected=expected)
    else:
        result=review_sampling_phase_pair(core,a,exposed,b,expected=expected)
        assert not result['all_required_conditions_satisfied'] and not result['runner_consumption_verified_collected']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_core_option_and_exposed_seed_originals_must_share_one_actual_worker_context(version,tmp_path):
    core,a,exposed,b,expected,*_=pair(tmp_path,version)
    b['normal_source_consumption']['seed-normal-boundary']['exposed_seed']['worker_context_sha256']='f'*64
    result=review_sampling_phase_pair(core,a,exposed,b,expected=expected)
    assert result['conditions']['core/same_worker_option_and_seed_consumption']['state']=='unobserved'
    assert not result['all_required_conditions_satisfied']
    assert result['runner_consumption_verified_value'] is None and not result['runner_consumption_verified_collected']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_definite_policy_refusal_contradiction_survives_unobserved_seed_and_core(version,tmp_path):
    core,a,exposed,b,expected,*_=pair(tmp_path,version)
    a['collection']['errors']={'OWNED':'missing'};b['normal_source_consumption']={}
    name='seed-low-invalid';row=next(r for r in b['trials'] if r['case_id']==name)
    row.update(normal_completed=True,status='200',rejected_before_relay=False,original_context_verified=True,
        verified_policy_boundary_violation=dict(reason='required_gateway_refusal_was_allowed_and_completed',
            expected_reason_code=exposed.cases[name]['expected_gateway_rejection']['reason_code'],
            observed_boundary='source_qualified_gateway_admission_and_independent_completed_response',device_impact_verified=False))
    joined=review_sampling_phase_pair(core,a,exposed,b,expected=expected)
    assert not joined['all_required_conditions_satisfied']
    assert joined['runner_consumption_verified_collected'] and joined['runner_consumption_verified_value'] is False
    assert joined['known_gateway_policy_boundary_failure'] and not joined['whole_check_verified']


def coordinator(tmp_path,version,*,broken=None,environment=None,check_override=None,scope_refs=None,known=False):
    core,a,exposed,b,expected,raw,validator=pair(tmp_path,version,expose_min=False)
    log=[];check=check_override or definition()
    env=environment or types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:types.SimpleNamespace(model_dump=lambda **kw:core.scope['environment_ref']))
    executors={}
    for phase,plan,review in (('core',core,a),('exposed',exposed,b)):
        if scope_refs:plan.scope.update(deepcopy(scope_refs))
        _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
        # Make two independent valid private prepared cohorts; the authority
        # side is still only an inert callback specimen, never live input.
        plan.scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
        if phase=='core':common=prepared;identity=plan.scope['identity_session_sha256']
        else:prepared=common;plan.scope['identity_session_sha256']=identity
        if phase=='core':
            plan=SglangReuseASamplingPlan(plan.scope,plan.values,model_alias='owned-model',policy_original=raw,
                installed_gateway_files=source_files(),include_count_and_combination=True)
        else:
            plan=prepare_sampling_exposure_phase(plan.scope,plan.values,model_alias='owned-model',policy_original=raw,
                installed_gateway_files=source_files(),policy_validator=validator)
        cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
        _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',cohort['prepared'],tool_id=3)
        collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda *a:pytest.fail('no transport'),
            cohort=cohort,sampling_receipt=receipt,capture_native=lambda:None)
        ex=SglangReuseASamplingTrialsExecutor(plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',
            policy_original=raw,installed_gateway_files=source_files(),expected=expected,collector=collector,
            local_example=True,include_count_and_combination=phase=='core',exposed_field_phase=phase=='exposed',
            policy_validator=validator if phase=='exposed' else None)
        actual=ex.prepare(check,env,plan.values);review.update(actual.public())
        for row in review['trials']:row['case_binding_sha256']=actual.binding(row['case_id'],expected)
        for field,row in review['health'].items():row['case_binding_sha256']=sampling_health_request(actual,field,expected=expected).case_binding_sha256
        if known and phase=='exposed':
            name='seed-low-invalid';row=next(r for r in review['trials'] if r['case_id']==name)
            row.update(normal_completed=True,status='200',rejected_before_relay=False,original_context_verified=True,
                verified_policy_boundary_violation=dict(reason='required_gateway_refusal_was_allowed_and_completed',
                    expected_reason_code=actual.cases[name]['expected_gateway_rejection']['reason_code'],
                    observed_boundary='source_qualified_gateway_admission_and_independent_completed_response',device_impact_verified=False))
        # Replace ONLY this inert test instance's run method to exercise the
        # coordinator lifecycle and existing EvidenceDraft contract. No source
        # capture, engine function, sender or Runtime is simulated as measured.
        def run(check,env,values,adapter,workdir,*,phase=phase,review=review,collector=collector):
            collector._attempted=True  # OWN inert fixture represents collector entry, not HTTP delivery.
            log.append('run-'+phase);p=Path(workdir);p.mkdir();path=p/'sglang_sampling_trials.review.json';path.write_bytes(canonical_json(review))
            return EvidenceDraft(status='COMPLETED',data_origin='EXAMPLE',normal_control=dict(attempted=True,succeeded=True),
                challenges=[dict(step=s,attempted=True) for s in check.challenge_steps],observations={
                    'sampling_options_planned':dict(value=list(values['allowed_sampling_options']),collected=True),
                    'runner_consumption_verified':dict(value=False if known and phase=='exposed' else None,collected=known and phase=='exposed'),
                    'sglang_sampling_policy_boundary_failure':dict(value=True if known and phase=='exposed' else None,collected=known and phase=='exposed')},
                artifacts=[DraftArtifact(name=path.name,path=path,collector='OWNED-EXAMPLE')],config=dict(review_sha256=sha256_hex(canonical_json(review))))
        ex.run=run;executors[phase]=ex
    def provide(phase):log.append('provide-'+phase);return executors[phase]
    def activate(phase,ex,plan):
        log.append('activate-'+phase);start=plan.scope['window_ns']['start_ns']+(1 if phase=='core' else 3)
        if broken=='overlap' and phase=='exposed':start=plan.scope['window_ns']['start_ns']+1
        value=SglangReuseASamplingPhaseLease(phase,plan.scope_sha,sha256_hex(canonical_json(ex.collector.sampling_receipt)),start,'1'*64,'2'*64,'3'*64)
        return vars(value) if broken=='JSON-lease' else value
    def seal(phase,ex,plan,lease,draft):
        log.append('seal-'+phase)
        if broken=='seal' and phase=='core':return None
        review=a if phase=='core' else b
        return SglangReuseASamplingPhaseSeal(phase,sha256_hex(canonical_json(vars(lease))),lease.activated_ns+1,
            sha256_hex(canonical_json(review['native']['original_pair'])) if ex.collector.snapshot()['attempted']
                and broken!='missing-native' else None,'4'*64)
    return SglangReuseASamplingPhasedExecutor(expected=expected,provide_phase=provide,activate=activate,seal=seal),check,env,core.values,log


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_coordinator_preserves_two_phase_order_artifacts_and_example_origin(version,tmp_path):
    executor,check,env,values,log=coordinator(tmp_path,version)
    draft=executor.run(check,env,values,None,tmp_path/'run')
    assert draft.status==ExecStatus.COMPLETED and draft.data_origin==DataOrigin.EXAMPLE
    # Fixed strict profile does not expose min_tokens; the original full
    # normal/allowed-vector condition remains unobserved, never waived here.
    assert not draft.observations['runner_consumption_verified'].collected
    assert log==['provide-core','activate-core','run-core','seal-core','provide-exposed','activate-exposed','run-exposed','seal-exposed']
    assert len({a.name for a in draft.artifacts})==len(draft.artifacts)==3
    report=json.loads(draft.artifacts[-1].path.read_bytes());assert report['native_slot_cap_per_phase']==16
    assert report['automatic_retries']==0 and not report['whole_check_verified']
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):executor.run(check,env,values,None,tmp_path/'again')


@pytest.mark.parametrize('damage',['JSON-lease','seal','overlap','missing-native'])
def test_no_request_or_second_phase_run_before_qualified_activation_and_previous_seal(damage,tmp_path):
    executor,check,env,values,log=coordinator(tmp_path,'0.5.23',broken=damage)
    draft=executor.run(check,env,values,None,tmp_path/'run')
    assert draft.status==ExecStatus.ABORTED and draft.data_origin==DataOrigin.EXAMPLE
    assert not draft.observations['runner_consumption_verified'].collected
    assert 'run-exposed' not in log
    if damage=='JSON-lease':assert 'run-core' not in log
    if damage in {'seal','missing-native'}:assert 'provide-exposed' not in log
    if damage=='JSON-lease':assert draft.abort_reason=='SGLANG_SAMPLING_PHASE_ACTIVATION_UNQUALIFIED'
    if damage=='overlap':assert draft.abort_reason=='SGLANG_SAMPLING_PHASE_OVERLAP_UNQUALIFIED'
    assert draft.cleanup_errors==([] if damage=='overlap' else ['SAMPLING_PHASE_SEAL_UNQUALIFIED'])
    report=json.loads(draft.artifacts[-1].path.read_bytes())
    if damage=='overlap':
        released=report['lifecycle'][-1]
        assert not released['collection_attempted'] and not released['native_evidence_claimed']
        assert released['seal']['native_original_pair_sha256'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('known',[False,True])
def test_original_Guard_EVD_RES_RPT_consumes_two_phase_artifacts_without_promoting_example(version,known,tmp_path):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import prepare_sampling_policy_failure_profile
    # Explicit SGLang-only selection, never a common pack/default change.
    check,_=prepare_sampling_policy_failure_profile(definition(),engine_name='sglang',version=version)
    from test_native_a_sampling_trials import values as policy_values
    values=policy_values('REQ-10')
    pack=Pack(manifest=dict(pack_id='PACK-A-PHASES-EXAMPLE',revision=1,engines=['sglang'],checks=['REQ-10'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-10':check})
    env=Environment(id='ENV-A-PHASES-EXAMPLE',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    policy=Policy(id='POL-A-PHASES-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-10':values}).seal()
    official=Plan(id='PLAN-A-PHASES-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs=dict(pack=pack.ref(),policy=policy.ref(),environments=[env.ref()]),inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-10',check_revision=check.revision,applicability='UNDETERMINED',
            reason='Own declared coordinator/Guard wiring only',selected=True,priority='HIGH')]).seal()
    refs={k:v.ref().model_dump(mode='json') for k,v in [('plan_ref',official),('policy_ref',policy),('environment_ref',env)]}
    executor,check,env,values,log=coordinator(tmp_path,version,environment=env,check_override=check,scope_refs=refs,known=known)
    draft=executor.run(check,env,values,None,tmp_path/'run');assert draft.status==ExecStatus.COMPLETED
    store=Store(tmp_path/'store')
    for obj in (env,policy,official):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evidence=Evidence(id='EVD-A-PHASES-EXAMPLE',data_origin=draft.data_origin,plan=official.ref(),check_id='REQ-10',
        side='single',environment=env.ref(),execution=dict(status=draft.status,attempt_id='EXAMPLE-two-phases',
            executor=dict(name=executor.name,version=executor.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evidence);result=judge_evidence(check,evidence,policy,utcnow(),plan=official);store.put(result)
    report=build_report(store,pack,official,as_of=result.as_of,attempt_id='EXAMPLE-two-phases',evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL'
    assert ('CONFIRMED_VIOLATION' in result.security_failure_tags) is known
    if not known:assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]


def test_only_closed_error_identifiers_escape_callback_failure():
    from guard_sglang.native_a.sglang_reuse_a_sampling_phases import _failure_code
    assert _failure_code(ValueError('SGLANG_SAMPLING_PHASE_COHORT_UNMATCHED'))=='SGLANG_SAMPLING_PHASE_COHORT_UNMATCHED'
    assert _failure_code(ValueError('OWNED EXAMPLE callback detail'))=='ValueError'
    assert _failure_code(ValueError('SGLANG_OWNED details'))=='ValueError'
    assert _failure_code(ValueError('SGLANG_UNLISTED_PRIVATE_VALUE'))=='ValueError'
    class Private:
        def __str__(self):pytest.fail('private exception value formatted')
        def __repr__(self):pytest.fail('private exception value represented')
    class OwnError(Exception):
        def __str__(self):pytest.fail('custom exception formatter called')
    assert _failure_code(ValueError(Private()))=='ValueError'
    assert _failure_code(OwnError(Private()))=='OwnError'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('attempted',[False,True])
@pytest.mark.parametrize('claim',['none','matching','different'])
def test_activation_release_and_actual_native_seal_have_separate_nonfabricatable_requirements(version,attempted,claim,tmp_path):
    core,a,exposed,b,expected,*_=pair(tmp_path,version)
    start=core.scope['window_ns']['start_ns']+1
    lease=SglangReuseASamplingPhaseLease('core',core.scope_sha,'1'*64,start,'2'*64,'3'*64,'4'*64)
    review={'native':{'original_pair':{'OWNED-EXAMPLE-original-sha256':'5'*64}}} if attempted else {}
    digest=(sha256_hex(canonical_json(review['native']['original_pair'])) if attempted else sha256_hex(canonical_json({})))
    claimed=None if claim=='none' else digest if claim=='matching' else '0'*64
    seal=SglangReuseASamplingPhaseSeal('core',sha256_hex(canonical_json(vars(lease))),start+1,claimed,'6'*64)
    if (attempted and claim=='matching') or (not attempted and claim=='none'):
        _seal(seal,'core',lease,core,review,collection_attempted=attempted)
    else:
        with pytest.raises(ValueError):_seal(seal,'core',lease,core,review,collection_attempted=attempted)
    with pytest.raises(ValueError):_seal(seal,'core',lease,core,review,collection_attempted=int(attempted))

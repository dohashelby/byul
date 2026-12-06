"""Original Guard observation/report plumbing on OWN EXAMPLE receipts only."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_request_lifetime import _termination_activation_inputs,analyze
from guard_sglang.native_a.sglang_reuse_a_termination import sglang_reuse_a_review_termination_provider_receipts
from test_native_a_termination import example


def specimen(version,state,*,references=None,attempt_id=None):
    scope,anchor,provider,pins,issuer=example(version,'within')
    if references is not None:scope.update(references)
    if attempt_id is not None:scope['attempt_id']=attempt_id
    digest=sha256_hex(canonical_json(scope));anchor['scope_sha256']=provider['scope_sha256']=digest
    if state!='within':
        provider['leases'][0]['return_interval_ns']={'lower_ns':2100000000,'upper_ns':2200000000}
        provider['expected_exclusive_counts']['output']=None
    a,b=canonical_json(anchor),canonical_json(provider)
    review=sglang_reuse_a_review_termination_provider_receipts(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),
        provider_raw=b,provider_sha256=sha256_hex(b),verify_capture=None if state=='unqualified' else issuer,expected_source_pins=pins)
    # This is a DECLARED unit lineage input, not an actual worker observation.
    review['existing_request_worker_lineage_matched']=state!='lineage-missing'
    return review


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['late','within','unqualified','lineage-missing','capture-missing','conditions-invalid'])
def test_only_current_source_and_same_worker_lineage_negatives_reach_original_activation_observations(version,state):
    review=specimen(version,state);original=deepcopy(review)
    if state=='capture-missing':review['verified_capture_receipts'].pop('provider')
    elif state=='conditions-invalid':review['qualified_conditions']={'unexpected':'OWNED not copied'}
    before=deepcopy(review);result=_termination_activation_inputs({'disconnect':review},['disconnect'])
    assert review==before and result['activation_scope_complete'] is False
    assert bool(result['activation_violations']) is (state=='late')
    assert len([v for v in result['activation_missing'] if v.get('scope')])==7
    assert b'OWNED not copied' not in canonical_json(result)
    if state=='late':
        violation,=result['activation_violations']
        assert violation['condition']=='exclusive_resources_returned_within_delay'
        assert violation['verified_capture_receipts']==original['verified_capture_receipts']
        assert 'request_exclusive_lease_inventory_incomplete' in review['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_lifetime_entrypoint_emits_missing_source_observation_without_empty_success(version):
    actual=analyze(dict(version=version,request_identity={'lif10':dict(native_scheduler_flow_enabled=True,session='a'*32)}),None,[],'lif10')
    values=actual['independent_termination_activation'];observations=actual['independent_termination_activation_observations']
    assert set(values)=={'activation_steps','activation_violations','activation_missing','activation_scope_complete'}
    assert values['activation_missing'] and not values['activation_scope_complete']
    assert observations['activation_scope_complete']==dict(value=None,collected=False)
    assert observations['activation_violations']==dict(value=[],collected=True)
    assert not actual['gpu_completion_verified']


def test_projection_keeps_all_existing_case_groups_and_never_marks_unprovided_groups_complete():
    names=['owned-case-'+str(n) for n in range(8)]
    result=_termination_activation_inputs({},names)
    assert len(result['activation_missing'])==8 and not result['activation_scope_complete']


@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
@pytest.mark.parametrize('mismatch',[None,'request','attempt','worker','packet'])
def test_existing_analysis_joins_preserved_R29_lineage_to_separate_EXAMPLE_receipts_only(side,version,mismatch):
    import os
    from guard_sglang.native_a.sglang_reuse_a_termination import SglangReuseATerminationCapture
    from test_native_a_request_lifetime import PINS
    path=Path(os.environ['BYUL_A_R29_INPUT_ROOT'])/side/'restored-evidence/LIF-10/request-control.json'
    raw=path.read_bytes();assert sha256_hex(raw)==PINS[side]
    original=json.loads(raw);native=original['native'];trials=original['trials']
    prepared=dict(version=version,request_identity={'lif10':dict(native_scheduler_flow_enabled=True,
        session=native['projection']['session'])})
    baseline=analyze(prepared,native,trials,'lif10');case='before'
    lifetime=baseline['request_lifetime_evidence'][case]
    worker=next(r['process_context'] for r in baseline['trials'][case] if r['point']=='ModelRunner.forward'
        and r['phase']=='RETURN' and r['source_pair_verified'] is True and r.get('source_reference') is not None)
    trial,=[t for t in trials if t['case_id']==case]
    scope,anchor,provider,pins,_=example(version,'within')
    scope.update(case_id=case,worker_context=deepcopy(worker),environment_ref=native['environment_ref'],
        external_request_hmac_sha256=trial['external_request_hmac_sha256'],
        attempt_hmac_sha256=trial.get('expected_attempt_hmac_sha256'),
        native_request_hmac_sha256=lifetime['native_request_hmac_sha256'],
        asgi_invocation_hmac_sha256=lifetime['asgi_invocation_hmac_sha256'],
        native_packet_sha256=native['packet_sha256'],
        **{k:native[k] for k in ('target_sha256','binding_sha256')})
    if mismatch=='request':scope['external_request_hmac_sha256']='0'*64
    elif mismatch=='attempt':scope['attempt_hmac_sha256']='0'*64
    elif mismatch=='worker':scope['worker_context']['start_ticks']+=1
    elif mismatch=='packet':scope['native_packet_sha256']='0'*64
    digest=sha256_hex(canonical_json(scope));anchor['scope_sha256']=provider['scope_sha256']=digest
    provider['context']=deepcopy(scope['worker_context'])
    provider['leases'][0]['return_interval_ns']={'lower_ns':2100000000,'upper_ns':2200000000}
    provider['expected_exclusive_counts']['output']=None
    # This is deliberately DECLARED EXAMPLE physical input, never archived GPU evidence.
    # Matching the real clock namespace is only for exercising the consumer's join.
    anchor['context']={**deepcopy(scope['worker_context']),'pid':999999,'start_ticks':1}
    def declared_issuer(role,requested_scope,raw_sha):
        ctx=anchor['context'] if role=='anchor' else provider['context']
        return SglangReuseATerminationCapture(role,requested_scope,raw_sha,sha256_hex(canonical_json(ctx)),
            pins[role],sha256_hex(('OWN-A88-EXAMPLE-'+role).encode()))
    a,b=canonical_json(anchor),canonical_json(provider)
    inputs=dict(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),provider_raw=b,
        provider_sha256=sha256_hex(b),verify_capture=declared_issuer,expected_source_pins=pins)
    actual=analyze(prepared,native,trials,'lif10',termination_provider_inputs={case:inputs})
    review=actual['independent_termination_evidence'][case]
    assert review['existing_request_worker_lineage_matched'] is (mismatch is None)
    assert bool(actual['independent_termination_activation']['activation_violations']) is (mismatch is None)
    assert actual['independent_termination_activation_observations']['activation_scope_complete']==dict(value=None,collected=False)
    assert actual['gpu_completion_verified'] is review['device_completion_verified'] is False
    assert sha256_hex(path.read_bytes())==PINS[side]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['late','within','unqualified','lineage-missing'])
def test_unchanged_original_LIF10_Guard_EVD_RES_RPT_keeps_confirmed_example_boundary_failure_distinct_from_missing_coverage(version,state,tmp_path):
    import yaml
    from guard.models import CheckDef,Pack,Environment,Policy,Plan,Evidence,DataOrigin,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    # Original pack is read-only. No selected/global judgment rule is changed.
    path=Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE/checks/LIF-10.yaml'
    raw=path.read_bytes();check=CheckDef.model_validate(yaml.safe_load(raw))
    assert sha256_hex(raw)=='da8282562733bc97a8987e3611a29a98b9774de9c53ae2ee3c24440680366ee8'
    pack=Pack(manifest=dict(pack_id='PACK-A88-EXAMPLE',revision=1,engines=['sglang'],checks=['LIF-10'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'LIF-10':check})
    env=Environment(id='ENV-A88-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    scopes=[v['scope'] for v in specimen(version,state)['required_scope_status']]
    policy=Policy(id='POL-A88-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
        values={'LIF-10':dict(termination_max_delay_ms=1000,termination_required_scopes=scopes)}).seal()
    plan=Plan(id='PLAN-A88-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':policy.ref(),'environments':[env.ref()]},inventory_complete={'LIF':False},
        items=[dict(check_id='LIF-10',check_revision=check.revision,applicability='UNDETERMINED',
            reason='Owned original judgment plumbing only, not field proof',selected=True,priority='HIGH')]).seal()
    current=specimen(version,state,references={k:v.ref().model_dump(mode='json') for k,v in
        (('plan_ref',plan),('policy_ref',policy),('environment_ref',env))},attempt_id='OWN-EXAMPLE-A88')
    values=_termination_activation_inputs({'disconnect':current},['disconnect'])
    observations={k:dict(value=None if k=='activation_scope_complete' else v,collected=k!='activation_scope_complete') for k,v in values.items()}
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    blob=canonical_json(dict(qualification='OWN EXAMPLE only',activation=values,physical_scope_sha256=current['scope_sha256'],
        plan_ref=plan.ref().model_dump(mode='json'),policy_ref=policy.ref().model_dump(mode='json'),environment_ref=env.ref().model_dump(mode='json')))
    saved=store.put_artifact(blob)
    artifact=Artifact(name='owned-termination-review.json',path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
        collected_at=utcnow(),collector='native-a-88/1')
    evidence=Evidence(id='EVD-A88-EXAMPLE',data_origin='EXAMPLE',plan=plan.ref(),check_id='LIF-10',side='single',environment=env.ref(),
        execution=dict(status='COMPLETED',attempt_id='OWN-EXAMPLE-A88',executor=dict(name='request_termination',
            version='native-a-88-unit',config_sha256=sha256_hex(raw))),
        normal_control=dict(attempted=True,succeeded=True,detail='Declared OWN normal unit control only'),
        challenges=[dict(step=step,attempted=False) for step in check.challenge_steps],observations=observations,artifacts=[artifact]).seal()
    store.put(evidence);result=judge_evidence(check,evidence,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='OWN-EXAMPLE-A88',evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL'
    assert ('CONFIRMED_VIOLATION' in result.security_failure_tags) is (state=='late')
    if state!='late':assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert report.execution_attempt_id=='OWN-EXAMPLE-A88' and evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert (store.root/artifact.path).read_bytes()==blob
    assert store.get(evidence.id,evidence.revision).ref()==evidence.ref()
    assert sha256_hex(path.read_bytes())==sha256_hex(raw)

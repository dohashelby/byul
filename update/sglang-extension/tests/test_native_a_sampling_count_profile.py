"""Finite selected strict count/combination profile; original Gateway only.

These source/record/capture specimens are EXAMPLE unit data, not engine/HTTP
or GPU observations. The new profile explicitly does not claim whole scope.
"""
from copy import deepcopy
from dataclasses import replace
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingPlan,SglangReuseASamplingOriginal,SglangReuseASamplingResponseCapture,
    prepare_strict_sampling_cohort,review_sampling_case)
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from test_native_a_sampling_live_cohort import setup
from test_native_a_sampling_trials import source_files


def specimen(tmp_path,version='0.5.23'):
    plan,prepared,state,policy,expected,target=setup(tmp_path,version)
    extended=SglangReuseASamplingPlan(plan.scope,plan.values,model_alias='owned-model',policy_original=policy,
        installed_gateway_files=source_files(),include_count_and_combination=True)
    return plan,extended,prepared,state,policy,expected,target


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_count_profile_preserves_old_cases_and_binds_new_sixteen_signed_native_scopes(version,tmp_path):
    from serving_runtime.gateway.validator import validate_request
    old,plan,prepared,state,policy,expected,target=specimen(tmp_path,version)
    assert len(plan.cases)==23 and len(plan.groups)==5
    assert plan.count_combination_profile['effective_max_n']==1
    assert not plan.count_combination_profile['full_requirement_coverage']
    assert plan.body('normal-selected-combination')['temperature']==0.0
    assert plan.body('normal-selected-combination')['top_p']==1.0
    assert 'min_tokens' not in plan.body('normal-selected-combination')
    for name in ('normal-selected-combination','normal-count-boundary'):
        assert validate_request(canonical_json(plan.body(name)),'application/json',state).result=='ALLOWED'
    for name in ('count-low-invalid','count-high-invalid'):
        decision=validate_request(canonical_json(plan.body(name)),'application/json',state)
        assert decision.reason_code=='N_UNSUPPORTED' and decision.http_status==400
    with pytest.raises(ValueError,match='SELECTED_ROUTE_UNSUPPORTED'):prepare_strict_sampling_cohort(plan,prepared)
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    assert cohort['schema']=='guard-sglang-strict-sampling-cohort/3'
    assert len(cohort['logical_to_native_case'])==16
    assert not {'count-low-invalid','count-high-invalid'} & set(cohort['logical_to_native_case'])
    assert len(set(cohort['logical_to_native_case'].values()))==16
    assert plan.binding('normal-before',expected)!=old.binding('normal-before',expected)
    assert 'count_combination_profile' not in old.public()


def original(tmp_path,plan,state,expected,target,name):
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import validate_request
    decision=validate_request(canonical_json(plan.body(name)),'application/json',state)
    recorder=RequestRecords(tmp_path/('records-'+name),expected['observation_session_id'],lambda:state,'sglang',
        environment='S',run_id=expected['run_id'],target_context=lambda:target)
    recorder.clear_context('POST '+plan.scope['path']);recorder.bind_context(state)
    recorder.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
    rid='a'*32;allowed=decision.result=='ALLOWED';rows=[]
    if allowed:rows.append(recorder.build('started',rid,decision,attempted=False,backend_receipt='not_available',response='none',error_code=None))
    rows.append(recorder.build('final',rid,decision,attempted=allowed,backend_receipt='not_available',
        response='completed' if allowed else 'none',error_code=None,http_start_status=decision.http_status,
        final_outcome='completed' if allowed else decision.reason_code))
    raw=b'\n'.join(canonical_json(row) for row in rows)
    cap=SglangReuseAFieldCapture(plan.binding(name,expected),sha256_hex(raw),sha256_hex(rid.encode()),plan.scope['gateway_source_sha256'],
        'b'*64,'c'*64,response_status=decision.http_status,response_complete=True,response_receipt_sha256='d'*64)
    choice=dict(message=dict(role='assistant',content='PRIVATE-NORMAL-OUTPUT'),finish_reason='length')
    body=canonical_json(dict(model='owned-model',choices=[choice],
        usage=dict(completion_tokens=1))) if allowed else None
    response=SglangReuseASamplingResponseCapture(cap.case_binding_sha256,sha256_hex(body),cap.response_receipt_sha256) if allowed else None
    return SglangReuseASamplingOriginal(raw,cap,body,response)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_current_actor_policy_source_count_rejections_and_normal_combo_enter_existing_case_consumer(version,tmp_path):
    _,plan,prepared,state,policy,expected,target=specimen(tmp_path,version)
    for name in ('count-low-invalid','count-high-invalid','normal-count-boundary','normal-selected-combination'):
        captured=original(tmp_path,plan,state,expected,target,name)
        result=review_sampling_case(plan,name,captured,expected=expected)
        assert result['qualified']
        assert result['rejected_before_relay']==name.endswith('invalid')
        assert result['normal_completed']==name.startswith('normal-')
        assert b'PRIVATE-NORMAL-OUTPUT' not in canonical_json(result)


@pytest.mark.parametrize('damage',['reason','message','attempted','source','actor','response','old-profile'])
def test_generic_400_wrong_count_cause_or_other_coverage_profile_does_not_qualify(damage,tmp_path):
    old,plan,prepared,state,policy,expected,target=specimen(tmp_path);name='count-high-invalid'
    captured=original(tmp_path,plan,state,expected,target,name);row=json.loads(captured.journal);cap=captured.capture
    if damage=='reason':row['decision']['reason_code']='UNSUPPORTED_FIELD'
    elif damage=='message':row['decision']['message']='other range'
    elif damage=='attempted':row['delivery']['attempted']=True
    elif damage=='source':row['decision']['source']='engine'
    elif damage=='actor':row['auth']['principal_id']='OTHER'
    elif damage=='response':cap=replace(cap,response_complete=False)
    else:
        cap=replace(cap,case_binding_sha256=old.binding('normal-before',expected))
    raw=canonical_json(row);captured=replace(captured,journal=raw,capture=replace(cap,journal_sha256=sha256_hex(raw)))
    try:result=review_sampling_case(plan,name,captured,expected=expected)
    except ValueError:return
    assert not result['qualified']


@pytest.mark.parametrize('max_n',[None,True,2])
def test_count_extension_never_enables_other_or_unqualified_effective_count_policy(max_n,tmp_path):
    old,plan,prepared,state,policy,expected,target=specimen(tmp_path)
    altered=json.loads(policy);altered['max_n']=max_n
    with pytest.raises(ValueError,match='COUNT_POLICY_UNSUPPORTED'):
        SglangReuseASamplingPlan(plan.scope,plan.values,model_alias='owned-model',policy_original=canonical_json(altered),
            installed_gateway_files=source_files(),include_count_and_combination=True)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_live_factory_keeps_explicit_profile_in_prepare_without_dispatch_or_whole_gate_promotion(version,tmp_path):
    from types import SimpleNamespace
    from guard.models import Ref,DataOrigin
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
    from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
    from test_native_a_sampling_trials import definition
    _,plan,prepared,state,policy,expected,target=specimen(tmp_path,version);sent=[]
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda request:sent.append(request))
    selected=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',policy_original=policy,
        installed_gateway_files=source_files(),expected=expected,collector=collector,local_example=True,include_count_and_combination=True)
    factory=executor_factory('sampling_validation','sglang-owned-sampling-trials',version)
    executor=factory({'sglang_owned_sampling_live_trials':selected})
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    actual=executor.prepare(definition(),env,plan.values)
    assert actual.public()==plan.public() and len(actual.cases)==23 and sent==[]
    with pytest.raises(ValueError):factory({'sglang_owned_sampling_live_trials':{**selected,'include_count_and_combination':1}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_signed_count_cohort_cannot_be_replayed_into_old_scalar_profile_before_dispatch(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
    old,plan,prepared,state,policy,expected,target=specimen(tmp_path,version);sent=[]
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',cohort['prepared'],tool_id=3)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:sent.append(r),
        cohort=cohort,sampling_receipt=receipt,capture_native=lambda *args:None)
    with pytest.raises(ValueError,match='PRE_DISPATCH_UNVERIFIED'):collector(old)
    assert sent==[]
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)

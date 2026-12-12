"""Original readonly Runtime validator + phase preparation, no store/engine."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_inputs import prepare_sampling_exposure_phase
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    prepare_strict_sampling_cohort,SglangReuseASamplingTrialCollector,factory,review_sampling_case,
    SglangReuseASamplingOriginal,SglangReuseASamplingResponseCapture)
from guard_sglang.native_a.sglang_reuse_a_sampling_health import sampling_health_request
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from test_native_a_sampling_live_cohort import setup
from test_native_a_sampling_trials import source_files


def phase(tmp_path,version='0.5.23'):
    from serving_runtime.gateway.validator import validate_request
    base,prepared,state,raw,expected,target=setup(tmp_path,version)
    validator=lambda body:validate_request(canonical_json(body),'application/json',state)
    result=prepare_sampling_exposure_phase(base.scope,base.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),policy_validator=validator)
    return base,result,prepared,raw,expected,validator


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_default_seed_stop_limits_generate_tiny_normal_bounds_refusals_and_fourteen_exact_native_slots(version,tmp_path):
    base,plan,prepared,raw,expected,validator=phase(tmp_path,version)
    original=json.loads(raw);profile=plan.exposed_field_profile
    assert profile['seed_signed_integer_min']==-(2**63) and profile['seed_signed_integer_max']==2**63-1
    assert profile['stop_max_items']==4 and profile['stop_max_characters']==64
    assert len(plan.cases)==18 and len(plan.groups)==4 and profile['native_case_count']==14
    assert plan.body('seed-lower-boundary')['seed']==-(2**63)
    assert plan.body('seed-upper-boundary')['seed']==2**63-1
    assert plan.body('seed-low-invalid')['seed']==-(2**63)-1
    assert plan.body('seed-high-invalid')['seed']==2**63
    boundary=plan.body('stop-count-length-boundary');assert len(boundary['stop'])==4 and all(len(s)==64 for s in boundary['stop'])
    assert boundary['max_tokens']==1 and max(plan.body(n)['max_tokens'] for n in plan.cases)==1
    assert original['output_max_tokens']==128  # Actual policy untouched; trial budget separate.
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    assert cohort['schema']=='guard-sglang-strict-sampling-cohort/4'
    assert len(cohort['logical_to_native_case'])==14 and len(set(cohort['logical_to_native_case'].values()))==14
    assert not any('invalid' in name for name in cohort['logical_to_native_case'])
    for name in plan.cases:
        decision=validator(plan.body(name));case=plan.cases[name]
        assert (decision.result=='INVALID')==('expected_gateway_rejection' in case)
        assert case['body_sha256']==sha256_hex(canonical_json(plan.body(name)))
    assert not cohort['producer_authenticated'] and not cohort['native_requests_sent']
    public=canonical_json(plan.public())
    assert boundary['stop'][0].encode() not in public and b'guard owned sampling control' not in public
    assert plan.binding('exposure-normal-before',expected)!=base.binding('normal-before',expected)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_policy_refusal_message_hash_is_consumed_without_logging_private_content_or_claiming_native_effect(version,tmp_path):
    base,plan,prepared,raw,expected,validator=phase(tmp_path,version)
    for index,name in enumerate(n for n,c in plan.cases.items() if 'expected_gateway_rejection' in c):
        decision=validator(plan.body(name));rid=f'{index+1:032x}'
        row=dict(schema_version='runtime-mvp-record/1.0',phase='final',recorded_at='2026-12-05T12:00:00Z',
            request_id=rid,upstream_request_id=rid,route='POST '+plan.scope['path'],backend_kind='sglang',
            data_origin='external_backend',stream=False,**{k:expected[k] for k in ('environment','run_id','observation_session_id','target_id')},
            target={'instance_id':'EXAMPLE'},policy=dict(sha256=expected['runtime_policy_sha256'],profile='default'),
            auth=dict(state='authenticated',principal_id='EXAMPLE-owned-actor'),
            decision=dict(result=decision.result,source=decision.source,http_status=decision.http_status,
                reason_code=decision.reason_code,rule_id=decision.rule_id,message=decision.message),
            http_start_status=decision.http_status,final_outcome=decision.reason_code,
            delivery=dict(attempted=False,response='none',backend_receipt='not_available'))
        wire=canonical_json(row);cap=SglangReuseAFieldCapture(plan.binding(name,expected),sha256_hex(wire),
            sha256_hex(rid.encode()),plan.scope['gateway_source_sha256'],'a'*64,'b'*64,400,True,'c'*64)
        result=review_sampling_case(plan,name,SglangReuseASamplingOriginal(wire,cap),expected=expected)
        assert result['qualified'] and result['rejected_before_relay'] and not result['normal_completed']
        assert decision.message.encode() not in canonical_json(result)
        row['decision']['message']='different cause';wire=canonical_json(row)
        assert not review_sampling_case(plan,name,SglangReuseASamplingOriginal(wire,replace_capture(cap,wire)),expected=expected)['qualified']


def replace_capture(cap,wire):
    from dataclasses import replace
    return replace(cap,journal_sha256=sha256_hex(wire))


@pytest.mark.parametrize('damage',['seed-forward','seed-bool','seed-unknown','stop-items','stop-unknown','token-budget','missing-validator'])
def test_missing_limits_unreviewed_rule_or_insufficient_trial_budget_fail_before_network_or_install(damage,tmp_path):
    base,plan,prepared,raw,expected,validator=phase(tmp_path)
    doc=json.loads(raw)
    if damage=='seed-forward':doc['extra_fields']['seed']['mode']='forward'
    elif damage=='seed-bool':doc['extra_fields']['seed']['min']=False
    elif damage=='seed-unknown':doc['extra_fields']['seed']['unreviewed']=True
    elif damage=='stop-items':doc['extra_fields']['stop']['items']['max_length']=None
    elif damage=='stop-unknown':doc['extra_fields']['stop']['max_total_characters']=8
    elif damage=='token-budget':doc['output_max_tokens']=0
    with pytest.raises(ValueError):prepare_sampling_exposure_phase(base.scope,base.values,model_alias='owned-model',
        policy_original=canonical_json(doc),installed_gateway_files=source_files(),
        policy_validator=None if damage=='missing-validator' else validator)


def test_provided_wrong_validator_decision_never_prepares_bad_inputs_as_a_refusal_or_permission(tmp_path):
    from types import SimpleNamespace
    base,plan,prepared,raw,expected,validator=phase(tmp_path)
    with pytest.raises(ValueError,match='EXPECTED_POLICY_REFUSAL_UNVERIFIED'):
        prepare_sampling_exposure_phase(base.scope,base.values,model_alias='owned-model',policy_original=raw,
            installed_gateway_files=source_files(),policy_validator=lambda b:SimpleNamespace(result='ALLOWED',http_status=200))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_token_owned_policy_needs_no_added_output_budget_for_stop_probe(version,tmp_path):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.validator import validate_request
    base,_,_,raw,_,_=phase(tmp_path,version)
    document=json.loads(raw);document['output_max_tokens']=1;document['output_default_tokens']=1
    original=canonical_json(document);path=tmp_path/'one-token-EXAMPLE-policy.json';path.write_bytes(original)
    policy=load_policy(path);assert policy.ok
    plan=prepare_sampling_exposure_phase(base.scope,base.values,model_alias='owned-model',policy_original=original,
        installed_gateway_files=source_files(),
        policy_validator=lambda body:validate_request(canonical_json(body),'application/json',policy))
    assert plan.exposed_field_profile['normal_output_token_trial_budget']==1
    assert all(plan.body(name)['max_tokens']==1 for name in plan.cases)
    assert path.read_bytes()==original


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_live_factory_selects_explicit_phase_and_health_binding_does_not_borrow_core_profile(version,tmp_path):
    base,plan,prepared,raw,expected,validator=phase(tmp_path,version);sent=[]
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:sent.append(r))
    config=dict(scope=base.scope,policy_values_sha256=base.policy_sha,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),expected=expected,collector=collector,local_example=True,
        exposed_field_phase=True,policy_validator=validator)
    executor=factory('sampling_validation',{'sglang_owned_sampling_live_trials':config})
    from types import SimpleNamespace
    from guard.models import Ref
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),ref=lambda:Ref.model_validate(base.scope['environment_ref']))
    actual=executor.prepare(__import__('test_native_a_sampling_trials').definition(),env,base.values)
    assert actual.exposed_field_profile==plan.exposed_field_profile
    for field in ('seed','stop'):assert sampling_health_request(actual,field,expected=expected).path=='/health'
    with pytest.raises(ValueError):sampling_health_request(base,'seed',expected=expected)
    assert sent==[]


def test_core_and_exposure_profiles_cannot_be_silently_mixed_or_enabled_by_saved_json(tmp_path):
    base,plan,prepared,raw,expected,validator=phase(tmp_path)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:None)
    config=dict(scope=base.scope,policy_values_sha256=base.policy_sha,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),expected=expected,collector=collector,local_example=True,
        exposed_field_phase=True,policy_validator=validator,include_count_and_combination=True)
    with pytest.raises(ValueError,match='EXPOSURE_PHASE_CONFIGURATION_INVALID'):
        factory('sampling_validation',{'sglang_owned_sampling_live_trials':config})

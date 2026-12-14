"""Actual original Gateway validator/record contracts with own EXAMPLE inputs.

No network/engine/actual native request or field qualification is created.
"""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,executor_factory
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingPlan,SglangReuseASamplingOriginal,SglangReuseASamplingTrialCollector,
    SglangReuseASamplingRequest,SglangReuseASamplingTrialsExecutor,prepare_strict_sampling_cohort,review_sampling_case)
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import signed_gateway_case_header
from test_native_a_sampling_trials import source_files
from test_native_a_exact_asgi import fixture
from test_native_a_options_preparation import policy as values


def setup(tmp_path,version='0.5.23'):
    from serving_runtime.policy.policy import load_policy
    root=Path(__file__).resolve().parents[3]
    policy=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    policy.update(allowed_models=['owned-model'],target_id='EXAMPLE-target')
    raw=canonical_json(policy);path=tmp_path/'policy.json';path.write_bytes(raw);state=load_policy(path);assert state.ok
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope);scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    plan=SglangReuseASamplingPlan(scope,values('REQ-10'),model_alias='owned-model',policy_original=raw,installed_gateway_files=source_files())
    target={'instance_id':'EXAMPLE'}
    expected=dict(environment='S',run_id='EXAMPLE-run',observation_session_id='EXAMPLE-session',target_id='EXAMPLE-target',
        target_sha256=sha256_hex(canonical_json(target)),runtime_policy_sha256=state.sha256,principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    return plan,prepared,state,raw,expected,target


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_chat_exposure_prepares_twelve_exact_signed_possible_native_cases_without_widening_policy(version,tmp_path):
    from serving_runtime.gateway.validator import validate_request
    plan,prepared,state,raw,expected,target=setup(tmp_path,version)
    with pytest.raises(ValueError,match='COHORT_SELECTED_ROUTE_UNSUPPORTED'):prepare_strict_sampling_cohort(plan,prepared)
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True);mapping=cohort['logical_to_native_case']
    assert len(mapping)==12 and cohort['schema']=='guard-sglang-strict-sampling-cohort/2'
    assert cohort['signed_owned_body_registration_required']
    assert all(name in mapping for name in ('temperature-boundary','temperature-single-invalid','top_p-boundary','top_p-single-invalid'))
    assert 'min_tokens-boundary' not in mapping and 'min_tokens-single-invalid' not in mapping
    assert plan.probe['options']['temperature']['invalid_vector_gateway_rejection']==dict(status=400,reason_code='INVALID_EXTRA_FIELD',message='extra field temperature violates min')
    decision=validate_request(canonical_json(plan.body('top_p-single-invalid')),'application/json',state)
    assert decision.result=='INVALID' and decision.reason_code=='INVALID_EXTRA_FIELD'
    assert decision.message=='extra field top_p violates min_exclusive'
    assert plan.probe['options']['top_p']['invalid_vector_gateway_rejection']==dict(
        status=decision.http_status,reason_code=decision.reason_code,message=decision.message)
    assert validate_request(canonical_json(plan.body('temperature-single-invalid')),'application/json',state).reason_code=='INVALID_EXTRA_FIELD'
    assert validate_request(canonical_json(plan.body('min_tokens-boundary')),'application/json',state).reason_code=='UNSUPPORTED_FIELD'
    for logical,native in mapping.items():
        scope=cohort['prepared']['cohort_selection_scopes'][native]
        assert scope['attempt_id']==plan.scope['attempt_id']+'/'+logical and scope['max_selections']==1
        request=SglangReuseASamplingRequest(logical,plan.binding(logical,expected),'POST',plan.scope['path'],plan.cases[logical]['body_sha256'],plan.body(logical),native)
        body=canonical_json(request.body)
        assert type(signed_gateway_case_header(request.observation_request(),encoded_body=body,scope=scope,key=b'x'*32)) is str
    assert len(set(mapping.values()))==len(mapping) and not cohort['native_requests_sent']
    unsupported=SglangReuseASamplingRequest('not-native','a'*64,'POST',plan.scope['path'],'b'*64,{})
    with pytest.raises(ValueError,match='NOT_NATIVE_SELECTED'):unsupported.observation_request()


@pytest.mark.parametrize('kind', ['chat', 'completions'])
def test_v3_builtin_limits_match_the_original_validator_without_extra_rules(tmp_path, kind):
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.policy.selected_profile import SAMPLING_FIELDS

    base, _, _, raw, _, _ = setup(tmp_path)
    policy = json.loads(raw)
    policy.pop('extra_fields')
    path = tmp_path / 'no-extras.json'
    path.write_bytes(canonical_json(policy))
    state = load_policy(path)
    assert state.ok
    scope = {**base.scope, 'path': '/v1/chat/completions' if kind=='chat' else '/v1/completions'}
    plan = SglangReuseASamplingPlan(scope, base.values, model_alias='owned-model',
        policy_original=path.read_bytes(), installed_gateway_files=source_files())
    assert set(plan.probe['exposed_extra_fields']) == SAMPLING_FIELDS
    for field in ('top_p', 'temperature'):
        def validate(case):
            return validate_request(canonical_json(plan.body(field + case)), 'application/json',
                                    state, request_kind=kind)
        assert validate('-boundary').result == 'ALLOWED'
        refusal = validate('-single-invalid')
        assert refusal.result == 'INVALID'
        assert plan.probe['options'][field]['invalid_vector_gateway_rejection'] == dict(
            status=refusal.http_status, reason_code=refusal.reason_code, message=refusal.message)
    assert plan.probe['options']['min_tokens']['gateway_exposed'] is False


def rejected_original(tmp_path,plan,state,expected,target):
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import validate_request
    name='temperature-single-invalid';decision=validate_request(canonical_json(plan.body(name)),'application/json',state)
    assert decision.result=='INVALID'
    recorder=RequestRecords(tmp_path/'records',expected['observation_session_id'],lambda:state,'sglang',
        environment='S',run_id=expected['run_id'],target_context=lambda:target)
    recorder.clear_context('POST '+plan.scope['path']);recorder.bind_context(state)
    recorder.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
    rid='a'*32
    row=recorder.build('final',rid,decision,attempted=False,backend_receipt='not_available',response='none',error_code=None,
        http_start_status=400,final_outcome=decision.reason_code)
    raw=canonical_json(row);cap=SglangReuseAFieldCapture(plan.binding(name,expected),sha256_hex(raw),sha256_hex(rid.encode()),
        plan.scope['gateway_source_sha256'],'b'*64,'c'*64,response_status=400,response_complete=True,response_receipt_sha256='d'*64)
    return name,SglangReuseASamplingOriginal(raw,cap)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_exposed_scalar_gateway_rejection_is_qualified_only_for_actual_fixed_vector_constraint(version,tmp_path):
    plan,prepared,state,policy,expected,target=setup(tmp_path,version)
    name,original=rejected_original(tmp_path,plan,state,expected,target)
    review=review_sampling_case(plan,name,original,expected=expected)
    assert review['qualified'] and review['original_context_verified'] and review['rejected_before_relay'] and review['status']=='400'
    assert not review['normal_completed']
    for field,value in [('message','extra field temperature violates max'),('reason_code','UNSUPPORTED_FIELD'),('rule_id','other-rule')]:
        row=json.loads(original.journal);row['decision'][field]=value;raw=canonical_json(row)
        damaged=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
        assert not review_sampling_case(plan,name,damaged,expected=expected)['qualified']
    row=json.loads(original.journal);row['delivery']['attempted']=True;raw=canonical_json(row)
    damaged=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
    assert not review_sampling_case(plan,name,damaged,expected=expected)['qualified']


def test_live_factory_consumes_protected_collector_and_prepared_native_mapping_without_json_authority_or_retry(tmp_path):
    plan,prepared,state,policy,expected,target=setup(tmp_path)
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',cohort['prepared'],tool_id=3)
    received=[]
    def send(request):received.append(request);return SglangReuseASamplingOriginal(b'OWNED-UNQUALIFIED-ORIGINAL')
    def missing_native(*args):raise ValueError('PRIVATE-INPUT-NOT-COLLECTED')
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,cohort=cohort,sampling_receipt=receipt,capture_native=missing_native)
    config=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',policy_original=policy,
        installed_gateway_files=source_files(),expected=expected,collector=collector,local_example=True)
    factory=executor_factory('sampling_validation','sglang-owned-sampling-trials',plan.scope['version'])
    selected=factory({'sglang_owned_sampling_live_trials':config});assert type(selected) is SglangReuseASamplingTrialsExecutor
    originals=collector(plan);assert len(originals)==len(received)==len(plan.cases)
    mapping=cohort['logical_to_native_case']
    assert all(request.native_case_id==mapping.get(request.case_id) for request in received)
    assert collector.snapshot()['errors']['native-final-capture']=='SAMPLING_NATIVE_FINAL_CAPTURE_UNAVAILABLE'
    assert not collector.snapshot()['native_capture_reviewed']
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)
    with pytest.raises(ValueError,match='LIVE_CONFIGURATION_INVALID'):
        factory({'sglang_owned_sampling_live_trials':{**config,'collector':{'declared':True}}})
    assert b'PRIVATE-INPUT-NOT-COLLECTED' not in canonical_json(collector.snapshot())


@pytest.mark.parametrize('damage',['mapping','receipt','signed-contract'])
def test_bad_native_cohort_or_receipt_is_rejected_before_any_approved_sender_callback(damage,tmp_path):
    plan,prepared,state,policy,expected,target=setup(tmp_path)
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',cohort['prepared'],tool_id=3)
    if damage=='mapping':cohort['logical_to_native_case']['normal-before']='7-after'
    elif damage=='receipt':receipt['config_sha256']='0'*64
    else:cohort.pop('signed_owned_body_registration_required')
    sent=[]
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:sent.append(r),cohort=cohort,
        sampling_receipt=receipt,capture_native=lambda *args:None)
    with pytest.raises(ValueError,match='PRE_DISPATCH_UNVERIFIED'):collector(plan)
    assert sent==[]
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)

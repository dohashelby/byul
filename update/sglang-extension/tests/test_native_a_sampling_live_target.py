"""Declared original-shaped metadata for host parser plumbing only.

No Runtime store/permissions bypass, capture issuer, HTTP or engine execution.
Actual Gateway and protected source originals remain Main's live dependency.
"""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingOriginal,SglangReuseASamplingResponseCapture,SglangReuseASamplingTrialCollector,
    factory,review_sampling_case)
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from guard_sglang.native_a.sglang_reuse_a_sampling_rejection_case import review_sampling_upstream_rejection
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from guard_sglang.native_a.sglang_reuse_a_live_target import SglangReuseALiveTargetIdentity
from test_native_a_live_target import selection,target
from test_native_a_sampling_conditions import declared
from test_native_a_sampling_trials import source_files


def specimen(tmp_path,version='0.5.23',*,kind='normal'):
    plan,expected,_=declared(tmp_path,version,expose_min=False);mode=selection()
    expected={**expected,'target_sha256':mode.reference_sha256}
    name={'normal':'normal-before','refusal':'min_tokens-single-invalid','native-error':'top_p-single-invalid'}[kind]
    rid=sha256_hex(name.encode())[:32]
    common=dict(schema_version='runtime-mvp-record/1.0',request_id=rid,upstream_request_id=rid,
        route='POST '+plan.scope['path'],backend_kind='sglang',data_origin='external_backend',stream=False,
        **{k:expected[k] for k in ('environment','run_id','observation_session_id','target_id')},
        target=target('2026-12-05T12:00:09Z'),policy=dict(sha256=expected['runtime_policy_sha256'],profile='default'),
        auth=dict(state='authenticated',principal_id='EXAMPLE-owned-actor'),request=dict(model='owned-model'))
    allowed=dict(result='ALLOWED',source='gateway',http_status=200)
    start={**deepcopy(common),'phase':'started','recorded_at':'2026-12-05T12:00:10Z','decision':allowed,
        'delivery':dict(attempted=False,response='none',backend_receipt='not_available')}
    status=200 if kind=='normal' else 400
    final={**deepcopy(common),'phase':'final','recorded_at':'2026-12-05T12:05:00Z',
        'http_start_status':status,'final_outcome':'completed','decision':allowed,
        'delivery':dict(attempted=True,response='completed',backend_receipt='not_available')}
    if kind=='refusal':
        final.update(recorded_at='2026-12-05T12:00:10Z',final_outcome='UNSUPPORTED_FIELD',
            decision=dict(result='INVALID',source='gateway',http_status=400,reason_code='UNSUPPORTED_FIELD',
                rule_id=None,message='unsupported field(s): min_tokens'),
            delivery=dict(attempted=False,response='none',backend_receipt='not_available'))
    elif kind=='native-error':
        final.update(final_outcome='ENGINE_REJECTED_REQUEST',
            decision=dict(result='ENGINE_REJECTED',source='engine',http_status=400,engine_http_status=400,
                reason_code='ENGINE_REJECTED_REQUEST',rule_id=None,message='engine rejected request'),
            delivery=dict(attempted=True,response='failed',backend_receipt='not_available',error_code='ENGINE_REJECTED_REQUEST'))
    raw=b'\n'.join(canonical_json(r) for r in ([final] if kind=='refusal' else [start,final]))
    cap=SglangReuseAFieldCapture(plan.binding(name,expected),sha256_hex(raw),sha256_hex(rid.encode()),
        plan.scope['gateway_source_sha256'],'a'*64,'b'*64,status,True,'c'*64)
    response=canonical_json(dict(model='owned-model',choices=[dict(message=dict(content='OWN-PRIVATE-NORMAL'),finish_reason='length')],usage=dict(completion_tokens=1)))
    original=SglangReuseASamplingOriginal(raw,cap,response,
        SglangReuseASamplingResponseCapture(cap.case_binding_sha256,sha256_hex(response),cap.response_receipt_sha256))
    return plan,expected,mode,name,original


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['normal','refusal'])
def test_exact_legacy_refuses_new_full_target_hash_and_only_live_mode_accepts_same_admitted_snapshot(version,kind,tmp_path):
    plan,expected,mode,name,original=specimen(tmp_path,version,kind=kind);before=original.journal
    assert not review_sampling_case(plan,name,original,expected=expected)['qualified']
    result=review_sampling_case(plan,name,original,expected=expected,target_identity=mode)
    assert result['qualified'] and result['original_context_verified']
    assert original.journal==before and result['journal_sha256']==sha256_hex(before)
    assert result['normal_completed']==(kind=='normal')


@pytest.mark.parametrize('damage',['pod','unknown','missing-time','future','final-refresh','stale-admission'])
@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_live_sampling_retains_strict_identity_and_admission_freshness_instead_of_final_response_expiry(damage,version,tmp_path):
    plan,expected,mode,name,original=specimen(tmp_path,version)
    rows=[json.loads(x) for x in original.journal.splitlines()]
    if damage=='pod':rows[0]['target']['pod_uid']='changed'
    elif damage=='unknown':rows[0]['target']['new_field']='unknown'
    elif damage=='missing-time':del rows[0]['target']['last_confirmed_at']
    elif damage=='future':rows[0]['target']['last_confirmed_at']='2026-12-05T12:00:11Z'
    elif damage=='final-refresh':rows[-1]['target']['last_confirmed_at']='2026-12-05T12:00:10Z'
    else:rows[0]['recorded_at']='2026-12-05T12:00:20Z'
    raw=b'\n'.join(canonical_json(r) for r in rows)
    original=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
    assert not review_sampling_case(plan,name,original,expected=expected,target_identity=mode)['qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_and_native_rejection_consumers_accept_live_context_but_still_require_independent_actual_native_proof(version,tmp_path):
    (tmp_path/'normal').mkdir();(tmp_path/'error').mkdir()
    plan,expected,mode,name,original=specimen(tmp_path/'normal',version)
    legacy=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=None)
    live=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=None,target_identity=mode)
    assert 'sampling_actual_normal_response_unqualified' in legacy['gaps']
    assert 'sampling_normal_source_capture_missing' in live['gaps']
    assert not live['source_argument_path_verified'] and not live['whole_scope_complete']
    plan,expected,mode,name,original=specimen(tmp_path/'error',version,kind='native-error')
    rejected=review_sampling_upstream_rejection(plan,name,original,expected=expected,native_review=None,target_identity=mode)
    assert rejected['original_context_verified'] and not rejected['qualified']
    assert not rejected['native_rejection_verified'] and 'sampling_native_rejection_capture_missing' in rejected['gaps']


@pytest.mark.parametrize('damage',['none','json-mode','collector-mode','wrong-reference','different-limit'])
def test_protected_live_factory_requires_one_exact_reference_and_configuration_before_callbacks(damage,tmp_path):
    plan,expected,mode,name,original=specimen(tmp_path);sent=[]
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:sent.append(r),target_identity=mode)
    config=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',
        policy_original=(tmp_path/'policy.json').read_bytes(),installed_gateway_files=source_files(),
        expected=expected,collector=collector,local_example=True,include_count_and_combination=True,target_identity=mode)
    if damage=='json-mode':config['target_identity']=mode.descriptor()
    elif damage=='collector-mode':config['target_identity']=None
    elif damage=='wrong-reference':config['expected']={**expected,'target_sha256':'0'*64}
    elif damage=='different-limit':config['target_identity']=SglangReuseALiveTargetIdentity(mode.reference_json,1,'d'*64,'e'*64)
    if damage=='none':
        executor=factory('sampling_validation',{'sglang_owned_sampling_live_trials':config})
        assert executor.target_identity==mode
        assert collector.snapshot()['live_target_identity']==mode.descriptor()
    else:
        with pytest.raises(ValueError):factory('sampling_validation',{'sglang_owned_sampling_live_trials':config})
    assert sent==[]


def test_saved_json_selector_cannot_enable_live_target_mode(tmp_path):
    plan,expected,mode,name,original=specimen(tmp_path)
    config=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        policy_original={},gateway_originals={},case_originals={},target_identity=mode.descriptor())
    with pytest.raises(ValueError,match='SAVED_CONFIGURATION_INVALID'):
        factory('sampling_validation',{'sglang_owned_sampling_trials':config})

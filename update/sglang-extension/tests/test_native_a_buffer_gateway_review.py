"""Same owned SSE Gateway metadata only; no actual server/client/source actor."""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_buffer_gateway_review import review_buffer_gateway_original
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from guard_sglang.native_a.sglang_reuse_a_live_target import SglangReuseALiveTargetIdentity
from guard_sglang.native_a.sglang_reuse_a_buffer_analysis import SglangReuseABufferRecordingExecutor
from test_native_a_buffer_preparation import args
from test_native_a_buffer_trials import setup as trial_setup

VERSIONS=['0.5.22','0.5.23']


def original(plan,role,expected,target,*,close=False):
    request=plan.request(role);rid=sha256_hex(request.case_id.encode())[:32]
    common=dict(schema_version='runtime-mvp-record/1.0',request_id=rid,upstream_request_id=rid,
        route='POST '+request.path,stream=True,backend_kind='sglang',data_origin='external_backend',target=deepcopy(target),
        **{k:expected[k] for k in ('environment','run_id','observation_session_id','target_id')},
        policy=dict(sha256=expected['runtime_policy_sha256'],profile='default'),auth=dict(state='authenticated',principal_id='OWN-ACTOR'),
        request=dict(model=plan.model),decision=dict(result='ALLOWED',source='gateway',http_status=200))
    rows=[dict(**deepcopy(common),phase='started',recorded_at='2026-12-07T00:00:01Z',delivery=dict(attempted=False,response='none')),
        dict(**deepcopy(common),phase='final',recorded_at='2026-12-07T00:01:00Z',delivery=dict(attempted=True,response='aborted' if close else 'completed'),
            http_start_status=200,final_outcome='client_disconnect' if close else 'completed')]
    raw=b'\n'.join(canonical_json(r) for r in rows)
    cap=SglangReuseAFieldCapture(request.case_binding_sha256,sha256_hex(raw),sha256_hex(rid.encode()),plan.scope['gateway_source_sha256'],
        'a'*64,'b'*64,200,not close,'c'*64)
    return SglangReuseAFieldCaseOriginal(raw,cap)


def expected_for(plan):
    return dict(environment='S',run_id='OWN-run',observation_session_id='OWN-session',target_id='OWN-target',
        target_sha256=plan.scope['target_sha256'],runtime_policy_sha256=plan.runtime_policy_sha256,principal_sha256=sha256_hex(b'OWN-ACTOR'))


def specimen(version,*,live=False):
    target=dict(example='OWN-EXACT-TARGET')
    if live:target=dict(registration='ok',target_id='OWN-target',instance_id='OWN-instance',instance_state='ok',verification_state='ok',
        pod_uid='OWN-pod',container_id='OWN-container',restart_count=0,image_digest='sha256:'+'d'*64,last_confirmed_at='2026-12-07T00:00:00Z')
    p,k=args(version);p[2]['target_sha256']=sha256_hex(canonical_json(target));plan=SglangReuseABufferInputPlan(*p,**k)
    expected=expected_for(plan);identity=SglangReuseALiveTargetIdentity(canonical_json(target),2,'e'*64,'f'*64) if live else None
    return plan,expected,target,identity


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('close',[False,True])
def test_SSE_completed_or_close_original_phase_metadata_never_becomes_actual_receiver_or_buffer_return(version,close):
    plan,expected,target,_=specimen(version);role='close-reader' if close else 'normal-before'
    result=review_buffer_gateway_original(plan,role,original(plan,role,expected,target,close=close),expected=expected)
    assert result['gateway_identity_metadata_consistent'] and result['original_completed_delivery_metadata_consistent'] is (not close)
    assert not result['actual_source_actor_authority_verified'] and not result['actual_SSE_body_or_recipient_verified']
    assert not result['actual_read_close_or_overlap_verified'] and not result['whole_scope_complete']
    assert b'OWN-ACTOR' not in canonical_json(result) and b'1111111111111111' not in canonical_json(result)


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['actor','policy','route','stream','upstream','target','phase','delivery','model','time','capture'])
def test_changed_gateway_identity_policy_phase_or_capture_cannot_match_selected_SSE_request(version,damage):
    plan,expected,target,_=specimen(version);value=original(plan,'normal-before',expected,target)
    rows=[json.loads(r) for r in value.journal.splitlines()]
    if damage=='actor':rows[0]['auth']['principal_id']='OWN-other'
    elif damage=='policy':rows[0]['policy']['sha256']='0'*64
    elif damage=='route':rows[0]['route']='/v1/chat/completions'
    elif damage=='stream':rows[0]['stream']=False
    elif damage=='upstream':rows[0]['upstream_request_id']='2'*32
    elif damage=='target':rows[0]['target']={'example':'OWN-other'}
    elif damage=='phase':rows[0]['phase']='final'
    elif damage=='delivery':rows[0]['delivery']['attempted']=True
    elif damage=='model':rows[0]['request']['model']='OWN-other'
    elif damage=='time':rows[0]['recorded_at']='2026-12-07T00:02:00Z'
    if damage=='capture':
        value=replace(value,capture=replace(value.capture,case_binding_sha256='0'*64))
        with pytest.raises(ValueError,match='CAPTURE_UNMATCHED'):review_buffer_gateway_original(plan,'normal-before',value,expected=expected)
    else:
        raw=b'\n'.join(canonical_json(r) for r in rows);value=replace(value,journal=raw,capture=replace(value.capture,journal_sha256=sha256_hex(raw)))
        review=review_buffer_gateway_original(plan,'normal-before',value,expected=expected)
        assert not review['gateway_identity_metadata_consistent'] and review['gaps']


@pytest.mark.parametrize('version',VERSIONS)
def test_live_admission_freshness_uses_START_and_frozen_snapshot_not_slow_FINAL_age(version):
    plan,expected,target,identity=specimen(version,live=True);value=original(plan,'normal-before',expected,target)
    result=review_buffer_gateway_original(plan,'normal-before',value,expected=expected,target_identity=identity)
    assert result['gateway_identity_metadata_consistent']  # FINAL59sec later; admission max-age2sec.
    rows=[json.loads(r) for r in value.journal.splitlines()];rows[-1]['target']['restart_count']=1
    raw=b'\n'.join(canonical_json(r) for r in rows);value=replace(value,journal=raw,capture=replace(value.capture,journal_sha256=sha256_hex(raw)))
    assert not review_buffer_gateway_original(plan,'normal-before',value,expected=expected,target_identity=identity)['gateway_identity_metadata_consistent']


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('missing',[False,True])
def test_optional_context_binding_reaches_existing_diagnostic_analysis_with_safe_metadata_only(tmp_path,version,missing):
    target=dict(example='OWN-EXACT-TARGET')
    check,_,env,_,_,policy,c,_,_,captures,sink=trial_setup(tmp_path,version,target=target)
    expected=expected_for(c.plan);c.bind_gateway_context(expected)
    c.send_group=lambda controls:{control.request.case_id:(replace(original(c.plan,control.role,expected,target),capture=None)
        if missing else original(c.plan,control.role,expected,target)) for control in controls}
    ex=SglangReuseABufferRecordingExecutor(scope=c.plan.scope,policy_values_sha256=c.plan.policy_sha,receipt=c.receipt,
        prepared=c.prepared,collector=c,local_example=True)
    try:draft=ex.run(check,env,policy,None,tmp_path/'draft')
    finally:sink.close()
    assert captures==[True] and c.snapshot()['Gateway_context_bound']
    for row in c.snapshot()['original_metadata'].values():
        review=row['Gateway_original_review'];assert review['gateway_identity_metadata_consistent'] is (not missing)
        assert not review['actual_source_actor_authority_verified'] and not review['whole_scope_complete']
    assert draft.status=='ABORTED' and draft.normal_control.succeeded is None and not draft.observations['activation_scope_complete'].value
    with pytest.raises(ValueError,match='BIND_INVALID'):c.bind_gateway_context(expected)


@pytest.mark.parametrize('version',VERSIONS)
def test_cross_case_reused_request_ID_is_sticky_ambiguity_even_with_individually_valid_phase_metadata(tmp_path,version):
    target=dict(example='OWN-EXACT-TARGET');check,_,env,_,_,policy,c,_,_,_,sink=trial_setup(tmp_path,version,target=target)
    expected=expected_for(c.plan);c.bind_gateway_context(expected)
    def same_id(controls):
        result={}
        for control in controls:
            value=original(c.plan,control.role,expected,target);rows=[json.loads(r) for r in value.journal.splitlines()]
            for row in rows:row['request_id']=row['upstream_request_id']='1'*32
            raw=b'\n'.join(canonical_json(row) for row in rows)
            result[control.request.case_id]=replace(value,journal=raw,capture=replace(value.capture,
                journal_sha256=sha256_hex(raw),request_id_sha256=sha256_hex(('1'*32).encode())))
        return result
    c.send_group=same_id
    ex=SglangReuseABufferRecordingExecutor(scope=c.plan.scope,policy_values_sha256=c.plan.policy_sha,receipt=c.receipt,
        prepared=c.prepared,collector=c,local_example=True)
    try:draft=ex.run(check,env,policy,None,tmp_path/'draft')
    finally:sink.close()
    for meta in c.snapshot()['original_metadata'].values():
        review=meta['Gateway_original_review']
        assert not review['gateway_identity_metadata_consistent'] and not review['original_completed_delivery_metadata_consistent']
        assert 'buffer_Gateway_request_id_reused_across_cases' in review['gaps']
    assert not draft.observations['activation_scope_complete'].value

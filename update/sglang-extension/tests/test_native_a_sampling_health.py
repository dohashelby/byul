"""Original upstream content-free projection, explicit EXAMPLE captures only.

No health server, HTTP/network/engine/timeout injection or GPU is run.
"""
from dataclasses import replace
import json
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
from guard_sglang.native_a.sglang_reuse_a_sampling_health import (
    SglangReuseASamplingHealthCapture,SglangReuseASamplingHealthOriginal,
    sampling_health_request,sampling_health_original,review_sampling_health)
from test_native_a_sampling_trials import setup,exe,definition


def health(plan,expected,option,*,status=200,qualified=True):
    request=sampling_health_request(plan,option,expected=expected)
    def verify(**kw):
        return SglangReuseASamplingHealthCapture(kw['case_binding_sha256'],kw['original_sha256'],
            expected['target_sha256'],plan.scope['source_manifest_sha256'],type(status) is int,'a'*64,'b'*64)
    return sampling_health_original(request,dict(outcome=status,body='OWNED-PRIVATE-HEALTH-CONTENT'),
                                     verify_capture=verify if qualified else None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('status',[200,503,'timeout'])
def test_original_safe_projection_keeps_actual_probe_outcome_without_body_or_inference_promotion(version,status,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path,version)
    original=health(plan,expected,'temperature',status=status)
    result=review_sampling_health(plan,'temperature',original,expected=expected)
    assert result['qualified'] and result['status']==str(status)
    assert b'OWNED-PRIVATE-HEALTH-CONTENT' not in original.wire
    assert b'original_body_sha256' in original.wire
    assert result['inference_completion_verified'] is result['worker_or_device_completion_verified'] is False
    assert 'OWNED-PRIVATE' not in repr(original)


@pytest.mark.parametrize('damage',['missing-cap','json-cap','source','target','clock','receipt','incomplete','extra','wrong-case'])
def test_http_or_json_flags_wrong_source_target_clock_and_cross_case_never_qualify_health(damage,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path);original=health(plan,expected,'temperature')
    if damage=='missing-cap':original=replace(original,capture=None)
    elif damage=='json-cap':original=replace(original,capture=original.capture.__dict__)
    elif damage=='incomplete':original=replace(original,capture=replace(original.capture,response_complete=False))
    elif damage in {'source','target','clock','receipt'}:
        field={'source':'source_manifest_sha256','target':'target_sha256','clock':'clock_receipt_sha256','receipt':'original_sha256'}[damage]
        original=replace(original,capture=replace(original.capture,**{field:None if damage=='clock' else '0'*64}))
    elif damage=='extra':
        doc=json.loads(original.wire);doc['raw_output']='FORBIDDEN';original=replace(original,wire=canonical_json(doc))
    if damage in {'missing-cap','json-cap','incomplete'}:
        assert not review_sampling_health(plan,'temperature',original,expected=expected)['qualified']
    else:
        with pytest.raises(ValueError):review_sampling_health(plan,'top_p' if damage=='wrong-case' else 'temperature',original,expected=expected)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_per_option_health_is_independent_after_control_and_same_original_observation_field_only(version,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path,version);events=[]
    def actual_sender(request):events.append('send:'+request.case_id);return send(request)
    def capture(request):
        assert events[-1]=='send:'+request.option+'-normal-after'
        assert request.method=='GET' and request.path=='/health'
        events.append('health:'+request.option)
        return health(plan,expected,request.option)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=actual_sender,capture_health=capture)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
                        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,pol,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert len(sent)==17 and len(events)==20
    assert draft.observations['sampling_health_results'].value=={o:'200' for o in plan.values['allowed_sampling_options']}
    assert draft.observations['sampling_health_results'].collected
    assert not draft.observations['runner_consumption_verified'].collected
    assert draft.data_origin==DataOrigin.EXAMPLE
    assert len(collector.health_originals)==3 and collector.snapshot()['health_capture_connected'] is True
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)
    assert len(events)==20


def test_unqualified_health_stays_missing_and_collection_failure_does_not_retry_or_erase_other_originals(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path);calls=[]
    def capture(request):
        calls.append(request.option)
        if request.option=='temperature':raise RuntimeError('PRIVATE-DO-NOT-EXPORT')
        return health(plan,expected,request.option,qualified=False)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,capture_health=capture)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
                        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,pol,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert draft.status=='ABORTED' and not draft.observations['sampling_health_results'].collected
    assert len(calls)==len(set(calls))==3 and len(sent)==17
    review=json.loads(draft.artifacts[0].path.read_bytes());assert len(review['trials'])==17
    assert 'PRIVATE' not in str(review)


@pytest.mark.parametrize('response',[dict(outcome=True),dict(outcome=200,body='\ud800'),dict(outcome=200,body='x'*65537)])
def test_invalid_private_response_raises_only_bounded_error(response,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    request=sampling_health_request(plan,'temperature',expected=expected)
    with pytest.raises(ValueError,match='HEALTH_RESPONSE_INVALID'):
        sampling_health_original(request,response)


def test_explicit_factory_evidence_contract_is_lazy_and_reuses_current_original_helper(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    request=evidence_contract('sglang_owned_sampling_health_request',plan,'top_p',expected=expected)
    original=evidence_contract('sglang_owned_sampling_health_original',request,dict(outcome=200,body='{}'))
    assert not evidence_contract('sglang_owned_sampling_health_review',plan,'top_p',original,expected=expected)['qualified']

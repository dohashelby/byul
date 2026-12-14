"""EXAMPLE metadata/capture contracts only; no native engine or GPU evidence.

The source-labeled specimens below are deliberately declared unit data. Their
protected test capture exercises the consumer, not real target qualification.
"""
from copy import deepcopy
from dataclasses import replace
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_rejections import bind_rejection_asgi
from guard_sglang.native_a.sglang_reuse_a_sampling_rejection_case import (
    SglangReuseASamplingRejectionCapture,review_sampling_upstream_rejection)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingOriginal,SglangReuseASamplingResponseCapture,review_sampling_case)
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from test_native_a_sampling_live_cohort import setup
from test_native_a_sampling_error_site import error_fixture


def trace_fixture(tmp_path,version):
    _,_,errors,_=error_fixture(tmp_path,version)
    from guard_sglang.native_a.sglang_reuse_a_sampling_rejections import scalar_rejection_candidates
    event=errors['pairs'][0]['error']
    sites=dict(point=event['point'],version=version,source_sha256=event['source_sha256'],
        code_sha256=event['code_sha256'],rules={'top_p_open_zero_closed_one':event['error_site']['instruction_offset']})
    candidate=scalar_rejection_candidates(errors,sites)['candidates'][0]
    identity={k:candidate[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256')}
    before=candidate['call_ns']-2;after=candidate['error_ns']+2
    events=[dict(**identity,phase='APP_ENTER',selection_scope_sha256=candidate['scope_sha256'],monotonic_ns=before),
        dict(**identity,phase='RESPONSE_START_SEND_RETURN',http_status=400,monotonic_ns=after),
        dict(**identity,phase='APP_RETURN',monotonic_ns=after+1)]
    parent=dict(**identity,point='TokenizerManager._create_tokenized_object',phase='RAISE',
        source_pair_verified=True,asgi_active_through_call=True,started_ns=before+1,finished_ns=after-1)
    summary=dict(context=candidate['context'],asgi=events,calls=[parent],recording_closed=True,gaps=[])
    records=[dict(summary=summary)]
    return candidate,records,[dict(native_dto_candidates=[])]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_closed_asgi_error_trace_never_promotes_observed_absence_to_downstream_proof(tmp_path,version):
    candidate,records,front=trace_fixture(tmp_path,version)
    result=bind_rejection_asgi(candidate,records,front)
    assert result['same_asgi_rejection_trace_bound']
    assert result['asgi_rejection_trace']['http_status']==400
    assert not result['downstream_nonarrival_verified'] and not result['current_source_target_qualified']
    assert candidate.get('asgi_rejection_trace') is None


@pytest.mark.parametrize('damage',['context','duplicate','open','status','other-id','order','source-gap','cutoff','dispatch','dto',
    'parent-missing','parent-return','parent-source','parent-clock'])
def test_closed_trace_cross_request_or_partial_source_and_downstream_observation_cannot_qualify(damage,tmp_path):
    candidate,records,front=trace_fixture(tmp_path,'0.5.23');summary=records[0]['summary']
    if damage=='context':summary['context']={**summary['context'],'pid':summary['context']['pid']+1}
    elif damage=='duplicate':records.append(deepcopy(records[0]))
    elif damage=='open':summary['asgi'].pop()
    elif damage=='status':summary['asgi'][1]['http_status']=200
    elif damage=='other-id':summary['asgi'][2]['asgi_invocation_hmac_sha256']='0'*64
    elif damage=='order':summary['asgi'][1]['monotonic_ns']=candidate['call_ns']-2
    elif damage=='source-gap':summary['gaps']=['native_call_source_unverified']
    elif damage=='cutoff':summary['recording_closed']=False
    elif damage=='parent-missing':summary['calls']=[]
    elif damage=='parent-return':summary['calls'][0]['phase']='RETURN'
    elif damage=='parent-source':summary['calls'][0]['source_pair_verified']=False
    elif damage=='parent-clock':summary['calls'][0]['finished_ns']=candidate['call_ns']
    elif damage=='dispatch':summary['calls']=[dict(point='TokenizerManager._send_one_request',
        **{k:candidate[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256')})]
    else:front[0]['native_dto_candidates']=[dict(dto={**candidate})]
    assert not bind_rejection_asgi(candidate,records,front)['same_asgi_rejection_trace_bound']


def upstream_fixture(tmp_path,version):
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.gateway.relay import engine_rejection
    plan,prepared,state,policy,expected,target=setup(tmp_path,version);name='top_p-single-invalid'
    body=canonical_json(plan.body(name))
    decision=validate_request(body,'application/json',state)
    assert (decision.result,decision.reason_code,decision.message)==(
        'INVALID','INVALID_EXTRA_FIELD','extra field top_p violates min_exclusive')
    # Historical EXAMPLE decision captured from c932ab19's validate_request
    # for this exact body and policy. Only the legacy two-record consumer
    # is exercised here. V3 refuses this request before dispatch.
    from serving_runtime.gateway.validator import Decision
    assert sha256_hex(body)=='ebfbaf4f43117c2ba3faf246f2413a5540986b7a8d3062f2944dc3e4332df30c'
    assert sha256_hex(policy)=='90d691ab0fbc3909b73920cf9e1c33bdbfa5d7a4f01072872b0fadf2299bdd31'
    admitted=Decision(result='ALLOWED',http_status=200,reason_code='REQUEST_ALLOWED',
        rule_id=None,message='request is allowed',model='owned-model',max_tokens=1,
        extra_fields=(('top_p','validate'),))
    rejected=engine_rejection(400,b'PRIVATE-ENGINE-ERROR-NOT-EXPORTED',admitted,truncated=False)
    recorder=RequestRecords(tmp_path/'records',expected['observation_session_id'],lambda:state,'sglang',
        environment='S',run_id=expected['run_id'],target_context=lambda:target)
    recorder.clear_context('POST '+plan.scope['path']);recorder.bind_context(state)
    recorder.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
    rid='a'*32
    first=recorder.build('started',rid,admitted,attempted=False,backend_receipt='not_available',response='none',error_code=None)
    last=recorder.build('final',rid,rejected,attempted=True,backend_receipt='not_observed',response='failed',
        error_code=rejected.reason_code,http_start_status=400,final_outcome=rejected.reason_code)
    raw=b'\n'.join(canonical_json(e) for e in (first,last))
    cap=SglangReuseAFieldCapture(plan.binding(name,expected),sha256_hex(raw),sha256_hex(rid.encode()),
        plan.scope['gateway_source_sha256'],'b'*64,'c'*64,response_status=400,response_complete=True,response_receipt_sha256='d'*64)
    response=canonical_json(dict(error=dict(code='ENGINE_REJECTED_REQUEST')))
    original=SglangReuseASamplingOriginal(raw,cap,response,SglangReuseASamplingResponseCapture(
        cap.case_binding_sha256,sha256_hex(response),cap.response_receipt_sha256))
    candidate,records,front=trace_fixture(tmp_path,version);candidate=bind_rejection_asgi(candidate,records,front)
    native=dict(schema='guard-sglang-sampling-trial-native-review/1',original_pair={'unit_example_sha256':'e'*64},
        cases={name:dict(frontend_scalar_rejection_candidates=[candidate])})
    capture=SglangReuseASamplingRejectionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,
        cap.journal_sha256,cap.request_id_sha256,cap.response_receipt_sha256,
        sha256_hex(canonical_json(native['original_pair'])),sha256_hex(canonical_json(candidate)),
        '1'*64,'2'*64,'3'*64)
    return plan,name,original,expected,native,capture,prepared,policy


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_admission_then_engine_rejection_requires_independent_response_and_native_receipts(tmp_path,version):
    plan,name,original,expected,native,capture,_,_=upstream_fixture(tmp_path,version)
    assert not review_sampling_case(plan,name,original,expected=expected)['qualified']
    result=review_sampling_upstream_rejection(plan,name,original,expected=expected,native_review=native,capture=capture)
    assert result['qualified'] and result['native_rejection_verified'] and result['status']=='400'
    assert not result['rejected_before_relay'] and not result['normal_completed']
    assert 'sampling_required_current_source_decision_unobserved' not in result['gaps']
    assert b'PRIVATE-ENGINE-ERROR' not in canonical_json(result)
    for untrusted in (None,vars(capture)):
        assert not review_sampling_upstream_rejection(plan,name,original,expected=expected,native_review=native,capture=untrusted)['qualified']


@pytest.mark.parametrize('damage',['case','attempt','response-receipt','pair','candidate','source','identity','coverage',
    'response-body','response-cap','actor','engine-code','engine-status','delivery','started','request',
    'rule','constraint','asgi','dispatch'])
def test_engine_http_error_or_other_cause_cannot_replace_same_case_scalar_source_receipt(damage,tmp_path):
    plan,name,original,expected,native,capture,_,_=upstream_fixture(tmp_path,'0.5.23')
    fields={'case':'case_binding_sha256','attempt':'case_attempt_sha256','response-receipt':'response_receipt_sha256',
        'pair':'original_pair_sha256','candidate':'rejection_candidate_sha256','source':'native_source_verification_receipt_sha256',
        'identity':'private_identity_verification_receipt_sha256','coverage':'closed_hook_coverage_receipt_sha256'}
    if damage in fields:
        capture=replace(capture,**{fields[damage]:'0'*64 if damage not in {'source','identity','coverage'} else None})
    elif damage=='response-body':original=replace(original,response=b'other-response')
    elif damage=='response-cap':original=replace(original,response_capture=None)
    elif damage in {'rule','constraint','asgi','dispatch'}:
        c=native['cases'][name]['frontend_scalar_rejection_candidates'][0]
        if damage=='rule':c['rule']='minimum_not_above_maximum'
        elif damage=='constraint':c['exact_source_raise_and_snapshot_constraint_matched']=False
        elif damage=='asgi':c['same_asgi_rejection_trace_bound']=False
        else:c['asgi_rejection_trace']['http_status']=422
        capture=replace(capture,rejection_candidate_sha256=sha256_hex(canonical_json(c)))
    else:
        rows=[json.loads(line) for line in original.journal.splitlines()]
        if damage=='actor':rows[1]['auth']['principal_id']='OTHER'
        elif damage=='engine-code':rows[1]['decision']['reason_code']='ENGINE_CAPACITY_REJECTED'
        elif damage=='engine-status':rows[1]['decision']['engine_http_status']=429
        elif damage=='delivery':rows[1]['delivery']['attempted']=False
        elif damage=='started':rows[0]['decision']['result']='INVALID'
        else:rows[1]['request']['n']=2
        raw=b'\n'.join(canonical_json(r) for r in rows)
        original=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
        capture=replace(capture,journal_sha256=sha256_hex(raw))
    try:result=review_sampling_upstream_rejection(plan,name,original,expected=expected,native_review=native,capture=capture)
    except ValueError:return
    assert not result['qualified']


@pytest.mark.parametrize('qualifier_result',['missing','json','unbound-capture'])
def test_executor_calls_qualifier_once_after_sealed_native_cut_and_cannot_accept_json_or_rewrite_original_review(tmp_path,qualifier_result):
    from types import SimpleNamespace
    from guard.models import Ref,DataOrigin
    from guard.adapters.vllm_lifecycle_sensor import _context
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort,SglangReuseASamplingTrialCollector
    from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import CAPTURE_SCHEMA
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from test_native_a_sampling_trials import exe,definition
    from test_native_a_sampling_trial_native import packet
    from test_native_a_input_path import recording
    plan,name,original,expected,native,unbound,prepared,policy=upstream_fixture(tmp_path,'0.5.23')
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True);prepared=cohort['prepared']
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3);context=_context()
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(plan.scope['version'])['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    lines=[];previous='0'*64
    for i,(event,payload) in enumerate([('START',start),('END',dict(reason='SEALED'))]):
        line=canonical_json(dict(seq=i,event=event,payload=payload,monotonic_ns=100+i,previous_sha256=previous))+b'\n'
        previous=sha256_hex(line);lines.append(line)
    raw_input=recording(prepared,[],context)
    source=SglangReuseASamplingNativeOriginal(
        canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
            prepared['assets']['input-path-req08-settings.json']['sha256'],raw_input,context)),
        canonical_json(packet(CAPTURE_SCHEMA,receipt['session'],receipt['config_sha256'],b''.join(lines),context)),{})
    order=[];sent=[]
    def send(request):
        sent.append(request.case_id)
        return original if request.case_id==name else SglangReuseASamplingOriginal(b'{}')
    def capture(*args):order.append('sealed-cut');return source
    def qualify(actual,case,received,sealed,review):
        assert order[0]=='sealed-cut' and len(sent)==len(plan.cases) and sealed is source
        order.append(case);review['cases'][case]['frontend_scalar_rejection_candidates'].append({'do_not_mutate':True})
        if qualifier_result=='json':return vars(unbound)
        if qualifier_result=='unbound-capture':return unbound
        return None
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,cohort=cohort,
        sampling_receipt=receipt,capture_native=capture,qualify_rejection=qualify)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=plan.scope['version']),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,policy,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert order==['sealed-cut','temperature-single-invalid','top_p-single-invalid']
    assert all(not c['frontend_scalar_rejection_candidates'] for c in collector.native_review['cases'].values())
    assert len(sent)==len(set(sent))==len(plan.cases)
    assert not draft.observations['runner_consumption_verified'].collected
    if qualifier_result=='missing':assert not collector.rejection_captures
    else:assert draft.status=='ABORTED'
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)

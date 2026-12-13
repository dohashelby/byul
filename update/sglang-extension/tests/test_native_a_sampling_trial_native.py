"""Owned private witness files + declared closed reader packets, not GPU.

Metadata packets below are CPU test specimens. Real pinned reader/Writer paths
are tested independently in sampling_session; no fake engine event is created.
"""
from copy import deepcopy
from dataclasses import replace
import base64,json,stat,time
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import (
    SglangReuseASamplingNativeOriginal,review_sampling_native_original)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
from guard_sglang.native_a.sglang_reuse_a_sampling_collection import CAPTURE_SCHEMA
from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256,SglangReuseANativeMembershipCohort
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from test_native_a_sampling_trials import setup,exe,definition
from test_native_a_exact_asgi import fixture as exact
from test_native_a_input_path import recording


def packet(schema,session,settings,raw,context):
    now=time.monotonic_ns()
    return dict(schema=schema,session=session,settings_sha256=settings,action='seal',sealed_marker_verified=True,
        directory_identity=[1,2,context['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context={**context,'pid':context['pid']+100},started_ns=now,finished_ns=now+1,
        files=[dict(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,context['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=context,context_after=context,same_executable_before=True,same_executable_after=True)],
        producer_authenticated=False)


def originals(tmp_path,version):
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(exact(version)[0].scope);context=_context();keyfile='input-path-req08-key.json'
    scope.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],context_sha256=sha256_hex(canonical_json(context)))
    plan,expected,policy,send,sent=setup(tmp_path,version,scope=scope)
    cohort=evidence_contract('sglang_owned_sampling_trial_cohort',plan,prepared,signed_body_registration=True);prepared=cohort['prepared']
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    previous='0'*64;lines=[]
    for i,(event,payload) in enumerate([('START',start),('END',{'reason':'SEALED'})]):
        raw=canonical_json(dict(seq=i,event=event,monotonic_ns=100+i,previous_sha256=previous,payload=payload))+b'\n'
        lines.append(raw);previous=sha256_hex(raw)
    sampling=canonical_json(packet(CAPTURE_SCHEMA,receipt['session'],receipt['config_sha256'],b''.join(lines),context))
    raw=recording(prepared,[],context)
    inputs=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
        prepared['assets']['input-path-req08-settings.json']['sha256'],raw,context))
    root=tmp_path/'private-member';root.mkdir(mode=0o700)
    members=SglangReuseANativeMembershipCohort(root,prepared['cohort_selection_scopes'],prepared['session'])
    session,key,digest=decode_key(private[keyfile]);members.bind(session,key,digest);wires={}
    for i,(logical,native) in enumerate(cohort['logical_to_native_case'].items()):
        member=members.members[native];member.directory.mkdir(parents=True,mode=0o700)
        assert member.publish('owned-unit-native-'+str(i),context,
            dict(pid=context['pid'],closed=False,request=f'{i+1:064x}',invocation=f'{i+17:064x}'))
        wires[logical]=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',
            reader_context=context,capture=member.capture(context),producer_authenticated=False))
    return plan,expected,policy,send,sent,cohort,receipt,SglangReuseASamplingNativeOriginal(inputs,sampling,wires)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_closed_separate_source_packets_actual_private_witnesses_join_each_normal_case_without_false_consumption(version,tmp_path):
    plan,expected,policy,send,sent,cohort,receipt,original=originals(tmp_path,version)
    result=review_sampling_native_original(plan,cohort,receipt,original)
    assert len(result['cases'])==12 and result['missing_cases']==[]
    assert len({r['native_request_hmac_sha256'] for r in result['cases'].values()})==12
    assert all('sampling_same_request_normalized_host_return_unobserved' in r['gaps'] for r in result['cases'].values())
    assert result['final_runner_consumption_verified'] is result['device_values_verified'] is False
    assert result['producer_authenticated'] is result['current_target_and_source_qualified'] is False
    assert 'sampling_host_scalar_native_return_unobserved' in result['sampling_recording_gaps']
    assert b'owned-unit-native-' not in canonical_json(result)


@pytest.mark.parametrize('damage',['cohort','session','raw-field','cross-case','packet-hash'])
def test_exact_raw_source_session_and_same_case_witness_guards_not_replaced_by_claimed_flags(damage,tmp_path):
    plan,expected,policy,send,sent,cohort,receipt,original=originals(tmp_path,'0.5.23')
    if damage=='cohort':
        cohort=deepcopy(cohort);cohort['logical_to_native_case']['normal-before']='0-after'
    elif damage=='cross-case':
        wires=dict(original.membership_wires);wires['normal-before']=wires['normal-final'];original=replace(original,membership_wires=wires)
    else:
        data=json.loads(original.sampling_packet)
        if damage=='session':data['session']='0'*32
        elif damage=='raw-field':data['raw_tokens']='FORBIDDEN-UNIT-FIELD'
        else:data['files'][0]['sha256']='0'*64
        original=replace(original,sampling_packet=canonical_json(data))
    with pytest.raises(ValueError):review_sampling_native_original(plan,cohort,receipt,original)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_once_after_all_trials_seal_callback_feeds_same_executor_artifact_not_original_runner_gate(version,tmp_path):
    from guard.models import Ref,DataOrigin
    from types import SimpleNamespace
    plan,expected,policy,send,sent,cohort,receipt,original=originals(tmp_path,version);cuts=[]
    def capture(actual,selected,sampling):
        assert len(sent)==17 and actual.scope_sha==plan.scope_sha
        assert selected==cohort and sampling==receipt;cuts.append('one-final-cut');return original
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,cohort=cohort,
        sampling_receipt=receipt,capture_native=capture)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,policy,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert cuts==['one-final-cut'] and collector.snapshot()['native_capture_reviewed'] is True
    assert not draft.observations['runner_consumption_verified'].collected
    review=json.loads(draft.artifacts[0].path.read_bytes());assert len(review['native']['cases'])==12
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)
    assert cuts==['one-final-cut'] and len(sent)==17


def test_missing_membership_and_failed_final_capture_preserve_normal_response_originals_without_resend(tmp_path):
    plan,expected,policy,send,sent,cohort,receipt,original=originals(tmp_path,'0.5.23')
    missing=review_sampling_native_original(plan,cohort,receipt,replace(original,membership_wires={}))
    assert len(missing['missing_cases'])==12 and all(not r['candidates'] for r in missing['cases'].values())
    def unavailable(*args):raise RuntimeError('PRIVATE-DO-NOT-EXPORT')
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send,cohort=cohort,
        sampling_receipt=receipt,capture_native=unavailable)
    from guard.models import Ref,DataOrigin
    from types import SimpleNamespace
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,policy,collector).run(definition(),env,plan.values,None,tmp_path/'gap-draft')
    assert len(sent)==17 and draft.status=='ABORTED'
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert len(review['trials'])==17 and all(r['qualified'] for r in review['trials'])
    assert draft.abort_reason=='SAMPLING_CASE_OR_NATIVE_COLLECTION_INCOMPLETE'
    assert collector.native_review is None and 'PRIVATE' not in str(collector.snapshot())
    assert collector.snapshot()['errors']['native-final-capture']=='SAMPLING_NATIVE_FINAL_CAPTURE_UNAVAILABLE'


@pytest.mark.parametrize('damage',[None,'asgi','send','context','duplicate'])
def test_normalized_dto_requires_exact_input_asgi_and_native_dispatch_pair(damage):
    from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import _input_dispatch_bound
    value=dict(asgi_request_hmac_sha256='1'*64,asgi_invocation_hmac_sha256='2'*64)
    scope='3'*64;rid='4'*64;ctx=_context()
    dto=dict(scope_sha256=scope,native_request_hmac_sha256=rid,context=ctx,monotonic_ns=20,**value)
    front=[dict(native_dto_candidates=[dict(dto=dto,normalized_object_to_native_dto=True)])]
    enter=dict(phase='APP_ENTER',selection_scope_sha256=scope,monotonic_ns=10,**value)
    send=dict(point='TokenizerManager._send_one_request',phase='RETURN',source_pair_verified=True,
        asgi_active_through_call=True,started_ns=21,state=dict(native_request_hmac_sha256=[rid]),**value)
    records=[dict(summary=dict(context=ctx,asgi=[enter],calls=[send]))]
    if damage=='asgi':enter['asgi_invocation_hmac_sha256']='0'*64
    elif damage=='send':send['state']['native_request_hmac_sha256']=['0'*64]
    elif damage=='context':records[0]['summary']['context']={**ctx,'pid':ctx['pid']+1}
    elif damage=='duplicate':records.append(deepcopy(records[0]))
    assert _input_dispatch_bound(records,front,scope,rid,value) is (damage is None)

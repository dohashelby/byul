"""EXAMPLE first-ID parser/note and actual private membership FD, no engine."""
from dataclasses import replace
from pathlib import Path
import json,os
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_response_ids import install_response_ids
from guard_sglang.native_a.sglang_reuse_a_response_identity import bind_identity_trial_response_note,SglangReuseAResponseIdentityCapture
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding,signed_gateway_case_header,_CaseIO
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from guard_sglang.native_a.sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayExecutor
from test_native_a_identity_gateway_trials import setup
from test_native_a_gateway_case_binding import IO


def observer(c,include_stream):
    from serving_runtime.gateway.backend import BackendConfig
    from serving_runtime.gateway.relay import Relay
    _,key,_=decode_key(c.private)
    relay=Relay(replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang'),5,5,5)
    binding=SglangOwnedGatewayCaseBinding(c.plan.scopes,key=key,case_stream_modes=c.plan.stream_modes,
        gateway_image=IMAGE_REFERENCE,version=c.plan.scope['version'])
    obs=install_response_ids(relay,binding=binding,key=key,version=c.plan.scope['version'],gateway_image=IMAGE_REFERENCE,
        context_provider=_context,source_receipt_sha256='e'*64,emit=lambda event:None,include_stream=include_stream)
    return relay,binding,obs


def note_and_member(tmp_path,c,case,field,relay,binding,*,other=False):
    from serving_runtime.gateway.relay import _StreamResponseId
    request=c.plan.request(case);scope=c.plan.scopes[case];rid=json.loads(field.journal.splitlines()[0])['request_id']
    body=canonical_json(request.body);header=signed_gateway_case_header(request.observation_request(),encoded_body=body,scope=scope,key=binding.key)
    state=binding._begin(header,request.path,rid);assert state is not None;token=binding.current.set(state)
    native_id='OWN-PRIVATE-native-response-'+case;observed=native_id if not other else 'OTHER-native-id'
    try:
        assert _CaseIO(IO(body,header),state).read_request_body(len(body))==body
        assert binding.claim(json.loads(field.journal.splitlines()[0])) is not None
        if request.stream:
            stream=_StreamResponseId();wire=b'data: '+canonical_json(dict(id=observed))+b'\n\n';notes=0
            for off in range(0,len(wire),3):
                found,value=stream.feed(wire[off:off+3])
                if found:notes+=1;assert relay._response_ids.note(rid,value) is None
            assert notes==1 and stream.feed(b'data: {}\n')==(False,None)
        else:assert relay._response_ids.note(rid,observed) is None
    finally:binding.current.reset(token)
    assert relay.response_id_receipt(rid)=='engine_response_id_mismatch'
    session,key,digest=decode_key(c.private);ctx=_context();parent=tmp_path/case;parent.mkdir(mode=0o700)
    directory=parent/session;directory.mkdir(mode=0o700)
    member=SglangReuseANativeMembership(directory,scope);member.bind(session,key,digest)
    assert member.publish(native_id,ctx,dict(pid=os.getpid(),closed=False,
        request=fingerprint(key,'asgi-header',rid.encode()),invocation='a'*64))
    raw=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',reader_context=ctx,capture=member.capture(ctx),producer_authenticated=False))
    assert native_id.encode() not in raw
    return raw


def qualifier(c):
    def verify(**kw):
        return SglangReuseAResponseIdentityCapture(c.plan.scope['version'],c.plan.request(kw['case_id']).case_binding_sha256,
            kw['scope_sha256'],kw['original_sha256'],kw['event_sha256'],kw['context_sha256'],'e'*64,'f'*64)
    return verify


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','other','missing','unqualified','mapped-cap'])
def test_selected_SSE_first_id_and_original_dispatch_join_with_exact_domains_only(tmp_path,version,mode):
    _,_,_,_,_,c,*_=setup(tmp_path,version);case='4-before';field=c.send_pair((c.plan.request(case),c.plan.request('4-after')))[case]
    relay,binding,obs=observer(c,mode!='missing');member=note_and_member(tmp_path,c,case,field,relay,binding,other=mode=='other')
    raw=canonical_json(obs.snapshot());verify=qualifier(c)
    if mode=='unqualified':verify=None
    elif mode=='mapped-cap':verify=lambda **kw:vars(qualifier(c)(**kw))
    result=bind_identity_trial_response_note(c.plan,c.prepared,case,field,member,c.private,raw,expected=c.expected,verify_capture=verify)
    assert result['response_note_dispatch_consistent'] is (mode not in {'other','missing'})
    assert result['Gateway_response_note_source_qualified'] is (mode=='same')
    assert not any(result[k] for k in ('native_dispatch_source_qualified','native_output_body_origin_verified','whole_scope_complete',
        'Runtime_response_classification_changed','all_sse_events_verified','independent_arrival_verified'))
    assert b'OWN-PRIVATE-native-response' not in raw and binding.key.hex().encode() not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','missing','other'])
def test_final_original_snapshot_enters_existing_JSON_SSE_executor_and_Guard_insufficiency(tmp_path,version,mode):
    from guard.models import Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseACohortNativeOriginal
    check,pack,env,policy,plan,c,sent,cuts,selected=setup(tmp_path,version)
    relay,binding,obs=observer(c,True);old_send=c.send_pair;old_capture=c.capture_native;members={};captures=[]
    def send(pair):
        originals=old_send(pair)
        for name,field in originals.items():
            if name in {'0-before','4-before'}:members[name]=note_and_member(tmp_path,c,name,field,relay,binding,other=mode=='other')
        return originals
    c.send_pair=send
    def native(*args):
        original=old_capture(*args);return SglangReuseACohortNativeOriginal(original.packet,members)
    c.capture_native=native
    def capture(*args):captures.append(args[2]);return canonical_json({} if mode=='missing' else obs.snapshot())
    c.bind_response_notes(capture,qualifier(c));ex=SglangReuseAIdentityGatewayExecutor(c,local_example=True)
    draft=ex.run(check,env,selected,None,tmp_path/'draft')
    assert len(captures)==1 and len(cuts)==1 and len(sent)==8
    assert draft.status=='ABORTED' and not draft.observations['output_binding_verified'].collected
    assert draft.observations['collection_complete'].value is False
    review=json.loads(draft.artifacts[0].path.read_bytes())['response_note_dispatch_review']
    assert set(review)==set(c.plan.cases)
    for name in ('0-before','4-before'):
        assert review[name]['response_note_dispatch_consistent'] is (mode=='same')
        assert review[name]['Gateway_response_note_source_qualified'] is (mode=='same')
    assert review['4-after']['gaps']==['dispatch_membership_original_missing']
    assert c.snapshot()['response_notes_original_sha256']==sha256_hex(c.response_notes_original)
    with pytest.raises(ValueError):c.bind_response_notes(capture,qualifier(c))
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,
            bytes=saved.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-NOTE-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-11',side='single',environment=env.ref(),
        execution=dict(status=draft.status,attempt_id='OWN-note-example',executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check,evd,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='OWN-note-example',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]

"""Actual local permit publisher and EXAMPLE source caps; no engine/network."""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import signed_gateway_case_header,_CaseIO
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from guard_sglang.native_a.sglang_reuse_a_permit_binding import (
    SglangReuseAPermitCaseOriginal,SglangReuseAPermitChainCapture,bind_permit_chain)
from test_native_a_response_identity import observer,insufficient_report
from test_native_a_gateway_case_binding import IO
from test_native_a_reused_identity import specimen
from test_native_a_reused_collection import setup,original_objects,assert_original_evd_res_report
from test_native_a_field_inputs import check,values


def originals(plan,prepared,name,journal,cap,private,expected):
    _,key,_=decode_key(private);_,binding,_=observer(prepared,key)
    start=json.loads(journal.splitlines()[0]);body=plan.build_body(name);wire=canonical_json(body)
    request=SglangReuseAPrivateFieldRequest(name,cap.case_binding_sha256,'POST',plan.scope['path'],sha256_hex(wire),body)
    header=signed_gateway_case_header(request,encoded_body=wire,scope=prepared['cohort_selection_scopes'][name],key=key)
    class Original:
        def append(self,row):return True
    stored={}
    def publish(case,raw):
        stored['permit']=raw
        return dict(case_id=case,committed=True,permit_sha256=sha256_hex(raw))
    records=SglangOwnedPermitRecords(Original(),scopes=prepared['cohort_selection_scopes'],key=key,
        expected={**expected,'model_alias':start['request']['model']},publish=publish,
        source_receipt_sha256='a'*64,case_binding=binding)
    state=binding._begin(header,request.path,start['request_id']);token=binding.current.set(state)
    try:
        assert _CaseIO(IO(wire,header),state).read_request_body(len(wire))==wire
        assert records.append(start) is True
    finally:binding.current.reset(token)
    permit=json.loads(stored['permit'])['value']
    ack=dict(schema='guard-sglang-req08-permit-relay/1',case_id=name,session=prepared['session'],
        target_sha256=plan.scope['target_sha256'],permit_sha256=sha256_hex(stored['permit']),
        request_sha256=cap.request_id_sha256,registration_sha256=permit['registration_sha256'],engine_commit_ack=True)
    status=dict(schema='guard-sglang-req08-permit-status/1',case_id=name,stage='gateway_ack',outcome='verified')
    # Relay ACK/status are declared test originals, never actual engine/transport proof.
    return SglangReuseAPermitCaseOriginal(stored['permit'],canonical_json(records.registration_snapshot()),
        canonical_json(status),canonical_json(ack))


def qualifier(prepared,caps):
    def verify(**kw):
        return SglangReuseAPermitChainCapture(prepared['version'],caps[kw['case_id']].case_binding_sha256,
            kw['scope_sha256'],kw['originals_sha256'],kw['source_receipt_sha256'],'e'*64)
    return verify


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','permit-missing','registration-missing','relay-status','ack-missing',
    'other-request','signature','unqualified','membership','json-cap'])
def test_each_control_stage_requires_same_original_and_never_proves_worker_or_device(version,damage,tmp_path):
    plan,prepared,name,journal,cap,member,private,expected=specimen(tmp_path,version)
    raw=originals(plan,prepared,name,journal,cap,private,expected)
    if damage=='permit-missing':raw=replace(raw,permit=None)
    elif damage=='registration-missing':raw=replace(raw,registration=None)
    elif damage=='relay-status':raw=replace(raw,relay_status=canonical_json(dict(schema='guard-sglang-req08-permit-status/1',case_id=name,stage='engine_commit',outcome='error')))
    elif damage=='ack-missing':raw=replace(raw,relay_ack=None)
    elif damage=='other-request':
        ack=json.loads(raw.relay_ack);ack['request_sha256']='0'*64;raw=replace(raw,relay_ack=canonical_json(ack))
    elif damage=='signature':
        p=json.loads(raw.permit);p['hmac_sha256']='0'*64;raw=replace(raw,permit=canonical_json(p))
    elif damage=='membership':
        m=json.loads(member);m['capture']['value']['asgi_request_hmac_sha256']='0'*64;member=canonical_json(m)
    review=bind_permit_chain(plan,prepared,name,journal,cap,member,private,raw,expected=expected,
        verify_capture=None if damage=='unqualified' else (lambda **kw:vars(qualifier(prepared,{name:cap})(**kw))) if damage=='json-cap' else qualifier(prepared,{name:cap}))
    assert review['permit_chain_consistent'] is (damage in {'none','unqualified','json-cap'})
    assert review['permit_chain_qualified'] is (damage=='none')
    assert not review['engine_control_file_commit_is_consumption'] and not review['actual_worker_consumption_verified']
    assert not review['whole_scope_complete'] and not review['device_execution_verified']
    if damage=='ack-missing':
        assert review['stages']['gateway_permit_issued'] and not review['stages']['relay_engine_control_file_commit_ack']
        assert review['stages']['native_asgi_membership_bound']  # Independent evidence preserved.
    assert json.loads(journal.splitlines()[0])['request_id'] not in str(review)
    assert json.loads(private)['key_hex'] not in str(review) and 'PRIVATE-NATIVE-ID' not in str(review)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','ack-missing','source-missing','worker-missing','case-invalid'])
def test_selected_permit_native_join_reaches_existing_Guard_and_retains_refusal_cases(version,mode,tmp_path,monkeypatch):
    pack,env,pol,guard_plan=original_objects(version)
    updates=dict(plan_ref=guard_plan.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection')
    plan,col,ex,_,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    assert 'permit_chain_required' not in col.snapshot()
    def read_control(plan,names):
        result={}
        for name in names:
            raw=originals(plan,col.prepared,name,col.originals[name],col.captures[name],col.private_session_original,col.expected)
            result[name]=(replace(raw,relay_ack=None) if mode=='ack-missing' else
                replace(raw,permit=b'x'*4097) if mode=='case-invalid' and name=='0-before' else raw)
        return result
    if mode=='worker-missing':
        old=col.capture_native
        def capture(*args):
            raw=old(*args);packet=json.loads(raw.packet)
            packet['files']=[r for r in packet['files'] if r['context_before']['pid']==packet['files'][0]['context_before']['pid']]
            return replace(raw,packet=canonical_json(packet))
        col.capture_native=capture
    col.bind_permit_chain(read_control,lambda **kw:None if mode=='source-missing' else qualifier(col.prepared,col.captures)(**kw))
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    snap=col.snapshot();assert snap['permit_chain_required']
    assert draft.observations['reused_matrix_complete'].value is (mode=='same')
    assert events.count('seal-once')==1 and len([e for e in events if e.startswith('send:')])==len(plan.cases)
    assert not snap['requests_retried'] and snap['originals_collected']==len(plan.cases)
    assert set(snap['permit_chain_cases'])==set(col.prepared['cohort_selection_scopes'])
    for name,r in snap['permit_chain_cases'].items():
        assert r['permit_chain_qualified'] is (mode not in {'ack-missing','source-missing'} and not (mode=='case-invalid' and name=='0-before'))
    if mode=='case-invalid':assert snap['permit_chain_cases']['0-before']['gaps']==['permit_chain_case_original_invalid']
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert report['collection']['permit_chain_cases']==snap['permit_chain_cases']
    if mode=='same':assert_original_evd_res_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
    else:insufficient_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
    with pytest.raises(ValueError):col.bind_permit_chain(read_control,lambda **kw:None)
    snap['permit_chain_cases'].clear();assert col.snapshot()['permit_chain_cases']

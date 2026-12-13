"""Actual original _start_request + own IO specimens; no HTTP/engine/GPU.

Signed observations do not authenticate a principal. Runtime validator/store
and exact source bytes are real local code; actor/target are EXAMPLE inputs.
"""
from copy import deepcopy
from types import SimpleNamespace
import json,threading,time
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import (
    SglangOwnedGatewayCaseBinding,signed_gateway_case_header,HEADER,_CaseFlow)
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from guard_sglang.native_a.sglang_reuse_a_field_review import case_binding
from test_native_a_case_cohort import scope_set
from test_native_a_reused_executor import trial


def setup(tmp_path,version='0.5.23'):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.gateway.request_flow import ConcurrencyLimiter, RequestFlow, _PreparedRequest
    from serving_runtime.gateway.rate_limit import PrincipalRateLimiter
    plan,expected,old,caps,path=trial(tmp_path,version)
    state=load_policy(tmp_path/'owned-runtime-policy.json')
    scopes=scope_set(plan.scope);key=b'x'*32
    # This installed Runtime is the exact raw CRLF fixed image, not the
    # separate LF CPU candidate. Preserve both source modes explicitly.
    image='docker.io/library/serving-gateway@sha256:fb20705b05ec83218682d1256f6d126435a90992d8fe53ca50458dfee2bfa33f'
    binding=SglangOwnedGatewayCaseBinding(scopes,key=key,gateway_image=image,version=version)
    original=RequestRecords(tmp_path/'actual-start-records',expected['observation_session_id'],lambda:state,
        'sglang',environment='S',run_id=expected['run_id'],target_context=lambda:{'instance_id':'EXAMPLE'})
    order=[];published=[]
    def publish(name,raw):
        rows,corrupt=original.store.read_all();assert not corrupt
        assert rows[-1]['phase']=='started' and rows[-1]['delivery']['attempted'] is False
        order.append(('commit',name));published.append((name,json.loads(raw)))
        return dict(case_id=name,permit_sha256=sha256_hex(raw),committed=True)
    records=SglangOwnedPermitRecords(original,scopes=scopes,key=key,expected={**expected,'model_alias':'owned-model'},
        publish=publish,source_receipt_sha256='a'*64,case_binding=binding)
    flow=object.__new__(RequestFlow);flow._records=records
    flow._concurrency=ConcurrencyLimiter(1)
    flow._principal_rates=PrincipalRateLimiter()
    flow._relay=SimpleNamespace(request_deadline_s=5)
    flow._backend=SimpleNamespace(mapped_model=lambda alias:alias)
    flow._engine_client=SimpleNamespace(count_input_tokens=lambda *a,**kw:1,receipt_not_queried=lambda:'not_queried')
    failure=ValueError('OWNED-NATIVE-FAILURE')
    # Instance-only test bridge invokes the unchanged real _start_request;
    # no module/global or product RequestFlow method is patched.
    def invoke(response,rid):
        body=response.read_request_body(len(response.original.body) if hasattr(response,'original') else len(response.body))
        document=json.loads(body);decision=validate_request(body,'application/json',state)
        assert decision.result=='ALLOWED'
        original.clear_context('POST '+plan.scope['path']);original.bind_context(state)
        original.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
        prepared=_PreparedRequest(policy_snapshot=state,decision=decision,document=document,stream=False,cache_salt=None)
        call=SimpleNamespace(response=response,request_id=rid,request_kind='chat' if 'messages' in document else 'completions')
        assert flow._start_request(call,prepared,time.monotonic()) is True
        order.append(('original-relay',rid))
        return response.body
    flow.chat=invoke;flow.completions=invoke
    wrapped=_CaseFlow(flow,binding)  # Own test bridge only; live setup rejects shadowed methods.
    def request(name):
        body=plan.build_body(name);return SglangReuseAPrivateFieldRequest(name,case_binding(plan,name,expected),'POST',plan.scope['path'],sha256_hex(canonical_json(body)),body)
    return plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure


class IO:
    def __init__(self,body,header):self.body=body;self.header=header;self.reads=0
    def request_header(self,name):return self.header if name==HEADER else None
    def read_request_body(self,length):self.reads+=1;return self.body


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_start_false_and_signed_case_body_select_actual_case_without_arrival_order(version,tmp_path):
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path,version)
    for i,name in enumerate(('2-after','0-before','1-after','2-before','0-after','1-before'),1):
        req=request(name);raw=json.dumps(req.body,indent=1).encode()
        header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[name],key=key)
        io=IO(raw,header);rid=f'{i:032x}'
        assert wrapped.chat(io,rid) is raw and io.reads==1
        assert order[-2:]==[('commit',name),('original-relay',rid)]
        assert published[-1][0]==name and published[-1][1]['value']['header_sha256']==sha256_hex(rid.encode())
    snap=records.registration_snapshot();assert snap['consumed_case_slots']==6
    assert all(e['own_case_binding']['selection_kind']=='signed_owned_case_and_actual_read_body' for e in snap['events'])
    assert binding.current.get() is None and not snap['whole_scope_complete']
    wire=canonical_json(snap)
    assert key.hex().encode() not in wire and b'EXAMPLE-owned-actor' not in wire and raw not in wire


@pytest.mark.parametrize('damage',['unsigned','bad-signature','wrong-case','body-mismatch','wrong-route','scope','replay','fork'])
def test_unqualified_metadata_never_consumes_another_case_or_changes_original_request(damage,tmp_path):
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    req=request('1-after');raw=canonical_json(req.body)
    header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=key)
    if damage=='unsigned':header=None
    elif damage=='bad-signature':header=header[:-4]+'AAAA'
    elif damage=='wrong-case':header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=b'z'*32)
    elif damage=='body-mismatch':raw=json.dumps(req.body,indent=1).encode()  # Same input, different exact wire.
    elif damage=='scope':binding.scopes['1-after']={**binding.scopes['1-after'],'attempt_id':'different'}
    elif damage=='fork':binding.pid+=1
    elif damage=='replay':
        assert wrapped.chat(IO(raw,header),'a'*32) is raw;assert len(published)==1
    method=wrapped.completions if damage=='wrong-route' else wrapped.chat
    before=len(published);io=IO(raw,header);assert method(io,'b'*32) is raw and io.reads==1
    assert len(published)==before and binding.current.get() is None
    assert records.registration_snapshot()['consumed_case_slots']==before


def test_publisher_failure_consumes_exact_case_once_and_preserves_working_return(tmp_path):
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    def unavailable(*args):raise failure
    records.publish=unavailable;req=request('2-after');raw=canonical_json(req.body)
    header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=key)
    assert wrapped.chat(IO(raw,header),'a'*32) is raw
    assert wrapped.chat(IO(raw,header),'b'*32) is raw
    assert records.registration_snapshot()['consumed_case_slots']==1
    assert b'OWNED-NATIVE-FAILURE' not in canonical_json(records.registration_snapshot())


def test_exception_identity_context_cleanup_and_unsigned_call_identity(tmp_path):
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    seen=[]
    def raises(io,rid):seen.append(io);raise failure
    flow.chat=raises;req=request('0-before');raw=canonical_json(req.body)
    header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=key)
    for h in (None,header):
        io=IO(raw,h)
        with pytest.raises(ValueError) as error:wrapped.chat(io,'a'*32)
        assert error.value is failure and binding.current.get() is None
        assert (seen[-1] is io) is (h is None)


def test_parallel_contexts_bind_distinct_cases_before_original_start(tmp_path):
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    original=flow.chat;barrier=threading.Barrier(2);errors=[]
    def concurrent(io,rid):barrier.wait(timeout=3);return original(io,rid)
    flow.chat=concurrent
    def run(name,rid):
        try:
            req=request(name);raw=canonical_json(req.body)
            h=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[name],key=key)
            assert wrapped.chat(IO(raw,h),rid) is raw
        except BaseException as error:errors.append(type(error).__name__)
    threads=[threading.Thread(target=run,args=(name,rid)) for name,rid in [('2-after','a'*32),('0-before','b'*32)]]
    for t in threads:t.start()
    for t in threads:t.join(timeout=5)
    assert not errors and all(not t.is_alive() for t in threads)
    assert {name for name,p in published}=={'2-after','0-before'}


def test_actual_source_type_and_same_scope_key_required_before_explicit_install(tmp_path):
    from serving_runtime.gateway.request_flow import RequestFlow
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    with pytest.raises(ValueError,match='FLOW_SOURCE_INVALID'):binding.wrap_flow(SimpleNamespace())
    with pytest.raises(ValueError,match='FLOW_CODE_INVALID'):binding.wrap_flow(flow)
    assert binding.wrap_flow(object.__new__(RequestFlow)).binding is binding
    with pytest.raises(ValueError,match='BINDING_MISMATCH'):
        SglangOwnedPermitRecords(records.original,scopes=scopes,key=b'z'*32,expected=records.expected,
            publish=records.publish,source_receipt_sha256='a'*64,case_binding=binding)
    req=request('0-before')
    with pytest.raises(ValueError,match='BODY_INVALID'):
        signed_gateway_case_header(req,encoded_body=b'{}',scope=scopes[req.case_id],key=key)


def test_standalone_target_import_and_signature_selection_do_not_require_guard_engine_or_tensor_packages(tmp_path):
    import subprocess,sys
    from pathlib import Path
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=setup(tmp_path)
    req=request('0-before');raw=canonical_json(req.body)
    header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=key)
    source=Path(__file__).resolve().parents[1]/'src'
    spec=tmp_path/'owned-selection-input.json';spec.write_bytes(canonical_json(dict(scopes=scopes,header=header,key=key.hex(),route=req.path)))
    code='''import sys,json,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
s=json.loads(open(sys.argv[2]).read());b=SglangOwnedGatewayCaseBinding(s['scopes'],key=bytes.fromhex(s['key']))
assert b._begin(s['header'],s['route'],'a'*32)['value']['case_id']=='0-before'
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(source),str(spec)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr

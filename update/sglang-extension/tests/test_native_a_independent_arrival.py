"""Actual local socketpair/HTTP reader in another PID; EXAMPLE, no engine."""
import io,json,os,socket,hashlib
from copy import deepcopy
from dataclasses import replace
from email.message import Message
from pathlib import Path
import pytest
from types import SimpleNamespace
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_entity_arrival import GatewayEntityObserver,IndependentEntityReceiverRegistry
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding,signed_gateway_case_header,_CaseFlow
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_a.sglang_reuse_a_identity_arrival_binding import (
    SglangReuseAEntityArrivalOriginal,SglangReuseAEntityArrivalCapture,review_identity_entity_arrival)
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from test_native_a_identity_gateway_trials import setup,values


def transfer(plan,case,field,private,*,read_size=3):
    import http.client
    from serving_runtime.gateway.http_handler import Handler
    _,key,key_id=decode_key(private);request=plan.request(case);body=canonical_json(request.body)
    rid=json.loads(field.journal.splitlines()[0])['request_id']
    source=sha256_hex(Path(http.client.__file__).read_bytes())
    parent,child=socket.socketpair();read_fd,write_fd=os.pipe();pid=os.fork()
    if pid==0:
        parent.close();os.close(read_fd)
        try:
            response=http.client.HTTPResponse(child);response.begin()
            registry=IndependentEntityReceiverRegistry(plan.scopes,{n:plan.request(n).case_binding_sha256 for n in plan.cases},
                plan.stream_modes,key=key,key_id_sha256=key_id,http_source_sha256=source,
                source_receipt_sha256='d'*64,context_provider=_context,emit=lambda event:None)
            reader=registry.register(case,response)
            try:registry.register(case,response)
            except ValueError:pass
            else:raise AssertionError('one-use registration was reused')
            count=0
            while True:
                value=reader.read1(read_size)
                if not value:break
                count+=len(value)
            snapshot=registry.snapshot()[case];assert snapshot['arrival']['entity_bytes']==count
            # A one-use registration never reuses a completed response/case.
            raw=canonical_json(snapshot);view=memoryview(raw)
            while view:view=view[os.write(write_fd,view):]
            os.close(write_fd);response.close();child.close();os._exit(0)
        except BaseException:
            os.close(write_fd);os._exit(1)
    child.close();os.close(write_fd)
    binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=key,case_stream_modes=plan.stream_modes,
        gateway_image=IMAGE_REFERENCE,version=plan.scope['version'])
    observer=GatewayEntityObserver(binding,version=plan.scope['version'],key_id_sha256=key_id,gateway_image=IMAGE_REFERENCE,
        context_provider=_context,source_receipt_sha256='c'*64,emit=lambda event:None)
    binding.bind_response_observer(observer)
    handler=object.__new__(Handler);handler.command='POST';handler.request_version='HTTP/1.1';handler.protocol_version='HTTP/1.1'
    handler.requestline='POST '+request.path+' HTTP/1.1';handler.close_connection=False
    handler.wfile=parent.makefile('wb',buffering=0)
    class DeadlineBytes(io.BytesIO):
        def set_deadline(self,*a):pass
        def clear_deadline(self):pass
    handler.rfile=DeadlineBytes(body);handler.headers=Message();handler.connection=parent
    handler.dependencies=SimpleNamespace(request_body_timeout_s=5,request_header_timeout_s=5)
    handler.headers['X-Byul-Guard-Case']=signed_gateway_case_header(request.observation_request(),encoded_body=body,
        scope=plan.scopes[case],key=key)
    marker=object()
    payloads=([b'data: OWNED-A\n\n',b'data: OWNED-B\n\n',b'data: [DONE]\n\n'] if request.stream else [b'{"owned":"PAYLOAD-DO-NOT-RETAIN"}'])
    class Flow:
        def chat(self,response,request_id):
            assert response.read_request_body(len(body))==body
            assert binding.claim(json.loads(field.journal.splitlines()[0])) is not None
            if request.stream:
                response.start_stream_response(request_id)
                for data in payloads:response.write_stream_chunk(data)
            else:response.send_response_body(200,'application/json',payloads[0],request_id=request_id)
            return marker
    Flow.completions=Flow.chat
    try:assert getattr(_CaseFlow(Flow(),binding),'chat' if request.path=='/v1/chat/completions' else 'completions')(handler,rid) is marker
    except BaseException:
        handler.wfile.close();parent.close();os.close(read_fd);os.waitpid(pid,0)
        raise
    finally:
        handler.wfile.close();parent.close()
    chunks=[]
    while True:
        value=os.read(read_fd,65536)
        if not value:break
        chunks.append(value);assert sum(map(len,chunks))<=262144
    os.close(read_fd);_,status=os.waitpid(pid,0);assert status==0
    gateway=canonical_json(observer.snapshot()[case]);receiver=b''.join(chunks)
    assert b'PAYLOAD-DO-NOT-RETAIN' not in gateway+receiver and b'OWNED-A' not in gateway+receiver
    assert key.hex().encode() not in gateway+receiver and rid.encode() not in gateway+receiver
    return SglangReuseAEntityArrivalOriginal(gateway,receiver)


def qualified(plan,case):
    def verify(**kw):
        return SglangReuseAEntityArrivalCapture(plan.scope['version'],plan.request(case).case_binding_sha256,
            **{k:v for k,v in kw.items() if k!='case_id'},target_sha256=plan.scope['target_sha256'],
            source_manifest_sha256=plan.scope['source_manifest_sha256'],clock_receipt_sha256='e'*64,
            recipient_receipt_sha256='f'*64,verification_receipt_sha256='a'*64)
    return verify


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('stream',[False,True])
def test_actual_registered_reader_and_original_handler_rechunked_bytes_join_but_not_native_origin(version,stream,tmp_path):
    _,_,_,_,_,col,*_=setup(tmp_path,version);case='4-before' if stream else '0-before'
    # Existing helper's originals are produced by its approved fixture callback.
    pair=(col.plan.request(case),col.plan.request(case.replace('before','after')))
    field=col.send_pair(pair)[case];original=transfer(col.plan,case,field,col.private)
    review=review_identity_entity_arrival(col.plan,case,field,original,expected=col.expected,verify_capture=qualified(col.plan,case))
    assert review['entity_arrival_consistent'] and review['independent_gateway_entity_arrival_qualified']
    assert not review['native_output_origin_verified'] and not review['network_first_byte_time_verified']
    assert not review['whole_scope_complete'] and not review['sse_event_semantics_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing-qualifier','other-key','wrong-request','same-process','missing-end','registration','extra-field'])
def test_missing_or_mixed_process_attempt_header_end_or_authority_cannot_be_arrival(version,damage,tmp_path):
    _,_,_,_,_,col,*_=setup(tmp_path,version);case='4-before';field=col.send_pair((col.plan.request(case),col.plan.request('4-after')))[case]
    original=transfer(col.plan,case,field,col.private);gw=json.loads(original.gateway);rx=json.loads(original.receiver)
    if damage=='other-key':rx['arrival']['prefix_hmac_sha256']='0'*64;rx['arrival']['records'][-1]['prefix_hmac_sha256']='0'*64
    elif damage=='wrong-request':
        rx['arrival']['request_id_sha256']='0'*64;rx['registration']['request_id_sha256']='0'*64
        rx['arrival']['registration_sha256']=sha256_hex(canonical_json(rx['registration']))
    elif damage=='same-process':
        rx['arrival']['context']=gw['context'];rx['registration']['context']=gw['context']
        rx['arrival']['registration_sha256']=sha256_hex(canonical_json(rx['registration']))
    elif damage=='missing-end':rx['arrival']['complete']=False;rx['arrival']['finished_ns']=None
    elif damage=='registration':rx['arrival']['registration_sha256']='0'*64
    elif damage=='extra-field':rx['arrival']['body']='NOT-AN-ALLOWED-METADATA-FIELD'
    original=replace(original,receiver=canonical_json(rx))
    try:review=review_identity_entity_arrival(col.plan,case,field,original,expected=col.expected,
        verify_capture=None if damage=='missing-qualifier' else qualified(col.plan,case))
    except ValueError:return
    assert not review['independent_gateway_entity_arrival_qualified'] and not review['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['matched','missing','unqualified','mismatch'])
def test_registered_independent_originals_enter_existing_executor_and_Guard_without_fabricating_native_origin(version,mode,tmp_path):
    from guard.models import Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.store import Store
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard_sglang.native_a.sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayExecutor
    check,pack,env,policy,plan,col,sent,cuts,selected=setup(tmp_path,version);calls=[]
    def capture(actual,prepared,names):
        calls.append(names)
        if mode=='missing':return {}
        original=transfer(actual,'4-before',col.originals['4-before'],col.private)
        if mode=='mismatch':
            rx=json.loads(original.receiver);rx['arrival']['prefix_hmac_sha256']='0'*64
            rx['arrival']['records'][-1]['prefix_hmac_sha256']='0'*64
            original=replace(original,receiver=canonical_json(rx))
        return {'4-before':original}
    col.bind_independent_arrivals(capture,lambda **kw:None if mode=='unqualified' else qualified(col.plan,'4-before')(**kw))
    ex=SglangReuseAIdentityGatewayExecutor(col,local_example=True)
    draft=ex.run(check,env,selected,None,tmp_path/'draft')
    assert len(sent)==8 and len(cuts)==len(calls)==1 and draft.status=='ABORTED'
    assert not draft.observations['output_binding_verified'].collected and draft.observations['collection_complete'].value is False
    assert draft.observations['output_binding_gap'].collected
    artifact=json.loads(draft.artifacts[0].path.read_bytes())
    if mode!='missing':
        review=artifact['independent_gateway_entity_arrival']['4-before']
        assert review['independent_gateway_entity_arrival_qualified'] is (mode=='matched')
        assert review['native_output_origin_verified'] is False
    assert artifact['independent_gateway_entity_arrival_case_ids']==(['4-before'] if mode=='matched' else [])
    snap=col.snapshot();assert '4-after' in snap['independent_gateway_arrival_missing_case_ids']
    assert not snap['independent_arrival_verified'] and not snap['pair_callback_is_concurrency_evidence']
    with pytest.raises(ValueError):col.bind_independent_arrivals(capture,lambda **kw:None)
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,
            bytes=saved.bytes,collected_at=utcnow(),collector=item.collector))
    evidence=Evidence(id='EVD-ARRIVAL-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-11',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-arrival-example',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evidence);result=judge_evidence(check,evidence,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='OWN-arrival-example',evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]


def test_target_arrival_bundle_imports_without_Guard_engine_or_optional_entity_modules(tmp_path):
    import subprocess,sys
    from guard_sglang.native_a.sglang_reuse_a_entity_arrival_bundle import entity_arrival_source_bundle
    bundle=entity_arrival_source_bundle()
    for name,raw in bundle['assets'].items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    code="import sys;sys.path.insert(0,sys.argv[1]);from owned_a.sglang_reuse_a_entity_arrival import GatewayEntityObserver,IndependentEntityReceiverRegistry;assert not any(n=='guard' or n.startswith('guard.') or n=='sglang' or n.startswith('sglang.') or n=='torch' for n in sys.modules)"
    result=__import__('subprocess').run([sys.executable,'-I','-S','-c',code,str(tmp_path)],capture_output=True)
    assert result.returncode==0,result.stderr


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('stream',[False,True])
def test_environment_S_chat_scope_uses_the_same_original_source_and_independent_connection(version,stream,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates
    _,_,_,_,_,old,*_=setup(tmp_path,version)
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope={**old.plan.scope,'path':'/v1/chat/completions',
        'identity_session_sha256':prepared['private_files']['input-path-req08-key.json']['sha256']}
    root=Path(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])
    source={r['path']:(root/r['path']).read_bytes() for r in gateway_source_candidates()['sources']}
    plan=SglangReuseAIdentityPlan(scope,model_alias='owned-model',
        policy_original=canonical_json(dict(schema_version='runtime-mvp/1.2',profile='default',extra_fields={})),
        installed_gateway_files=source,gateway_image=IMAGE_REFERENCE)
    name='4-before' if stream else '0-before'
    field=old.send_pair((old.plan.request(name),old.plan.request(name.replace('before','after'))))[name]
    rows=[json.loads(line) for line in field.journal.splitlines()]
    for row in rows:row['route']='POST /v1/chat/completions'
    journal=b'\n'.join(canonical_json(row) for row in rows)
    field=replace(field,journal=journal,capture=replace(field.capture,
        case_binding_sha256=plan.request(name).case_binding_sha256,journal_sha256=sha256_hex(journal)))
    original=transfer(plan,name,field,private['input-path-req08-key.json'],read_size=7)
    result=review_identity_entity_arrival(plan,name,field,original,expected=old.expected,verify_capture=qualified(plan,name))
    assert result['entity_arrival_consistent'] and result['independent_gateway_entity_arrival_qualified']
    # A serialized candidate has neither issuer nor source/recipient authority.
    denied=review_identity_entity_arrival(plan,name,field,original,expected=old.expected,
        verify_capture=lambda **kw:vars(qualified(plan,name)(**kw)))
    assert denied['entity_arrival_consistent'] and not denied['independent_gateway_entity_arrival_qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('original_raises',[False,True])
def test_observation_missing_preserves_original_return_exception_and_context(version,original_raises,tmp_path):
    from test_native_a_gateway_case_binding import setup as gateway_setup,IO
    plan,scopes,key,binding,records,flow,wrapped,request,order,published,failure=gateway_setup(tmp_path,version)
    def unavailable(*args):raise RuntimeError('EXAMPLE observer unavailable')
    binding.bind_response_observer(unavailable)
    req=request('0-before');raw=canonical_json(req.body)
    header=signed_gateway_case_header(req,encoded_body=raw,scope=scopes[req.case_id],key=key)
    if original_raises:
        def raises(io,rid):raise failure
        flow.chat=raises
        with pytest.raises(ValueError) as caught:wrapped.chat(IO(raw,header),'a'*32)
        assert caught.value is failure
    else:assert wrapped.chat(IO(raw,header),'a'*32) is raw
    assert binding.response_observer_failures==1 and binding.current.get() is None
    with pytest.raises(ValueError):binding.bind_response_observer(unavailable)

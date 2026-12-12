"""Original Runtime starts and ASGI callbacks, owned EXAMPLE IO only.

No actual HTTP, engine, model output, independent receiver or GPU is created.
"""
import asyncio
import json,time,threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import (
    SglangOwnedGatewayCaseBinding,signed_gateway_case_header,_CaseFlow)
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan,identity_route_probe
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,recipe_files
from test_native_a_gateway_case_binding import setup,IO
from test_native_a_exact_asgi import fixture as asgi_fixture,context,fingerprint
from test_native_a_sampling_trials import source_files as installed_sources


def plan_for(tmp_path,version):
    bundle=setup(tmp_path,version);base=bundle[0]
    policy=(tmp_path/'owned-runtime-policy.json').read_bytes()
    plan=SglangReuseAIdentityPlan(base.scope,model_alias='owned-model',policy_original=policy,
        installed_gateway_files=installed_sources())
    return plan,bundle


def actual_start_bridge(bundle,binding,records):
    # Instance-only fixture: execute the unchanged actual _start_request.
    from serving_runtime.gateway.validator import validate_request
    original=records.original;flow=bundle[5];flow._records=records
    def invoke(io,rid):
        raw=io.read_request_body(len(io.body));document=json.loads(raw)
        # The original, already validated policy snapshot from this test's
        # normal decision is retained on the actual records object.
        policy=records._test_policy
        decision=validate_request(raw,'application/json',policy,request_kind='chat')
        original.clear_context(binding.scopes[next(iter(binding.scopes))]['path']);original.bind_context(policy)
        original.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
        if decision.result!='ALLOWED':return decision
        prepared=SimpleNamespace(policy_snapshot=policy,decision=decision,document=document,
            stream=document.get('stream',False),cache_salt=None)
        call=SimpleNamespace(response=io,request_id=rid,request_kind='chat')
        assert flow._start_request(call,prepared,time.monotonic()) is True
        return raw
    flow.chat=invoke
    return _CaseFlow(flow,binding)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_eight_original_cases_prepare_sixteen_private_requests_and_strict_body_branch_is_not_widened(version,tmp_path):
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.policy.policy import load_policy
    plan,bundle=plan_for(tmp_path,version);state=load_policy(tmp_path/'owned-runtime-policy.json')
    assert len(plan.scopes)==16 and len(set(s['attempt_id'] for s in plan.scopes.values()))==16
    assert not plan.probe['request_id_gateway_exposed']
    assert plan.probe['unexposed_body_expected_code']=='UNSUPPORTED_FIELD'
    for i in range(8):
        a=plan.request(str(i)+'-before');b=plan.request(str(i)+'-after')
        assert a.stream is b.stream is (i>=4)
        if a.variant=='generated':assert 'request_id' not in a.body and a.headers==b.headers=={}
        elif a.variant=='distinct-body':assert a.body['request_id']!=b.body['request_id']
        elif a.variant=='collision-body':assert a.body['request_id']==b.body['request_id']
        else:
            assert a.headers['X-Request-ID']==b.headers['X-Request-ID']
            assert a.body['request_id']!=b.body['request_id']
        assert a.body['messages'][0]['content']!=b.body['messages'][0]['content']
        d=validate_request(canonical_json(a.body),'application/json',state)
        if a.variant in {'distinct-body','collision-body','collision-header'}:
            assert d.result=='INVALID' and d.reason_code=='UNSUPPORTED_FIELD' and d.http_status==400
        else:assert d.result=='ALLOWED'
        private=a.observation_request();assert type(private) is SglangReuseAPrivateFieldRequest
        assert private.body_sha256==a.body_sha256 and private.case_id==a.case_id
        raw=canonical_json(a.body)
        assert type(signed_gateway_case_header(private,encoded_body=raw,scope=plan.scopes[a.case_id],key=b'x'*32)) is str
    manifest=canonical_json(plan.public_manifest())
    assert b'guard identity A control' not in manifest and b'guard identity B control' not in manifest and b'owned-model' not in manifest
    assert not plan.public_manifest()['requests_sent'] and not plan.public_manifest()['independent_receiver_proof']
    # Private caller mutations cannot modify the prepared plan.
    request=plan.request('7-after');old=plan.request('7-after');request.body['model']='different';request.headers.clear()
    assert plan.request('7-after')==old
    assert evidence_contract('sglang_owned_identity_route_probe',plan.scope,policy_original=(tmp_path/'owned-runtime-policy.json').read_bytes(),installed_gateway_files=installed_sources())==plan.probe
    assert any(p.name=='sglang_reuse_a_identity_trials.py' for p in recipe_files())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_signed_sse_start_is_persisted_before_permit_commit_and_actual_asgi_two_chunks_stay_one_shot(version,tmp_path):
    from serving_runtime.policy.policy import load_policy
    plan,bundle=plan_for(tmp_path,version);key=bundle[2];records=bundle[4]
    # Use real current fixture context so exact registry admission is possible.
    base=asgi_fixture(version)[0].scope
    scopes={name:{**scope,**{k:base[k] for k in ('context_sha256','window_ns')}} for name,scope in plan.scopes.items()}
    binding=SglangOwnedGatewayCaseBinding(scopes,key=key,case_stream_modes=plan.stream_modes)
    records.scopes=scopes;records.names=tuple(scopes);records.case_binding=binding;records._test_policy=load_policy(tmp_path/'owned-runtime-policy.json')
    wrapped=actual_start_bridge(bundle,binding,records)
    permits=tmp_path/'stream-permits';permits.mkdir(mode=0o700)
    registry=CaseInvocationRegistry(scopes,key=key,directory=permits,fingerprint=fingerprint,context_provider=context)
    original_publish=records.publish
    def publish(name,raw):
        ack=original_publish(name,raw)
        return publish_case_permit(permits,name,raw)
    records.publish=publish
    request=plan.request('4-before');wire=canonical_json(request.body);rid='9'*32
    header=signed_gateway_case_header(request.observation_request(),encoded_body=wire,scope=scopes[request.case_id],key=key)
    io=IO(wire,header)
    assert wrapped.chat(io,rid) is wire and io.reads==1
    event=records.registration_snapshot()['events'][-1]
    assert event['case_id']=='4-before' and event['own_case_binding']['stream'] is True
    rows,corrupt=records.original.store.read_all()
    assert not corrupt and rows[-1]['stream'] is True and rows[-1]['delivery']['attempted'] is False
    events=[];seen=[];returned=object()
    async def app(scope,receive,send):
        selected=registry.request_context.get();seen.append(selected)
        await send(dict(type='http.response.start',status=200,headers=[(b'content-type',b'text/event-stream')]))
        for more in (True,False):await send(dict(type='http.response.body',body=b'OWNED-SAMPLE',more_body=more))
        return returned
    sent=[]
    async def send(message):sent.append(message)
    async def receive():return dict(type='http.request',body=b'')
    middleware=OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:events.append((e,p)),observe_send_wait=True)
    raw_scope=dict(type='http',method='POST',path=scopes['4-before']['path'],headers=[(b'x-request-id',rid.encode())])
    assert asyncio.run(middleware(raw_scope,receive,send)) is returned
    assert seen[0]['case_id']=='4-before' and seen[0]['closed'] is True and registry.request_context.get() is None
    body=[p for e,p in events if e=='SG_IDENTITY_ASGI' and p['phase']=='BODY_SEND_RETURN']
    assert [p['more_body'] for p in body]==[True,False]
    assert all(p['output_delivery_verified'] is False for p in body)
    assert len({p['asgi_invocation_hmac_sha256'] for p in body})==1
    assert b'OWNED-SAMPLE' not in canonical_json(events)
    assert asyncio.run(middleware(raw_scope,receive,send)) is returned and seen[-1] is None
    # Replaying a working source request cannot create a second permit.
    assert wrapped.chat(IO(wire,header),'8'*32) is wire
    assert records.registration_snapshot()['consumed_case_slots']==1


@pytest.mark.parametrize('damage',['missing','extra','integer','truthy','empty'])
def test_stream_mode_map_is_exact_boolean_and_input_copy_is_immutable(damage,tmp_path):
    plan,bundle=plan_for(tmp_path,'0.5.23');modes=dict(plan.stream_modes)
    if damage=='missing':modes.pop('7-after')
    elif damage=='extra':modes['8-before']=True
    elif damage=='integer':modes['0-before']=0
    elif damage=='truthy':modes['0-before']='false'
    elif damage=='empty':modes={}
    with pytest.raises(ValueError,match='STREAM_MODES_INVALID'):SglangOwnedGatewayCaseBinding(plan.scopes,key=bundle[2],case_stream_modes=modes)
    modes=dict(plan.stream_modes);binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=bundle[2],case_stream_modes=modes)
    modes['0-before']=True;assert binding.stream_modes['0-before'] is False
    with pytest.raises(TypeError):binding.stream_modes['0-before']=True


@pytest.mark.parametrize('wrong',['unsigned','default-json','wrong-mode'])
def test_unselected_or_mode_mismatched_sse_is_original_behavior_without_registration(wrong,tmp_path):
    from serving_runtime.policy.policy import load_policy
    plan,bundle=plan_for(tmp_path,'0.5.23');records=bundle[4];key=bundle[2]
    modes=dict(plan.stream_modes)
    if wrong=='default-json':binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=key)
    else:
        if wrong=='wrong-mode':modes['4-before']=False
        binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=key,case_stream_modes=modes)
    records.scopes=plan.scopes;records.names=tuple(plan.scopes);records.case_binding=binding
    records._test_policy=load_policy(tmp_path/'owned-runtime-policy.json')
    wrapped=actual_start_bridge(bundle,binding,records);request=plan.request('4-before');raw=canonical_json(request.body)
    h=None if wrong=='unsigned' else signed_gateway_case_header(request.observation_request(),encoded_body=raw,scope=plan.scopes['4-before'],key=key)
    assert wrapped.chat(IO(raw,h),'a'*32) is raw
    assert records.registration_snapshot()['consumed_case_slots']==0


def test_legacy_sequential_registration_remains_json_only_and_sse_does_not_take_json_slot(tmp_path):
    plan,bundle=plan_for(tmp_path,'0.5.23');old=bundle[4]
    original=bundle[4].original;records=SglangOwnedPermitRecords(original,scopes=plan.scopes,key=bundle[2],expected=old.expected,publish=old.publish,source_receipt_sha256='a'*64)
    from serving_runtime.policy.policy import load_policy
    binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=bundle[2],case_stream_modes=plan.stream_modes)
    records._test_policy=load_policy(tmp_path/'owned-runtime-policy.json');wrapped=actual_start_bridge(bundle,binding,records)
    raw=canonical_json(plan.request('4-before').body)
    assert wrapped.chat(IO(raw,None),'a'*32) is raw
    assert records.registration_snapshot()['consumed_case_slots']==0


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_parallel_json_and_sse_actual_starts_keep_signed_body_case_mode_and_id_separate(version,tmp_path):
    from serving_runtime.policy.policy import load_policy
    plan,bundle=plan_for(tmp_path,version);records=bundle[4];key=bundle[2]
    binding=SglangOwnedGatewayCaseBinding(plan.scopes,key=key,case_stream_modes=plan.stream_modes)
    records.scopes=plan.scopes;records.names=tuple(plan.scopes);records.case_binding=binding
    records._test_policy=load_policy(tmp_path/'owned-runtime-policy.json')
    wrapped=actual_start_bridge(bundle,binding,records);original=bundle[5].chat;barrier=threading.Barrier(2)
    def concurrent(io,rid):barrier.wait(timeout=5);return original(io,rid)
    bundle[5].chat=concurrent
    def run(name,rid):
        request=plan.request(name);raw=canonical_json(request.body)
        h=signed_gateway_case_header(request.observation_request(),encoded_body=raw,scope=plan.scopes[name],key=key)
        assert wrapped.chat(IO(raw,h),rid) is raw
        assert binding.current.get() is None
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(run,name,rid) for name,rid in [('0-before','a'*32),('4-before','b'*32)]]
        for f in futures:f.result(timeout=10)
    entries=records.registration_snapshot()['events']
    assert {e['case_id'] for e in entries}=={'0-before','4-before'}
    assert {e['own_case_binding']['stream'] for e in entries}=={False,True}
    published=dict(bundle[9])
    assert published['0-before']['value']['header_sha256']==sha256_hex(('a'*32).encode())
    assert published['4-before']['value']['header_sha256']==sha256_hex(('b'*32).encode())


def test_original_policy_and_installed_source_missing_or_changed_cannot_be_replaced_with_declarations(tmp_path):
    plan,bundle=plan_for(tmp_path,'0.5.23');raw=(tmp_path/'owned-runtime-policy.json').read_bytes()
    with pytest.raises(ValueError,match='SOURCE_SET_INVALID'):
        identity_route_probe(plan.scope,policy_original=raw,installed_gateway_files={})
    sources=installed_sources();sources[next(iter(sources))]+=b'\n'
    with pytest.raises(ValueError,match='BYTES_MISMATCH'):
        identity_route_probe(plan.scope,policy_original=raw,installed_gateway_files=sources)
    for bad in (b'{}',canonical_json({'schema_version':'runtime-mvp/1.2','profile':'permissive'})):
        with pytest.raises(ValueError,match='STRICT_POLICY_UNQUALIFIED'):
            identity_route_probe(plan.scope,policy_original=bad,installed_gateway_files=installed_sources())
    # An explicit declaration is reported separately; it does not grant native
    # support, header forwarding, producer/target or whole-check authority.
    policy=json.loads(raw);policy.setdefault('extra_fields',{})['request_id']={'mode':'forward'}
    probe=identity_route_probe(plan.scope,policy_original=canonical_json(policy),installed_gateway_files=installed_sources())
    assert probe['request_id_gateway_exposed'] and probe['request_id_policy_mode']=='forward'
    assert not probe['native_request_id_support_verified'] and not probe['installed_target_qualified']

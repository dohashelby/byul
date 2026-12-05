"""Finite exact private-source cohort, real Runtime records, no server/engine."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import time
import types
import uuid
import pytest

from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,signed_case_permit,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords,make_gateway_app_class,UPSTREAM_APP_SHA256
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_exact_asgi import fixture as select_fixture
from test_native_a_reused_executor import trial as actual_records_trial
import test_native_a_input_path as inputs


def scope_set(base):
    result={}
    for i in range(3):
        for phase in ('before','after'):
            name=str(i)+'-'+phase;scope=deepcopy(base)
            scope['attempt_id']=base['attempt_id']+'/'+name;result[name]=scope
    return result


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_persisted_runtime_start_publishes_exact_case_hash_before_relay_without_mutating_record(version,tmp_path):
    plan,expected,originals,caps,pathcap=actual_records_trial(tmp_path,version)
    scopes=scope_set(plan.scope);key=b'x'*32
    directory=tmp_path/'permits';directory.mkdir(mode=0o700)
    order=[]
    class Original:
        def append(self,record):order.append('original-persisted');return True
    def publish(name,raw):
        order.append('private-target-commit')
        return publish_case_permit(directory,name,raw)
    proxy=SglangOwnedPermitRecords(Original(),scopes=scopes,key=key,
        expected={**expected,'model_alias':'owned-model'},publish=publish,source_receipt_sha256='a'*64)
    first=next(iter(scopes));start=json.loads(originals['0-before'].splitlines()[0]);start['delivery']['attempted']=False;raw=canonical_json(start)
    assert proxy.append(start) is True
    order.append('original-flow-may-relay')
    assert order==['original-persisted','private-target-commit','original-flow-may-relay']
    assert canonical_json(start)==raw
    snapshot=proxy.registration_snapshot()
    assert snapshot['events'][0]['target_commit_ack_matched'] is True
    assert snapshot['events'][0]['started_document_sha256']==sha256_hex(raw)
    assert snapshot['events'][0]['registration_digest_kind']=='canonical_runtime_started_document'
    assert snapshot['instrumented_pre_relay_latency_is_policy_compliance'] is False
    assert start['request_id'] not in json.dumps(snapshot)
    record=json.loads((directory/(first+'.json')).read_bytes())
    assert record['value']['header_sha256']==sha256_hex(start['request_id'].encode())
    # Final records never consume another observation slot.
    proxy.append(json.loads(originals['0-before'].splitlines()[1]))
    assert proxy.registration_snapshot()['consumed_case_slots']==1


def test_failed_observation_keeps_original_append_and_cannot_rearm_a_working_request(tmp_path):
    plan,expected,originals,caps,pathcap=actual_records_trial(tmp_path)
    class Original:
        def append(self,record):return True
    def unavailable(*args):raise RuntimeError('PRIVATE-NEVER-EXPORT')
    proxy=SglangOwnedPermitRecords(Original(),scopes=scope_set(plan.scope),key=b'x'*32,
        expected={**expected,'model_alias':'owned-model'},publish=unavailable,source_receipt_sha256='a'*64)
    start=json.loads(originals['0-before'].splitlines()[0])
    start['delivery']['attempted']=False  # Exact pre-relay RequestFlow._start_request contract.
    assert proxy.append(start) is True
    assert proxy.registration_snapshot()['consumed_case_slots']==1
    assert 'PRIVATE-NEVER' not in json.dumps(proxy.registration_snapshot())
    class FailedOriginal:
        def append(self,record):return False
    proxy2=SglangOwnedPermitRecords(FailedOriginal(),scopes=scope_set(plan.scope),key=b'x'*32,
        expected={**expected,'model_alias':'owned-model'},publish=unavailable,source_receipt_sha256='a'*64)
    assert proxy2.append(start) is False and proxy2.registration_snapshot()['consumed_case_slots']==0


def test_new_opt_in_gateway_class_uses_original_upstream_hook_without_replacing_default_or_vllm():
    from serving_runtime.gateway.app import GatewayApp
    original=GatewayApp._init_request_flow_and_retention
    derived=make_gateway_app_class(GatewayApp,wrap_records=lambda original:None,
                                   expected_source_sha256=UPSTREAM_APP_SHA256)
    assert derived is not GatewayApp and derived.__bases__==(GatewayApp,)
    assert GatewayApp._init_request_flow_and_retention is original
    instance=object.__new__(derived);instance.backend=types.SimpleNamespace(kind='vllm')
    with pytest.raises(ValueError,match='BACKEND_UNSUPPORTED'):
        instance._init_request_flow_and_retention(None)
    with pytest.raises(ValueError,match='SOURCE_INVALID'):
        make_gateway_app_class(GatewayApp,wrap_records=lambda original:None,expected_source_sha256='0'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_six_exact_normal_cases_share_one_observer_install_and_keep_distinct_native_memberships(version,tmp_path,monkeypatch):
    sensor=inputs.sensor
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
                 pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    base=deepcopy(select_fixture(version)[0].scope)
    keyfile=sensor.session_paths('req08')[1]
    base.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],
                context_sha256=sha256_hex(canonical_json(context)))
    scopes=scope_set(base)
    # Canonical JSON lexical key order must not swap before/after semantics.
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,json.loads(canonical_json(scopes)))
    from test_native_a_field_inputs import check,values
    generated=evidence_contract('sglang_owned_reused_input_cohort_prepare',
        prepared,check('REQ-08'),values('REQ-08'),base)
    assert generated==prepared
    with pytest.raises(ValueError,match='SCOPE_UNMATCHED'):
        evidence_contract('sglang_owned_reused_input_cohort_prepare',
            evidence_contract('sglang_owned_input_session',version,slot='req08')[2],
            check('REQ-08'),values('REQ-08'),base)
    recipe=evidence_contract('sglang_owned_input_cohort_bootstrap',prepared)
    assert recipe['case_order']==['0-before','0-after','1-before','1-after','2-before','2-after']
    _,key,_=decode_key(private[keyfile]);permits=tmp_path/'permits';permits.mkdir(mode=0o700)
    members=tmp_path/'members';members.mkdir(mode=0o700)
    bridge=sensor.SglangReuseANativeMembershipCohort(members,recipe['scopes'],prepared['session'])
    for member in bridge.members.values():member.directory.mkdir(parents=True,mode=0o700)
    registry=CaseInvocationRegistry(recipe['scopes'],key=key,directory=permits,
        fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=lambda:context)
    holder={}
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:holder['writer'].write(e,p))
    source=inputs.TM_SOURCE.replace(b'async def _send_one_request(self, tokenized_obj): return None',
        b'async def _send_one_request(self, tokenized_obj):\n        return self.on_original_send(tokenized_obj)')
    monkeypatch.setattr(inputs,'TM_SOURCE',source)
    _,_,_,module,helper,observer,writer,exports=inputs.fixture(tmp_path,monkeypatch,version,'req08',
        bundle=(assets,private,prepared),configure_kwargs=dict(request_context=registry.request_context,
            asgi_middleware=middleware,native_membership=bridge))
    holder['writer']=writer
    async def app(scope,receive,send):
        selected=registry.request_context.get()
        obj=inputs.input_obj(exports);obj.rid='chatcmpl-owned-'+selected['case_id'] if selected else 'chatcmpl-unselected'
        manager=exports[sensor.TOKENIZER].TokenizerManager()
        manager.on_original_send=lambda tokenized:exports[sensor.SCHEDULER].Scheduler().handle_generate_request(tokenized)
        tokenized=await manager._tokenize_one_request(obj)
        req=await manager._send_one_request(tokenized)
        exports[sensor.TP_WORKER].TpModelWorker().forward_batch_generation(exports[sensor.SCHEDULE_BATCH].ScheduleBatch([req]))
        await send({'type':'http.response.start','status':200,'headers':[]})
        return req
    async def receive():return {'type':'http.request','body':b'owned'}
    async def send(message):return None
    wrapped=module.INPUT_PATH_MIDDLEWARE(app)
    for i,(name,scope) in enumerate(recipe['scopes'].items(),1):
        header=uuid.uuid4().hex.encode()
        doc=signed_case_permit(case_id=name,scope=scope,header_sha256=sha256_hex(header),
            registration_sha256=sha256_hex(('EXAMPLE-start-'+name).encode()),verification_receipt_sha256='a'*64,key=key)
        publish_case_permit(permits,name,doc)
        raw_scope={'type':'http','method':'POST','path':scope['path'],'headers':[(b'x-request-id',header)]}
        assert asyncio.run(wrapped(raw_scope,receive,send)).rid=='chatcmpl-owned-'+name
        # Its second invocation is ordinary/unselected and cannot rearm.
        assert asyncio.run(wrapped(raw_scope,receive,send)).rid=='chatcmpl-unselected'
    raw=inputs.recording(prepared,writer.events,writer.context,start_ns=time.monotonic_ns())
    _,summary=evidence_contract('sglang_owned_input_parse',raw,prepared)
    for point in (sensor.SEND,sensor.RECEIVE,sensor.WORKER_FORWARD):
        rows=[r for r in summary['calls'] if r['point']==point and r['phase']=='RETURN']
        assert len(rows)==6 and len({r['state']['native_membership_binding']['scope_sha256'] for r in rows})==6
    entries=[r for r in summary['asgi'] if r['phase']=='APP_ENTER']
    assert len(entries)==6 and len({r['selection_scope_sha256'] for r in entries})==6
    assert all(child.consumed for child in registry.children.values())
    assert len(bridge.capture(writer.context)['cases'])==6
    assert summary['actual_worker_consumption_verified'] is summary['whole_check_complete'] is False
    assert b'chatcmpl-owned-' not in raw


def test_untrusted_unsigned_wrong_case_or_expired_exact_control_cannot_select_an_invocation(tmp_path):
    base=select_fixture('0.5.23')[0].scope;scopes=scope_set(base)
    key=b'x'*32;directory=tmp_path/'permits';directory.mkdir(mode=0o700)
    registry=CaseInvocationRegistry(scopes,key=key,directory=directory,fingerprint=lambda *a:'a'*64,
        context_provider=lambda:None)
    raw_scope={'type':'http','method':'POST','path':base['path'],'headers':[(b'x-request-id',b'0'*32)]}
    assert registry.admit(raw_scope) is None
    publish_case_permit(directory,'0-before',canonical_json({'producer_authenticated':True}))
    assert registry.admit(raw_scope) is None
    assert not any(child.ever_registered for child in registry.children.values())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_target_cohort_dependencies_and_per_case_reader_work_without_guard_installation(version,tmp_path):
    import subprocess,sys
    from guard.adapters import vllm_lifecycle_sensor as immutable
    sensor=inputs.sensor;context=immutable._context()
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    base=deepcopy(select_fixture(version)[0].scope);keyfile=sensor.session_paths('req08')[1]
    base.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],
                context_sha256=sha256_hex(canonical_json(context)))
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,scope_set(base))
    recipe=evidence_contract('sglang_owned_input_cohort_bootstrap',prepared)
    target=tmp_path/'target';target.mkdir(mode=0o700)
    for name,raw in assets.items():
        path=target/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o444)
    for name,raw in private.items():
        path=target/name;path.write_bytes(raw);path.chmod(0o600)
    # Real private per-case witness, explicit actual CPU process metadata only.
    case='0-before';scope=recipe['scopes'][case]
    directory=target/'owned_a_membership'/sha256_hex(canonical_json(scope))/prepared['session']
    directory.mkdir(parents=True,mode=0o700)
    _,key,key_sha=decode_key(private[keyfile]);member=sensor.SglangReuseANativeMembership(directory,scope)
    member.bind(prepared['session'],key,key_sha)
    assert member.publish('own-native-only',context,dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64))
    contract=evidence_contract('sglang_owned_input_membership_capture',prepared,case_id=case)
    source=contract['reader_source'].replace("ROOT=Path('/guard-lifecycle')",'ROOT=Path('+repr(str(target))+')')
    source+='\nimport sys\nsys.path.insert(0,'+repr(str(target))+')\n'
    source+='from owned_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry\n'
    source+='from owned_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware\n'
    source+='assert not any(n=="guard" or n.startswith(("guard.","torch.","sglang.","vllm.")) for n in sys.modules)\n'
    done=subprocess.run([sys.executable,'-I','-c',source],check=True,capture_output=True)
    projected=contract['project'](done.stdout)
    assert projected['capture']['record_sha256']==sha256_hex((directory/member.filename).read_bytes())
    assert projected['whole_scope_complete'] is projected['current_target_and_assets_verified'] is False
    assert b'own-native-only' not in done.stdout and private[keyfile] not in done.stdout
    with pytest.raises(ValueError,match='CASE_INVALID'):
        evidence_contract('sglang_owned_input_membership_capture',prepared,case_id='7-before')

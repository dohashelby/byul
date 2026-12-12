"""Owned EXAMPLE callback pipeline, actual Python hooks; no HTTP/engine/GPU.

Source/transport caps below are explicit unit specimens. Synthetic source pins,
reader/process metadata and control records never qualify an actual deployment.
"""
import asyncio
import base64
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import sys
import time
import types

import pytest
from guard.adapters import vllm_lifecycle_sensor as immutable_base
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,signed_case_permit,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_reused_collection import (
    SglangReuseAFieldCaseOriginal,SglangReuseACohortNativeOriginal)
from guard_sglang.native_a.sglang_reuse_a_reused_executor import SglangReuseANormalInputCapture
from guard_sglang.native_a.sglang_reuse_a_input_collection import SCHEMA
from test_native_a_reused_executor import trial
from test_native_a_field_inputs import check,values
from test_native_a_exact_asgi import fixture as exact_fixture
from test_native_a_input_eager import load
import test_native_a_input_path as inputs


def setup(tmp_path,monkeypatch,version,*,scope_updates=None,identifier='REQ-08'):
    sensor=inputs.sensor
    slot='req08' if identifier=='REQ-08' else 'sup08'
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot=slot)
    context=immutable_base._context()
    scope=deepcopy(exact_fixture(version)[0].scope);keyfile=sensor.session_paths(slot)[1]
    scope.update(scope_updates or {})
    scope.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],
                 context_sha256=sha256_hex(canonical_json(context)))
    plan,expected,originals,caps,pathcap=trial(tmp_path,version,scope=scope,identifier=identifier)
    if identifier=='REQ-08':
        prepared=evidence_contract('sglang_owned_reused_input_cohort_prepare',prepared,
            check('REQ-08'),values('REQ-08'),scope)
    else:
        from guard_sglang.native_a.sglang_reuse_a_code_collection import prepare_code_cohort
        prepared=prepare_code_cohort(prepared,check(identifier),values(identifier),scope)
    recipe=evidence_contract('sglang_owned_input_cohort_bootstrap',prepared)
    _,key,_=decode_key(private[keyfile]);permits=tmp_path/'permits';permits.mkdir(mode=0o700)
    members=tmp_path/'members';members.mkdir(mode=0o700)
    bridge=sensor.SglangReuseANativeMembershipCohort(members,recipe['scopes'],prepared['session'])
    for member in bridge.members.values():member.directory.mkdir(parents=True,mode=0o700)
    registry=CaseInvocationRegistry(recipe['scopes'],key=key,directory=permits,
        fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=lambda:context)
    holder={}
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:holder['writer'].write(e,p))
    monkeypatch.setattr(inputs,'TM_SOURCE',inputs.TM_SOURCE.replace(
        b'async def _send_one_request(self, tokenized_obj): return None',
        b'async def _send_one_request(self, tokenized_obj):\n        return self.on_original_send(tokenized_obj)'))
    assets,private,prepared,base,helper,observer,writer,modules=inputs.fixture(tmp_path,monkeypatch,version,slot=slot,
        bundle=(assets,private,prepared),configure_kwargs=dict(request_context=registry.request_context,
            asgi_middleware=middleware,native_membership=bridge))
    writer.context=context
    holder['writer']=writer;times=[time.monotonic_ns() for _ in writer.events]
    original_write=writer.write
    def timed_write(event,payload):times.append(time.monotonic_ns());original_write(event,payload)
    writer.write=timed_write
    load(tmp_path,monkeypatch,base,observer,sensor.FORWARD_BATCH,b'class ForwardBatch: pass\n')
    runner=load(tmp_path,monkeypatch,base,observer,sensor.MODEL_RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch): return self.eager.execute(forward_batch)\n')
    runner.__file__=str(tmp_path/'sglang/srt/model_executor/model_runner.py')
    name='sglang.srt.models.reused_collection_example';path=tmp_path/'sglang/srt/models/reused_collection_example.py'
    path.parent.mkdir(parents=True);source=b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(source);model=types.ModuleType(name);model.__file__=str(path)
    exec(compile(source,str(path),'exec',dont_inherit=True,optimize=0),vars(model));monkeypatch.setitem(sys.modules,name,model)
    eager=load(tmp_path,monkeypatch,base,observer,sensor.EAGER_RUNNER,
        b'from sglang.srt.model_executor.forward_batch_info import ForwardBatch\n'
        b'class EagerRunner:\n def load_batch(self,forward_batch,pp_proxy_tensors=None,**kwargs):\n'
        b'  batch=ForwardBatch();batch.input_ids=self.static_input;batch.positions=self.static_input\n  return batch\n'
        b' def execute(self,forward_batch):\n  batch=self.load_batch(forward_batch)\n  return self.model.forward(batch.input_ids,batch)\n')
    worker=load(tmp_path,monkeypatch,base,observer,sensor.TP_WORKER,
        b'from sglang.srt.model_executor.forward_batch_info import ForwardBatch\n'
        b'class TpModelWorker:\n def forward_batch_generation(self,batch):\n'
        b'  value=ForwardBatch();value.input_ids=self.outer_input;value.positions=self.outer_input\n'
        b'  return self.runner.forward(value)\n').TpModelWorker()
    class Opaque:
        def __iter__(self):pytest.fail('observer read opaque token content')
        def __len__(self):pytest.fail('observer read tensor shape')
        def __str__(self):pytest.fail('observer rendered opaque content')
    worker.outer_input=Opaque();worker.runner=runner.ModelRunner();worker.runner.model=model.Model()
    worker.runner.eager=eager.EagerRunner();worker.runner.eager.model=worker.runner.model
    worker.runner.eager.static_input=Opaque();events=[];child_records=[]
    def wire_record():
        wire=[json.loads(line) for line in inputs.recording(prepared,writer.events,writer.context).splitlines()]
        previous='0'*64;raw=[]
        for row,stamp in zip(wire,[times[0]-1,*times,times[-1]+1],strict=True):
            row.update(monotonic_ns=stamp,previous_sha256=previous)
            line=canonical_json(row)+b'\n';raw.append(line);previous=sha256_hex(line)
        return b''.join(raw)
    def scheduler_worker(tokenized):
        # Actual separate CPU fixture process. This is not an engine. Preserve
        # the consumer's original requirement that scheduler != tokenizer PID.
        read_fd,write_fd=os.pipe();pid=os.fork()
        if pid==0:
            os.close(read_fd)
            try:
                kept=[(event,stamp) for event,stamp in zip(writer.events,times,strict=True) if event[0]=='MODULE']
                writer.events[:]=[event for event,stamp in kept];times[:]=[stamp for event,stamp in kept]
                writer.context=immutable_base._context()
                # This fixture has an in-memory writer, not the target's real
                # protected child sink. Explicitly bind it to this child; do
                # not let the unchanged base attempt to open a target path.
                observer.pid=os.getpid();observer.disabled_pid=None
                req=modules[sensor.SCHEDULER].Scheduler().handle_generate_request(tokenized)
                worker.forward_batch_generation(modules[sensor.SCHEDULE_BATCH].ScheduleBatch([req]))
                raw=wire_record();payload=canonical_json(dict(raw_b64=base64.b64encode(raw).decode(),context=writer.context))
                view=memoryview(payload)
                while view:view=view[os.write(write_fd,view):]
                os.close(write_fd);os._exit(0)
            except BaseException:
                os.close(write_fd);os._exit(1)
        os.close(write_fd);chunks=[]
        while True:
            data=os.read(read_fd,65536)
            if not data:break
            chunks.append(data);assert sum(map(len,chunks))<=3*1024**2
        os.close(read_fd);_,status=os.waitpid(pid,0);assert status==0
        result=json.loads(b''.join(chunks));child_records.append((base64.b64decode(result['raw_b64']),result['context']))
    def send(spec):
        events.append('send:'+spec.case_id)
        assert sha256_hex(canonical_json(spec.body))==spec.body_sha256
        name=spec.case_id
        if not name.endswith('challenge'):
            rid=json.loads(originals[name].splitlines()[0])['request_id'].encode()
            selected=recipe['scopes'][name]
            doc=signed_case_permit(case_id=name,scope=selected,header_sha256=sha256_hex(rid),
                registration_sha256=sha256_hex(originals[name].splitlines()[0]),
                verification_receipt_sha256='a'*64,key=key)
            publish_case_permit(permits,name,doc)
            async def app(scope,receive,send):
                obj=inputs.input_obj(modules);obj.rid='own-native-'+name
                obj.input_ids=[inputs.Secret() for _ in range(17)]
                modules[sensor.CHAT].OpenAIServingChat()._convert_to_internal_request(obj,types.SimpleNamespace(scope=scope))
                manager=modules[sensor.TOKENIZER].TokenizerManager()
                manager.on_original_send=scheduler_worker
                tokenized=await manager._tokenize_one_request(obj)
                await manager._send_one_request(tokenized)
                await send({'type':'http.response.start','status':200,'headers':[]})
            async def receive():return {'type':'http.request','body':b'own'}
            async def sent(message):return None
            asyncio.run(base.INPUT_PATH_MIDDLEWARE(app)(dict(type='http',method='POST',path=scope['path'],
                headers=[(b'x-request-id',rid)]),receive,sent))
        return SglangReuseAFieldCaseOriginal(originals[name],caps[name])
    def capture(plan,normal):
        events.append('seal-once')
        # Actual observed Python event intervals, synthetic framing metadata only.
        raw=wire_record();ctx=writer.context;now=time.monotonic_ns()
        def packet_file(raw,ctx,index):
            return dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
                identity=[1,3+index,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
                context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)
        packet=dict(schema=SCHEMA,session=prepared['session'],
            settings_sha256=prepared['assets'][Path(sensor.session_paths(slot)[0]).name]['sha256'],action='seal',
            sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
            reader_context={**ctx,'pid':ctx['pid']+100},started_ns=now,finished_ns=now+1,producer_authenticated=False,
            files=[packet_file(r,c,i) for i,(r,c) in enumerate([(raw,ctx),*child_records])])
        wires={name:canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',
            reader_context=ctx,capture=bridge.members[name].capture(ctx),producer_authenticated=False)) for name in normal}
        result=SglangReuseACohortNativeOriginal(canonical_json(packet),wires)
        holder['unit_native']=result
        return result
    def qualify(**kw):
        candidates=kw['candidates'];member=kw['membership']['capture'];row=candidates['cases'][0]
        assert row['native_membership_binding']['record_sha256']==member['record_sha256']
        if identifier=='SUP-08':
            from guard_sglang.native_a.sglang_reuse_a_normal_code import SglangReuseAApprovedCodeCapture
            assert len(row['python_code_candidates'])==1
            return SglangReuseAApprovedCodeCapture(version,kw['case_binding_sha256'],candidates['scope_sha256'],
                kw['candidate_sha256'],kw['source_original_sha256'],'f'*64,expected['runtime_policy_sha256'],
                expected['principal_sha256'],row['python_code_candidates'][0]['source_sha256'],'e'*64)
        return SglangReuseANormalInputCapture(version,kw['case_binding_sha256'],candidates['scope_sha256'],
            kw['candidate_sha256'],kw['source_original_sha256'],plan.scope['source_manifest_sha256'],
            expected['runtime_policy_sha256'],expected['principal_sha256'],'e'*64)
    if identifier=='SUP-08':
        from guard_sglang.native_a.sglang_reuse_a_code_collection import SglangReuseACodeTrialCollector
        from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
        collector=SglangReuseACodeTrialCollector(prepared,check(identifier),values(identifier),expected=expected,
            image_sha256='f'*64,send_case=send,capture_native=capture,verify_normal=qualify,private_session_original=private[keyfile])
        collector.unit_holder=holder
        ex=executor_factory('input_validation','sglang-owned-strict-code-selection',version)({
            'sglang_owned_strict_code_live':dict(scope=scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',
                expected=expected,collector=collector,path_capture=lambda actual:pathcap,local_example=True)})
        env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
            ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
        return plan,collector,ex,env,events
    collector=evidence_contract('sglang_owned_reused_trial_collector',prepared,check('REQ-08'),values('REQ-08'),
        expected=expected,send_case=send,capture_native=capture,verify_normal=qualify,
        private_session_original=private[keyfile])
    collector.unit_holder=holder
    ex=evidence_contract('sglang_owned_strict_reused_executor',plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,collector=collector,token_fixture=plan.fixture,
        verify_capture=collector.verify_capture,path_capture=pathcap,local_example=True)
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    return plan,collector,ex,env,events


def original_objects(version):
    from guard.models import Environment,Policy,Plan,Pack
    definition=check('REQ-08')
    pack=Pack(manifest=dict(pack_id='PACK-A-COLLECTION-EXAMPLE',revision=1,engines=['sglang'],
        checks=['REQ-08'],files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-08':definition})
    env=Environment(id='ENV-A-COLLECTION-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    pol=Policy(id='POL-A-COLLECTION-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
        values={'REQ-08':values('REQ-08')}).seal()
    plan=Plan(id='PLAN-A-COLLECTION-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':pol.ref(),'environments':[env.ref()]},inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-08',check_revision=definition.revision,applicability='UNDETERMINED',
            reason='Unit callback pipeline only; no actual deployment qualification',selected=True,priority='MEDIUM')]).seal()
    return pack,env,pol,plan


def assert_original_evd_res_report(draft,executor,pack,env,pol,plan,tmp_path):
    from guard.models import Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-A-COLLECTION-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-08',
        side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':'EXAMPLE-reused-collection',
            'executor':{'name':executor.name,'version':executor.version,'config_sha256':sha256_hex(canonical_json(draft.config))}},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check('REQ-08'),evd,pol,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='EXAMPLE-reused-collection',evidence=[evd],judged=[result])
    store.put(report)
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert result.verdicts.security=='PASS'  # Pure original-rule unit outcome, not a field verdict.
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert report.execution_attempt_id=='EXAMPLE-reused-collection' and store.verify()==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_full_owned_callback_pipeline_seals_once_after_nine_cases_and_uses_actual_python_argument_join(version,tmp_path,monkeypatch):
    pack,env,pol,plan_object=original_objects(version)
    updates=dict(plan_ref=plan_object.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection')
    plan,col,ex,_,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    from test_native_a_deferred_token_input import controlled_result
    def send_control(spec):
        events.append('own-tokenizer-control')
        return controlled_result(spec,plan.scope)
    ex.fixture=None
    ex.token_fixture_preparer=evidence_contract('sglang_owned_token_fixture_preparer',plan.scope,
        model_alias='owned-model',expected_engine_window=512,send_control=send_control)
    assert ex.prepare(check('REQ-08'),env,values('REQ-08')).manifest()['challenge_input_ready'] is False
    assert events==[]
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert events==['own-tokenizer-control']+['send:'+name for name in plan.cases]+['seal-once']
    if not draft.observations['reused_matrix_complete'].value:
        from guard_sglang.native_a.sglang_reuse_a_reused_collection import normal_receipts_from_originals
        receipts=normal_receipts_from_originals(plan,col.prepared,col.unit_holder['unit_native'],check('REQ-08'),
            values('REQ-08'),expected=col.expected,field_captures=col.captures,verify_normal=col.verify_normal)
        assert all(row['normal_input_receipt_sha256'] for row in receipts.values()),receipts
    assert draft.observations['reused_matrix_complete'].value is True
    assert draft.normal_control.succeeded is True and all(row.attempted for row in draft.challenges)
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert report['collection']['events'][-1]=={'code':'native_cohort_collected_once','normal_receipts':6}
    assert report['producer_authenticated'] is report['actual_device_consumption_verified'] is False
    assert draft.data_origin==DataOrigin.EXAMPLE
    assert b'1234567' not in canonical_json(report) and b'2345678' not in canonical_json(report)
    assert_original_evd_res_report(draft,ex,pack,env,pol,plan_object,tmp_path)
    second=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'second')
    assert second.status=='ABORTED' and len(events)==11


@pytest.mark.parametrize('mode',['missing-native','missing-normal-source','changed-member','send-unavailable'])
def test_missing_source_reader_or_case_cannot_borrow_prefilled_normal_receipt_or_retry(mode,tmp_path,monkeypatch):
    plan,col,ex,env,events=setup(tmp_path,monkeypatch,'0.5.23')
    original_capture=col.capture_native
    if mode=='missing-native':
        def unavailable(*args):raise ValueError('PRIVATE-DO-NOT-EXPORT')
        col.capture_native=unavailable
    elif mode=='missing-normal-source':col.verify_normal=None
    elif mode=='changed-member':
        def changed(*args):
            original=original_capture(*args);wires=dict(original.membership_wires)
            wires['0-before']=wires['1-before']
            return replace(original,membership_wires=wires)
        col.capture_native=changed
    else:
        old_send=col.send_case
        def unavailable(spec):
            if spec.case_id=='0-before':events.append('send:'+spec.case_id);raise ValueError('PRIVATE-DO-NOT-EXPORT')
            return old_send(spec)
        col.send_case=unavailable
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert draft.observations['reused_matrix_complete'].value is False
    assert draft.observations['reused_input_violations'].collected is False
    assert events.count('send:0-before')==1 and len([x for x in events if x.startswith('send:')])==9
    assert 'PRIVATE-DO-NOT-EXPORT' not in draft.artifacts[0].path.read_text()


def test_private_request_and_original_repr_does_not_export_owned_payload_or_original():
    from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
    spec=SglangReuseAPrivateFieldRequest('0-challenge','a'*64,'POST','/v1/chat/completions','b'*64,{'SECRET':'private'})
    assert 'SECRET' not in repr(spec) and 'private' not in repr(spec)
    assert 'SECRET' not in repr(SglangReuseAFieldCaseOriginal(b'SECRET'))
    assert 'SECRET' not in repr(SglangReuseACohortNativeOriginal(b'SECRET',{'SECRET':b'value'}))

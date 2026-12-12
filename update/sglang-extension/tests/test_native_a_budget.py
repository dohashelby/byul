"""Owned scalar cohort fixtures only; no engine/GPU or policy qualification."""

from copy import deepcopy

import hashlib

import hmac

import json

import os

import threading

import time

import types

import pytest

from guard.models import canonical_json, sha256_hex

from guard_sglang.native_a import sglang_reuse_a_scheduler_sensor as sensor

from guard_sglang.native_a.sglang_reuse_a_scheduler_recording import Parser, sglang_reuse_a_parse_budget_observation

from guard_sglang.native_a.sglang_reuse_a_cohort_budget import sglang_reuse_a_budget_analysis

class ReqKvInfo:
    __slots__=('kv_allocated_len',)
    def __init__(self,value):self.kv_allocated_len=value

class Req:
    def __init__(self,rid):
        self.rid=rid;self.origin_input_ids=[object(),object()];self.output_ids=[object()];self.kv=ReqKvInfo(3)

class ScheduleBatch:
    def __init__(self,reqs):self.reqs=reqs

class Scheduler:
    def __init__(self):self.waiting_queue=[];self.running_batch=ScheduleBatch([]);self.calls=0
    def _add_request_to_queue(self,req):self.calls+=1;self.waiting_queue.append(req);return req
    def get_new_batch_prefill(self):self.calls+=1;return ScheduleBatch(list(self.waiting_queue))
    def run_batch(self,batch):self.calls+=1;return batch

def fields(value):
    try: return object.__getattribute__(value,'__dict__')
    except (AttributeError,TypeError):return {}

def fingerprint(domain,raw):return hmac.new(b'EXAMPLE-ONLY-PRIVATE',(domain+':').encode()+raw,'sha256').hexdigest()

def context():
    return dict(pid=os.getpid(),start_ticks=1,uid=2000,boot_sha256='1'*64,
        pid_namespace=2,time_namespace=3,time_offsets_sha256='4'*64)

def scope(version):
    ctx=context();now=time.monotonic_ns()
    return {'schema':'guard-sglang-cohort-budget-scope/1','version':version,'cohort_sha256':'5'*64,
        **{key:dict(kind=kind,id=kind+'-EXAMPLE',revision=1,sha256=d*64) for key,kind,d in
            [('plan_ref','PLAN','6'),('policy_ref','POL','7'),('environment_ref','ENV','8')]},
        'attempt_id':'EXAMPLE-budget-attempt','target_sha256':'9'*64,'source_manifest_sha256':'a'*64,
        'expected_members':['b'*64],'clock_domain_sha256':sha256_hex(canonical_json({k:ctx[k]
            for k in ('boot_sha256','time_namespace','time_offsets_sha256')})),
        'window_ns':dict(start_ns=now-10_000_000_000,end_ns=now+120_000_000_000),
        'limits':dict(zip(sensor._BUDGET_LIMITS,[None]*len(sensor._BUDGET_LIMITS)))}

def world(version,*,member=True):
    spec=scope(version);spec_sha=sha256_hex(canonical_json(spec));req=Req('EXAMPLE-native-hidden-value')
    native=fingerprint('native-request',req.rid.encode());exports={(sensor.SCHED,'Scheduler'):Scheduler,
        (sensor.BATCH,'Req'):Req,(sensor.BATCH,'ScheduleBatch'):ScheduleBatch,(sensor.BATCH,'ReqKvInfo'):ReqKvInfo}
    def membership(digest,point,ctx):
        if not member or digest!=native:return None
        return sensor.SglangReuseABudgetMember(spec_sha,digest,'b'*64,'c'*64,None,
            sha256_hex(canonical_json(ctx)),'d'*64)
    meter=sensor.sglang_reuse_a_budget_meter(spec,membership_verifier=membership,fingerprint=fingerprint,
        fields=fields,exported=lambda module,name:exports.get((module,name)),context_provider=context)
    return spec,req,meter

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_scalar_lengths_kv_and_unmeasured_forward_cpu_gpu_are_not_filled(version):
    spec,req,meter=world(version);scheduler=Scheduler();scheduler.waiting_queue=[req]
    before=deepcopy(spec)
    out=meter.snapshot(scheduler,ScheduleBatch([req]),'Scheduler.run_batch','CALL',time.monotonic_ns(),
        source_verified=True,operation=1)
    assert spec==before
    assert out['queue_depth_requests']==out['cohort_waiting_requests']==out['batch_concurrency_requests']==1
    row,=out['requests']
    assert (row['prompt_tokens'],row['output_tokens'],row['kv_allocated_tokens'])==(2,1,3)
    assert row['in_waiting_queue'] is True and row['waiting_position']==0
    assert row['native_forward_return_count'] is None
    assert out['cpu_thread_cost_ns'] is out['gpu_work_cost_ns'] is None
    assert out['whole_scope_complete'] is out['actual_budget_enforcement_verified'] is False
    assert 'EXAMPLE-native-hidden-value' not in json.dumps(out)
    parsed=sglang_reuse_a_parse_budget_observation(out,expected_scope_sha256=meter.scope_sha256,context=context())
    assert parsed==out

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_absent_membership_or_source_never_reads_lengths_or_fills_zero(version):
    spec,req,meter=world(version,member=False)
    class ForbiddenLength:
        def __len__(self):raise AssertionError('nonliteral token data was inspected')
    req.origin_input_ids=req.output_ids=ForbiddenLength()
    scheduler=Scheduler();scheduler.waiting_queue=[req]
    out=meter.snapshot(scheduler,ScheduleBatch([req]),'Scheduler.run_batch','CALL',time.monotonic_ns(),
        source_verified=True,operation=1)
    assert out['requests']==[] and out['cohort_waiting_requests'] is None
    assert out['selected_scan_complete'] is False
    out=meter.snapshot(scheduler,ScheduleBatch([req]),'Scheduler.run_batch','CALL',time.monotonic_ns(),
        source_verified=False,operation=2)
    assert out['queue_depth_requests'] is None and out['requests']==[]
    assert 'budget_source_unverified' in out['gaps']

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_forward_counter_uses_exact_operation_without_claiming_gpu_work(version):
    _,req,meter=world(version)
    args=(None,ScheduleBatch([req]),'ModelRunner.forward','RETURN')
    one=meter.snapshot(*args,time.monotonic_ns(),source_verified=True,operation=1,engine_operation=9)
    again=meter.snapshot(*args,time.monotonic_ns(),source_verified=True,operation=2,engine_operation=9)
    assert one['requests'][0]['native_forward_return_count']==again['requests'][0]['native_forward_return_count']==1
    assert again['gpu_work_cost_ns'] is None

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_source_hook_pair_reaches_strict_collection_and_budget_consumer(monkeypatch,version):
    spec,req,meter=world(version);events=[]
    class Parent:
        def __init__(self):
            self._serial_pid=os.getpid();self._serial=0;self._serial_lock=threading.Lock();self._owner_salt='EXAMPLE'
            self.modules={sensor.SCHED:{},sensor.BATCH:{}}
        def wrap(self,module,point,original):return original
        def emit(self,event,payload):events.append((event,payload,time.monotonic_ns()))
    base=types.SimpleNamespace(PROFILE='sglang-native-request-identity/2',SCHEMA='guard-sglang-request-identity-events/2',
        SOURCE_SHA={},POINTS={},FUNCTION_POINTS={},Observer=Parent,request_header_prefix=b'byul-lif10-')
    release={'version':version,'sources':{name.replace('.','/')+'.py':{'sha256':'e'*64}
        for name in (sensor.SCHED,sensor.BATCH,sensor.PROCESSOR,sensor.WORKER,sensor.RUNNER,sensor.CACHE)}}
    modules={sensor.SCHED:dict(Scheduler=Scheduler),sensor.BATCH:dict(Req=Req,ScheduleBatch=ScheduleBatch,ReqKvInfo=ReqKvInfo)}
    for name,values in modules.items():
        module=types.ModuleType(name);vars(module).update(values);monkeypatch.setitem(sensor.sys.modules,name,module)
    sensor.configure(base,release,fields=fields,fingerprint=fingerprint,budget_meter=meter)
    observer=base.Observer();scheduler=Scheduler()
    original=Scheduler._add_request_to_queue
    wrapped=observer.wrap(sensor.SCHED,'Scheduler._add_request_to_queue',original)
    assert wrapped(scheduler,req) is req and scheduler.calls==1
    parser=Parser({sensor.SCHED,sensor.BATCH})
    for seq,(event,payload,stamp) in enumerate(events):
        assert event=='SG_BUDGET_SOURCE'
        parser.consume_budget(payload,stamp,seq,set(),context())
    assert not parser.finish()[1] and len(parser.budget_pairs)==1
    record={'name':f"pid-{os.getpid()}-1.jsonl",'sha256':'f'*64,'bytes':2000,
        'summary':{'context':context(),'recording_closed':True,'physical_process_binding_verified':True,
            'budget_observations':parser.budget_pairs,'scheduler_flow':[]}}
    result=sglang_reuse_a_budget_analysis([record],spec)
    assert result['source_observation_count']==2 and result['unobserved_members']==[]
    assert result['latest_observed_member_metric_sums']['prompt_tokens']['value']==2
    assert result['latest_observed_member_metric_sums']['native_forward_return_count']['value'] is None
    assert result['activation_scope_complete'] is result['whole_scope_complete'] is False
    assert 'budget_actual_cumulative_cost_unobserved' in result['activation_missing']
    assert result['activation_violations']==[]

@pytest.mark.parametrize('mutation',['scope','negative','bool_counter','unknown_field'])
def test_owned_malformed_counter_inputs_are_rejected(mutation):
    _,req,meter=world('0.5.23');payload=meter.snapshot(Scheduler(),ScheduleBatch([req]),'Scheduler.run_batch',
        'CALL',time.monotonic_ns(),source_verified=True,operation=1)
    if mutation=='scope':payload['scope_sha256']='0'*64
    elif mutation=='negative':payload['requests'][0]['kv_allocated_tokens']=-1
    elif mutation=='bool_counter':payload['queue_depth_requests']=True
    else:payload['token_body']='EXAMPLE-owned-invalid'
    with pytest.raises(ValueError):
        sglang_reuse_a_parse_budget_observation(payload,expected_scope_sha256=meter.scope_sha256,context=context())

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('runtime_limit',[None,4])
def test_actual_queue_limit_scalar_distinguishes_disabled_from_unobserved(version,runtime_limit):
    _,req,meter=world(version);scheduler=Scheduler()
    scheduler.max_queued_requests=runtime_limit;scheduler.enable_priority_scheduling=False
    payload=meter.snapshot(scheduler,ScheduleBatch([]),'Scheduler._abort_on_queued_limit','RETURN',
        time.monotonic_ns(),source_verified=True,operation=1,selected_requests=[req],incoming_aborted=False)
    assert payload['native_queue_limit_state']==('disabled' if runtime_limit is None else 'bounded')
    assert payload['native_queue_limit_requests']==runtime_limit
    assert payload['incoming_request_aborted'] is False
    parsed=sglang_reuse_a_parse_budget_observation(payload,expected_scope_sha256=meter.scope_sha256,context=context())
    assert parsed['actual_budget_enforcement_verified'] is False

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sglang_only_executor_prepares_without_collecting_and_emits_existing_draft_contract(tmp_path,version):
    from guard_sglang.native_a.sglang_reuse_a_cohort_budget import SglangReuseACohortBudgetExecutor
    from guard.models import Ref, ExecStatus, DataOrigin
    spec=scope(version);values={'buffer_max_write_bytes':None};calls=[]
    check=types.SimpleNamespace(id='LIF-03',executor='stream_buffer',challenge_steps=['EXAMPLE normal boundary'])
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version),
        ref=lambda:Ref.model_validate(spec['environment_ref']))
    def collector(prepared):
        calls.append(prepared)
        return canonical_json({'schema':'guard-sglang-cohort-budget-capture/1',
            'scope_sha256':prepared['scope_sha256'],'policy_values_sha256':prepared['policy_values_sha256'],
            'data_origin':'EXAMPLE','records':[],'producer_authenticated':False,'whole_scope_complete':False})
    executor=SglangReuseACohortBudgetExecutor(spec,policy_values_sha256=sha256_hex(canonical_json(values)),collector=collector)
    prepared=executor.prepare(check,env,values)
    assert calls==[] and prepared['scope_sha256']==sha256_hex(canonical_json(spec))
    draft=executor.run(check,env,values,None,tmp_path)
    assert len(calls)==1 and draft.status==ExecStatus.COMPLETED and draft.data_origin==DataOrigin.EXAMPLE
    assert draft.normal_control.attempted is False and len(draft.artifacts)==2
    assert draft.observations['activation_scope_complete'].value is False
    assert 'budget_source_original_uncollected' in draft.observations['activation_missing'].value
    assert draft.config['request_execution_by_this_source_sink'] is False

def test_sglang_only_executor_rejects_policy_mismatch_before_source_collection():
    from guard_sglang.native_a.sglang_reuse_a_cohort_budget import SglangReuseACohortBudgetExecutor
    from guard.models import Ref
    spec=scope('0.5.23');calls=[]
    executor=SglangReuseACohortBudgetExecutor(spec,policy_values_sha256=sha256_hex(canonical_json({})),
        collector=lambda prepared:calls.append(prepared))
    check=types.SimpleNamespace(id='LIF-03',executor='stream_buffer',challenge_steps=[])
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version='0.5.23'),
        ref=lambda:Ref.model_validate(spec['environment_ref']))
    with pytest.raises(ValueError,match='SGLANG_BUDGET_EXECUTOR_SCOPE_INVALID'):
        executor.prepare(check,env,{'unexpected-policy-value':None})
    assert calls==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_factory_pinned_capture_and_upstream_contract(tmp_path,version):
    from guard_sglang.native_a.sglang_reuse_a_factory import factory,recipe_files,source_release
    from guard.models import Ref,ExecStatus
    spec=scope(version);values={};digest=sha256_hex(canonical_json(values))
    raw=canonical_json({'schema':'guard-sglang-cohort-budget-capture/1',
        'scope_sha256':sha256_hex(canonical_json(spec)),'policy_values_sha256':digest,
        'data_origin':'EXAMPLE','records':[],'producer_authenticated':False,'whole_scope_complete':False})
    path=tmp_path/'capture.json';path.write_bytes(raw)
    executor=factory('stream_buffer',{'sglang_owned_cohort_budget':{'scope':spec,
        'policy_values_sha256':digest,'capture_path':str(path),'capture_sha256':sha256_hex(raw)}})
    assert source_release(version)['version']==version
    assert any(p.name=='sglang_reuse_a_scheduler_sources.json' for p in recipe_files())
    check=types.SimpleNamespace(id='LIF-03',executor='stream_buffer',challenge_steps=[])
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version),
        ref=lambda:Ref.model_validate(spec['environment_ref']))
    draft=executor.run(check,env,values,None,tmp_path/'output')
    assert draft.status==ExecStatus.COMPLETED and draft.normal_control.attempted is False
    assert draft.observations['activation_scope_complete'].value is False
    path.write_bytes(raw+b' ')
    with pytest.raises(ValueError,match='SGLANG_BUDGET_SOURCE_COLLECTION_UNAVAILABLE'):
        executor.run(check,env,values,None,tmp_path/'changed-output')
    assert not (tmp_path/'changed-output').exists()


def test_budget_export_does_not_accept_unrelated_content_fields():
    from guard_sglang.native_a.sglang_reuse_a_cohort_budget import validate_budget_records
    record={'name':f"pid-{os.getpid()}-1.jsonl",'sha256':'f'*64,'bytes':2000,
        'summary':{'context':context(),'recording_closed':False,'physical_process_binding_verified':False,
            'budget_observations':[],'scheduler_flow':[],'gaps':['recording_cutoff']}}
    validate_budget_records([record])
    record['summary']['unrelated_body']='OWNED EXAMPLE NEVER EXPORT'
    with pytest.raises(ValueError,match='SGLANG_BUDGET_CAPTURE_RECORD_INVALID'):
        validate_budget_records([record])


def test_original_recording_gaps_survive_budget_analysis():
    spec=scope('0.5.23')
    record={'name':f"pid-{os.getpid()}-1.jsonl",'sha256':'f'*64,'bytes':2000,
        'summary':{'context':context(),'recording_closed':True,'physical_process_binding_verified':True,
            'budget_observations':[],'scheduler_flow':[],'gaps':['recording_cutoff']}}
    result=sglang_reuse_a_budget_analysis([record],spec)
    assert 'budget_original_recording_has_gaps' in result['activation_missing']
    assert result['activation_scope_complete'] is False


def test_factory_rejects_unsupported_executor_and_callback_configuration():
    from guard_sglang.native_a.sglang_reuse_a_factory import factory
    with pytest.raises(ValueError,match='SGLANG_A_BUDGET_CONFIGURATION_INVALID'):
        factory('request_control',{})
    with pytest.raises(ValueError,match='SGLANG_A_BUDGET_CONFIGURATION_INVALID'):
        factory('stream_buffer',{'sglang_owned_cohort_budget':{'collector':'not-an-import'}})

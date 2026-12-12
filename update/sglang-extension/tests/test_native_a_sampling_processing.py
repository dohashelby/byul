"""Fixed source compile-only + actual CPython monitoring of inert own code.

Declared unit source/site events are never installed engine/GPU qualifications.
No fixed engine code is imported or executed; no output/tensor content is read.
"""
from copy import deepcopy
from dataclasses import replace
import dis,os,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest,_context
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingCallMonitor,SglangReuseASamplingSite,SglangReuseASamplingRowBinding
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import (
    prepare_processing_site,processing_source_release,processing_site_from_descriptor,review_processing_events,
    SglangReuseASamplingProcessingObserver,SglangReuseASamplingProcessingSite)
from test_native_a_exact_asgi import fixture


def find(code,name):
    if code.co_qualname==name:return code
    for child in code.co_consts:
        if type(child) is types.CodeType:
            value=find(child,name)
            if value is not None:return value


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_fixed_sampler_and_trace_code_abi_compiled_without_executing_engine(version):
    pin=processing_source_release(version);path=Path(os.environ['BYUL_A_PROCESSING_SOURCE_ROOT'])/version/'python'/pin['path']
    assert sha256_hex(path.read_bytes())==pin['sha256']
    code=compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0)
    original=types.FunctionType(find(code,pin['point']),{'__name__':pin['module']})
    trace=types.FunctionType(find(code,pin['trace']),{'__name__':pin['module']})
    site=prepare_processing_site(original,trace,version=version,source_path=path,code_digest=code_digest)
    assert len(site.offsets)==8 and len(site.returns)==2
    desc=dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,trace_code_sha256=site.trace_code_sha256,offsets=[list(p) for p in site.offsets],
        returns=list(site.returns),producer_authenticated=False)
    parsed=processing_site_from_descriptor(desc,version=version);assert parsed.code is parsed.trace_callable is None
    changed=replace(site,source_sha256='0'*64)
    with pytest.raises(ValueError,match='SITE_INVALID'):review_processing_events([],changed,scopes={})
    with pytest.raises(ValueError):prepare_processing_site(trace,trace,version=version,source_path=path,code_digest=code_digest)


def unit(tmp_path,monkeypatch):
    pin=processing_source_release('0.5.23');scope=deepcopy(fixture('0.5.23')[0].scope);ctx=_context()
    traces=[];failure=ValueError('OWNED-EXCEPTION-IDENTITY')
    def trace(stage):traces.append(stage)
    class Opaque:
        def __iter__(self):pytest.fail('observer read output')
        def __str__(self):pytest.fail('observer rendered output')
    opaque=Opaque()
    class Sampler:
        def forward(self,sampling_info,fail=False):
            trace('forward_enter')
            trace('preprocess_enter')
            trace('preprocess_returned')
            trace('greedy_enter')
            trace('greedy_returned')
            trace('token_sync_enter')
            trace('token_sync_returned')
            trace('forward_returned')
            if fail:raise failure
            return opaque
    code=Sampler.forward.__code__
    calls=[i.offset for i in dis.get_instructions(code) if i.opname=='CALL']
    # The inert own code's calls/returns, not the fixed engine's. Native source
    # rejection above is separately enforced by prepare_processing_site.
    stages=['forward_enter','preprocess_enter','preprocess_returned','greedy_enter','greedy_returned',
            'token_sync_enter','token_sync_returned','forward_returned']
    assert len(calls)==8
    site=SglangReuseASamplingProcessingSite('0.5.23',pin['point'],pin['module'],pin['sha256'],
        code_digest(code),code_digest(trace.__code__),tuple(zip(calls,stages)),
        tuple(i.offset for i in dis.get_instructions(code) if i.opname in {'RETURN_VALUE','RETURN_CONST'}),code,trace)
    scope_sha=sha256_hex(canonical_json(scope));row=SglangReuseASamplingRowBinding(scope_sha,'1'*64,'2'*64,'3'*64,
        sha256_hex(canonical_json(ctx)),0);events=[]
    observer=SglangReuseASamplingProcessingObserver(site,sampler_class=Sampler,binding_provider=lambda site,frame:(row,),
        fields=lambda obj:vars(obj),object_fingerprint=lambda obj:sha256_hex(('unit:'+str(id(obj))).encode()),
        context_provider=lambda:ctx,emit=lambda event,payload:events.append(payload))
    def constructor():return dict()
    torch=types.ModuleType('torch');torch.tensor=dict;monkeypatch.setitem(sys.modules,'torch',torch)
    host=SglangReuseASamplingSite('0.5.23','SamplingBatchInfo.from_schedule_batch','unit','4'*64,
        code_digest(constructor.__code__),((0,'temperature'),),constructor.__code__)
    monitor=SglangReuseASamplingCallMonitor((host,),tool_id=3,tensor_callable=dict,binding_provider=lambda *args:(),
        context_provider=lambda:ctx,emit=lambda *args:None)
    monitor.add_call_observer(code,observer.call,return_callback=observer.returned)
    return Sampler,types.SimpleNamespace(is_all_greedy=True),opaque,failure,traces,events,observer,monitor,site,{'unit':scope}


def test_same_owned_slot_observes_real_python_return_not_source_label_and_preserves_output_identity(tmp_path,monkeypatch):
    Sampler,info,opaque,failure,traces,events,observer,monitor,site,scopes=unit(tmp_path,monkeypatch)
    try:
        assert Sampler().forward(info) is opaque
        assert traces==[stage for _,stage in site.offsets]
        assert len(events)==9 and events[-2]['stage']=='forward_returned'
        assert events[-2]['native_python_return_observed'] is False
        assert events[-1]['stage']=='native_python_return' and events[-1]['native_python_return_observed'] is True
        result=review_processing_events(events,site,scopes=scopes)
        assert len(result['pairs'])==1 and result['pairs'][0]['sampling_program_progress_observed']
        assert result['pairs'][0]['materialized_sampling_values_verified'] is False
        assert observer.snapshot()['pending_native_returns']==0
        assert sys.monitoring.get_local_events(3,site.code)==sys.monitoring.events.CALL|sys.monitoring.events.PY_RETURN
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


def test_returned_trace_label_before_exception_does_not_manufacture_function_return(tmp_path,monkeypatch):
    Sampler,info,opaque,failure,traces,events,observer,monitor,site,scopes=unit(tmp_path,monkeypatch)
    try:
        with pytest.raises(ValueError) as error:Sampler().forward(info,True)
        assert error.value is failure
        assert events[-1]['stage']=='forward_returned' and not events[-1]['native_python_return_observed']
        review=review_processing_events(events,site,scopes=scopes)
        assert review['pairs']==[] and review['incomplete_native_returns']==1
        assert observer.snapshot()['pending_native_returns']==1
        assert all(e['device_completion_verified'] is False for e in events)
    finally:monitor.close()


@pytest.mark.parametrize('damage',['label-return-flag','raw','source','pair-object','order'])
def test_closed_processing_wire_retains_missing_and_rejects_cross_source_raw_and_pair_changes(damage,tmp_path,monkeypatch):
    Sampler,info,opaque,failure,traces,events,observer,monitor,site,scopes=unit(tmp_path,monkeypatch)
    try:Sampler().forward(info)
    finally:monitor.close()
    changed=deepcopy(events)
    if damage=='label-return-flag':changed[-2]['native_python_return_observed']=True
    elif damage=='raw':changed[0]['raw_output']='FORBIDDEN'
    elif damage=='source':changed[0]['source_sha256']='0'*64
    elif damage=='pair-object':changed[-1]['sampling_info_object_hmac_sha256']='0'*64
    else:changed[1],changed[2]=changed[2],changed[1]
    with pytest.raises(ValueError):review_processing_events(changed,site,scopes=scopes)


def test_failed_own_local_event_install_clears_python_return_callback_before_free(tmp_path,monkeypatch):
    Sampler,info,opaque,failure,traces,events,observer,monitor,site,scopes=unit(tmp_path,monkeypatch)
    # Close a successful owner first; exercise a fresh callback install failure.
    monitor.close()
    torch=sys.modules['torch'];host=next(iter(monitor.sites.values()))
    fresh=SglangReuseASamplingCallMonitor((host,),tool_id=3,tensor_callable=torch.tensor,binding_provider=lambda *args:(),
        context_provider=_context,emit=lambda *args:None)
    real=sys.monitoring.set_local_events
    def unavailable(tool,code,mask):
        if code is site.code:raise RuntimeError('OWNED-INSTALL-FAILURE')
        return real(tool,code,mask)
    monkeypatch.setattr(sys.monitoring,'set_local_events',unavailable)
    try:
        with pytest.raises(ValueError,match='ADDITIONAL_OBSERVER_UNAVAILABLE'):
            fresh.add_call_observer(site.code,observer.call,return_callback=observer.returned)
        assert fresh.return_observers=={} and not fresh.python_return_callback_installed
    finally:fresh.close()
    assert sys.monitoring.get_tool(3) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_private_witness_binding_through_sampling_info_exact_c_weakref_without_tensor_reads(version,tmp_path,monkeypatch):
    import weakref
    from test_native_a_sampling_binding import fixture as bindings
    from guard_sglang.native_a.sglang_reuse_a_sampling_binding import INFO,ORCHESTRATOR,BATCH
    member,table,provider,batch,modules,ns,minimum=bindings(tmp_path,monkeypatch,version)
    namespace={'provider':provider,'sys':sys,'site':None}
    exec('def selected(self,sampling_info): return provider(site,sys._getframe())\n',namespace)
    function=namespace['selected'];pin=processing_source_release(version)
    namespace['site']=SglangReuseASamplingSite(version,'Sampler.forward',pin['module'],pin['sha256'],'a'*64,(),function.__code__)
    info=modules[INFO].SamplingBatchInfo();info.penalizer_orchestrator=modules[ORCHESTRATOR].BatchedPenalizerOrchestrator()
    info.penalizer_orchestrator._batch_ref=weakref.ref(batch)
    rows=function(object(),info);assert len(rows)==1
    assert rows[0].native_request_hmac_sha256==member.capture(provider.context())['value']['native_request_hmac_sha256']
    def not_a_c_weakref():pytest.fail('observer called arbitrary engine callback')
    info.penalizer_orchestrator._batch_ref=not_a_c_weakref;assert function(object(),info)==()
    info.penalizer_orchestrator._batch_ref=weakref.ref(batch);table[BATCH]['source_sha256']='0'*64
    assert function(object(),info)==()


def test_captured_unit_processing_events_reach_separate_sealed_parser_without_native_or_gpu_qualification(tmp_path,monkeypatch):
    import time
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    Sampler,info,opaque,failure,traces,events,observer,monitor,site,scopes=unit(tmp_path,monkeypatch)
    try:Sampler().forward(info)
    finally:monitor.close()
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    scope=deepcopy(scopes['unit']);scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    digest=sha256_hex(canonical_json(scope));events=[{**e,'scope_sha256':digest} for e in events]
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    context=events[0]['context'];release=sampling_source_release('0.5.23');now=time.monotonic_ns()
    start=dict(schema=SCHEMA,profile=PROFILE,commit=release['source_commit'],session=receipt['session'],
        input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],settings_sha256=receipt['config_sha256'],
        sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],writer_helper_sha256=BASE_SHA256,
        context=context,producer_authenticated=False)
    descriptor=dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,trace_code_sha256=site.trace_code_sha256,offsets=[list(p) for p in site.offsets],
        returns=list(site.returns),producer_authenticated=False)
    values=[('START',start),('PROCESS_SITE',descriptor),* [('PROCESS',e) for e in events],('END',{'reason':'SEALED'})]
    previous='0'*64;wire=[]
    for seq,(event,payload) in enumerate(values):
        row=dict(seq=seq,event=event,monotonic_ns=now+seq,previous_sha256=previous,payload=payload)
        line=canonical_json(row)+b'\n';wire.append(line);previous=sha256_hex(line)
    _,summary=evidence_contract('sglang_owned_sampling_parse',b''.join(wire),receipt=receipt,prepared=prepared)
    assert len(summary['processing_review']['pairs'])==1
    assert summary['producer_authenticated'] is summary['current_target_and_source_qualified'] is False
    assert 'sampling_processing_current_module_source_unqualified' in summary['gaps']
    assert summary['processing_review']['pairs'][0]['materialized_sampling_values_verified'] is False

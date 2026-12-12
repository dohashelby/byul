"""Actual private observer/weak contexts/strict parser; EXAMPLE, no backend."""
import asyncio
from copy import deepcopy
import contextvars
import enum
import gc
import hashlib
import importlib.machinery
from pathlib import Path
import sys
import types
import weakref
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import profiler,profiler_recording as recording,profiler_session as consumer,initialization,collection
from test_native_b_initialization import CONTEXT
from test_native_b_profiler import wire,capture as bind_capture
from test_native_b_live import ENV,template

MODULE='sglang.srt.managers.scheduler_components.profiler_manager'
SOURCE=b'''class SchedulerProfilerManager:
    def __init__(self):
        self.torch_profiler=None
        self.profile_in_progress=False
        self.profile_by_stage=False
    def _init_profile(self,output_dir,profile_id,profile_prefix=''):
        self.torch_profiler_output_dir=output_dir
        self.profile_id=profile_id
        self.profile_prefix=profile_prefix
    def _start_profile(self):
        self.profile_in_progress=True
        return self
    def _stop_profile(self,failure=None):
        if failure is not None:raise failure
        self.profile_in_progress=False
        return self
    def _profile(self,recv_req):
        self._init_profile(recv_req.output_dir,recv_req.profile_id)
        SAVED.append(copy_context())
        return self._start_profile()
'''


def produce(tmp_path,monkeypatch,version):
    assets,_,receipt=profiler.prepare_profiler_session(version,session_identity=True);sensor=profiler.sensor_namespace(receipt)
    basepath=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_session_profiler_base');base.__file__=str(basepath)
    exec(compile(assets['guard_lifecycle_base.py'],str(basepath),'exec',dont_inherit=True,optimize=0),vars(base))
    events=[];base.Observer.emit=lambda self,e,p:events.append((e,p))
    def checked(path,digest):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==digest;return raw
    monkeypatch.setattr(sensor.legacy_namespace(),'_artifact',checked)
    sensor.configure(base,initialization.source_profile(version));observer=base.Observer({'session':receipt['session']},'b'*64)
    path=tmp_path/'EXAMPLE-profiler-session.py';path.write_bytes(SOURCE);base.SOURCE_SHA[MODULE]=sha256_hex(SOURCE)
    saved=[];module=types.ModuleType(MODULE);module.SAVED=saved;module.copy_context=contextvars.copy_context
    base.CheckedLoader(MODULE,importlib.machinery.SourceFileLoader(MODULE,str(path)),observer).exec_module(module)
    class Kind(enum.Enum):START_PROFILE=1
    class Request:pass
    request=Request();request.profile_id='guard-'+receipt['session']+'-first';request.output_dir='/guard-profiler-traces/'+receipt['session'];request.req_type=Kind.START_PROFILE
    manager=module.SchedulerProfilerManager();manager_ref=weakref.ref(manager);request_ref=weakref.ref(request)
    profile_id=hashlib.sha256(request.profile_id.encode()).hexdigest();output_dir=hashlib.sha256(request.output_dir.encode()).hexdigest()
    assert manager._profile(request) is manager and manager._stop_profile() is manager
    failure=RuntimeError('EXAMPLE-private-exception')
    with pytest.raises(RuntimeError) as caught:manager._stop_profile(failure)
    assert caught.value is failure and sensor._SESSION.get() is None
    # The original exception legitimately retains its native traceback/args.
    # Release the test's exception before checking observer-only retention.
    del caught,failure,manager,request;gc.collect()
    assert manager_ref() is None and request_ref() is None # Even copied contexts hold no actor/req strong refs.
    assert saved and all(context.get(sensor._SESSION) is not None for context in saved)
    profile=initialization.source_profile(version)
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['profiler-settings.json']['sha256'],
        'sensor_sha256':receipt['assets'][profiler.active_sensor_asset(receipt)]['sha256'],'context':CONTEXT,'producer_authenticated':False}
    modules=[('MODULE',{'module':MODULE,'verified':True,'source_sha256':profile['sources'][MODULE.replace('.','/')+'.py']['sha256'],'code_sha256':'d'*64})]
    frames=[('START',header),*modules,*[(e,p) for e,p in events if e=='SG_PROFILER'],('END',{'reason':'SEALED'})]
    return receipt,frames,profile_id,output_dir,sensor


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_private_source_observer_records_request_owner_and_init_fingerprints_without_lifetime_change(tmp_path,monkeypatch,version):
    receipt,frames,pid,output,sensor=produce(tmp_path,monkeypatch,version)
    raw=wire(frames);_,summary=recording.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    result=consumer.review_session_identities([{'summary':summary,'sha256':sha256_hex(raw)}],expected_profile_id_sha256=pid,expected_output_dir_sha256=output)
    assert result['observations'] and any(r['initialization_arguments_match'] for r in result['observations'])
    assert any(r['request_identifier_and_output_match'] for r in result['observations'])
    assert any(r['worker_owner_identifier_and_output_match'] and r['empty_worker_profile_prefix_observed'] for r in result['observations'])
    assert not result['api_to_worker_causality_verified'] and not result['actual_backend_collection_ended_verified']
    assert 'EXAMPLE-private-exception' not in raw.decode() and '/guard-profiler-traces/' not in raw.decode()
    bound=bind_capture(receipt,raw);evd=consumer.profiler_session_evidence_inputs(bound,receipt,slot='first',environment_ref=ENV,target_sha256='b'*64)
    assert evd['correspondence']['observations'] and evd['observations']['activation_scope_complete']=={'value':False,'collected':True}
    assert 'api_to_worker_causality_unverified' in evd['observations']['activation_missing']['value']


def test_default_shared_profiler_asset_and_legacy_receipt_stay_byte_exact():
    assets,_,legacy=profiler.prepare_profiler_session('0.5.23');new_assets,_,new=profiler.prepare_profiler_session('0.5.23',session_identity=True)
    assert sha256_hex(assets['guard_lifecycle_sensor.py'])=='3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5'
    assert new_assets['guard_lifecycle_sensor.py']==assets['guard_lifecycle_sensor.py']
    assert legacy['schema']==profiler.SCHEMA and new['schema']==profiler.SESSION_SCHEMA
    assert 'guard_profiler_session_sensor.py' not in assets
    profiler.validate_profiler_receipt(legacy);profiler.validate_profiler_receipt(new)
    assert collection.recording_capture_contract(new,reader_template=template())['component']=='profiler'
    recipe=profiler.profiler_bootstrap_contract(new)
    assert recipe['entry']=='install_profiler_session_observer' and recipe['sensor_sha256']==profiler.SESSION_SENSOR_SHA256
    assert profiler.profiler_bootstrap_contract(legacy)['entry']=='install_profiler_observer'


@pytest.mark.parametrize('bad',[None,0,1,'true'])
def test_opt_in_is_explicit_boolean_and_no_legacy_source_fallback(bad):
    with pytest.raises(ValueError,match='SESSION_MODE_INVALID'):profiler.prepare_profiler_session('0.5.23',session_identity=bad)
    _,_,receipt=profiler.prepare_profiler_session('0.5.23',session_identity=True)
    module=profiler.sensor_namespace(receipt);module.LEGACY_SOURCE=b'EXAMPLE-unverified-helper'
    with pytest.raises(ValueError,match='LEGACY_SOURCE_UNVERIFIED'):module.legacy_namespace()


def test_partial_or_relabelled_opt_in_receipt_is_rejected():
    _,_,receipt=profiler.prepare_profiler_session('0.5.23',session_identity=True)
    for change in ('missing','flag','schema'):
        changed=deepcopy(receipt)
        if change=='missing':changed['assets'].pop('guard_profiler_session_sensor.py')
        elif change=='flag':changed['session_identity_requested']=False
        else:changed['schema']=profiler.SCHEMA
        with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):profiler.validate_profiler_receipt(changed)


def test_legacy_helper_reader_requires_original_complete_stable_bytes(tmp_path):
    assets,_,receipt=profiler.prepare_profiler_session('0.5.23',session_identity=True);module=profiler.sensor_namespace(receipt)
    path=tmp_path/'legacy.py';path.write_bytes(assets['guard_lifecycle_sensor.py'])
    # Compare the unchanged guard on this host; positive POSIX reads are also
    # exercised by the dedicated actual Linux script, not relaxed for Windows.
    try:baseline=module.legacy_namespace()._artifact(path,module.LEGACY_SHA256)
    except ValueError:baseline=None
    try:current=module._read_legacy(path)
    except ValueError:current=None
    assert current==baseline
    if current is not None:assert current==assets['guard_lifecycle_sensor.py']
    path.write_bytes(b'EXAMPLE-not-original')
    with pytest.raises(ValueError,match='LEGACY_SOURCE_UNVERIFIED'):module._read_legacy(path)


@pytest.mark.parametrize('bad',[[],42,'EXAMPLE-unverified'])
def test_structured_wrong_receipt_or_trace_scope_is_a_clean_rejection(bad):
    with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):profiler.sensor_namespace(bad)
    with pytest.raises(ValueError,match='ATTEMPT_UNVERIFIED'):
        consumer.correlate_session_trace(None,None,None,trace_config=bad,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64)


@pytest.mark.parametrize('damage',['private','effect','hash','request-type','missing'])
def test_unverified_session_metadata_cannot_enter_strict_wire(tmp_path,monkeypatch,damage):
    receipt,frames,_,_,_=produce(tmp_path,monkeypatch,'0.5.23');payload=next(p for e,p in frames if e=='SG_PROFILER')
    if damage=='missing':payload.pop('session_identity')
    elif damage=='private':payload['session_identity']['raw']='EXAMPLE-secret'
    elif damage=='effect':payload['session_identity']['gpu_resource_release_verified']=True
    elif damage=='hash':payload['session_identity']['argument_profile_id_sha256']=1
    else:payload['session_identity']['request_type']={}
    with pytest.raises(ValueError,match='SAMPLE_INVALID'):recording.parse_recording(wire(frames),receipt)


def test_new_identity_events_cannot_be_relabelled_as_original_profiler_receipt(tmp_path,monkeypatch):
    receipt,frames,_,_,_=produce(tmp_path,monkeypatch,'0.5.23')
    assets=profiler._assets(receipt['version'],receipt['session']);legacy=profiler._receipt(receipt['version'],receipt['session'],assets)
    old=profiler.sensor_namespace();header=frames[0][1];header.update(schema=old.SCHEMA,profile=old.PROFILE,sensor_sha256=legacy['assets']['guard_lifecycle_sensor.py']['sha256'])
    with pytest.raises(ValueError,match='SAMPLE_INVALID'):recording.parse_recording(wire(frames),legacy)


def test_missing_or_old_session_metadata_is_a_gap_without_whole_completion(tmp_path,monkeypatch):
    receipt,frames,pid,output,_=produce(tmp_path,monkeypatch,'0.5.23')
    for event,payload in frames:
        if event=='SG_PROFILER':payload['session_identity']=None
    raw=wire(frames);_,summary=recording.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    result=consumer.review_session_identities([{'summary':summary,'sha256':sha256_hex(raw)}],expected_profile_id_sha256=pid,expected_output_dir_sha256=output)
    assert not result['observations'] and 'profiler_session_identity_unavailable' in summary['gaps'] and not result['whole_scope_complete']


def test_async_original_and_copied_task_context_preserve_foreign_callback_and_release_request(tmp_path,monkeypatch):
    assets,_,receipt=profiler.prepare_profiler_session('0.5.23',session_identity=True);sensor=profiler.sensor_namespace(receipt)
    basepath=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_async_profiler_base');base.__file__=str(basepath)
    exec(compile(assets['guard_lifecycle_base.py'],str(basepath),'exec',dont_inherit=True,optimize=0),vars(base))
    events=[];base.Observer.emit=lambda self,e,p:events.append((e,p))
    monkeypatch.setattr(sensor.legacy_namespace(),'_artifact',lambda path,digest:Path(path).read_bytes())
    sensor.configure(base,initialization.source_profile('0.5.23'));observer=base.Observer({'session':receipt['session']},'b'*64)
    source=b'''class TokenizerControlMixin:
    async def start_profile(self,req):
        return await self._execute_profile(req)
    async def stop_profile(self):
        return self
    async def _execute_profile(self,req):
        SAVED.append(copy_context())
        await pause(0)
        return req
'''
    name='sglang.srt.managers.tokenizer_control_mixin';path=tmp_path/'EXAMPLE-tokenizer-profiler.py';path.write_bytes(source);base.SOURCE_SHA[name]=sha256_hex(source)
    saved=[];module=types.ModuleType(name);module.SAVED=saved;module.copy_context=contextvars.copy_context;module.pause=asyncio.sleep
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
    class Request:pass
    request=Request();request.profile_id='EXAMPLE-private-profile';request.output_dir='/EXAMPLE/private-output'
    manager=module.TokenizerControlMixin();owner_ref=weakref.ref(manager);request_ref=weakref.ref(request)
    callback=lambda *args:None;previous=sys.getprofile()
    async def original():assert await manager.start_profile(request) is request
    try:
        sys.setprofile(callback);asyncio.run(original());assert sys.getprofile() is callback and sensor._SESSION.get() is None
    finally:sys.setprofile(previous)
    assert saved and any(p['session_identity']['request_profile_id_sha256'] for e,p in events if e=='SG_PROFILER'), [(e,p.get('session_identity')) for e,p in events]
    assert 'EXAMPLE-private-profile' not in repr(events) and '/EXAMPLE/private-output' not in repr(events)
    del request,manager;gc.collect();assert owner_ref() is None and request_ref() is None


def test_observation_argument_error_preserves_original_result_and_marks_metadata_unavailable(tmp_path,monkeypatch):
    receipt,frames,_,_,sensor=produce(tmp_path,monkeypatch,'0.5.23')
    def unavailable(*args):raise ValueError('EXAMPLE-private-observer-error')
    monkeypatch.setattr(sensor,'argument_context',unavailable)
    # Direct own original method; no native backend/engine. Its result must survive.
    legacy=sensor.legacy_namespace();base=types.ModuleType('_EXAMPLE_no_metadata_base')
    basepath=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py';base.__file__=str(basepath)
    assets=profiler.validate_profiler_receipt(receipt);exec(compile(assets['guard_lifecycle_base.py'],str(basepath),'exec'),vars(base))
    events=[];base.Observer.emit=lambda self,e,p:events.append((e,p));sensor.configure(base,initialization.source_profile('0.5.23'))
    observer=base.Observer({'session':receipt['session']},'b'*64)
    def original(self):return self
    wrapped=observer.wrap(MODULE,'SchedulerProfilerManager._start_profile',original);owner=object()
    assert wrapped(owner) is owner and sensor._SESSION.get() is None
    assert all(p['session_identity'] is None for e,p in events if e=='SG_PROFILER')
    assert 'EXAMPLE-private-observer-error' not in repr(events)


def test_source_session_identity_to_strict_trace_observation_keeps_export_and_backend_limits(tmp_path,monkeypatch):
    from test_native_b_profiler_trace import world as trace_world
    from guard_sglang.native_b.profiler_trace import canonical as trace_canonical,trace_observation
    receipt,frames,_,_,_=produce(tmp_path,monkeypatch,'0.5.23');native=bind_capture(receipt,wire(frames))
    _,envelope,config=trace_world()
    config['session']=receipt['session'];config['environment_sha256']=ENV['sha256']
    packet=envelope['packet'];packet['session']=receipt['session'];packet['environment_sha256']=ENV['sha256']
    packet['started_ns']=1000;packet['finished_ns']=2000
    envelope['stdin_sha256']=trace_observation.sha(trace_canonical(config))
    # Independently typed trace-side EXAMPLE actor metadata, not real profiler/GPU output.
    actor=packet['writer_fds']['actor_after'][0]['source_process_context']
    native['projection']['recordings'][0]['summary']['context']=deepcopy(actor)
    for phase in ('before','after'):
        for row in packet['writer_fds']['actor_'+phase]:row.update(observed_started_ns=1001,observed_finished_ns=1002)
    packet['observer_context']={**packet['observer_context'],**{k:actor[k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')}}
    packet['observer_context_after']=deepcopy(packet['observer_context']);envelope['observer_before']=deepcopy(packet['observer_context']);envelope['observer_after']=deepcopy(packet['observer_context'])
    value=consumer.correlate_session_trace(native,receipt,envelope,trace_config=config,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64)
    assert value['source_identifier_matches_expected_trace_file_observed']
    assert not value['export_call_to_exact_file_lineage_verified'] and not value['actual_trace_finalization_verified']
    assert not value['actual_backend_collection_ended_verified'] and not value['whole_scope_complete']
    assert 'source_profile_id_and_export_path_to_exact_file_lineage_unverified' in value['observations']['activation_missing']['value']
    with pytest.raises(ValueError,match='ATTEMPT_UNVERIFIED'):
        consumer.correlate_session_trace(native,receipt,envelope,trace_config=config,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='0'*64)

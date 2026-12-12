"""Pinned original observer -> strict profiler wire/capture/EVD; no GPU."""
import base64
from copy import deepcopy
import importlib.machinery
from pathlib import Path
import sys
import types

import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import profiler,profiler_recording,profiler_analysis,initialization,live,bootstrap
from test_native_b_live import template,asset_template,ENV
from test_native_b_initialization import CONTEXT
from test_native_b_profiler_fixture import SOURCE

MODULE='sglang.srt.managers.scheduler_components.profiler_manager'


def produce(tmp_path,monkeypatch,version,*,foreign=False,error=False):
    assets,_,receipt=profiler.prepare_profiler_session(version);sensor=profiler.sensor_namespace()
    path=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_profiler_base');base.__file__=str(path)
    exec(compile(assets['guard_lifecycle_base.py'],str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    def checked(path,digest):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==digest;return raw
    monkeypatch.setattr(sensor,'_artifact',checked)
    sensor.configure(base,initialization.source_profile(version))
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    raw=b'''class Backend:
    def __init__(self):self.calls=[]
    def stop(self):self.calls.append('stop')
    def export_chrome_trace(self,path):self.calls.append('export')
'''+SOURCE.replace(b'self.torch_profiler = object()',b'self.torch_profiler = Backend()').replace(
        b'        self.profile_in_progress = False',b"        self.torch_profiler.stop()\n        self.torch_profiler.export_chrome_trace('EXAMPLE-private-trace')\n        self.profile_in_progress = False")
    path=tmp_path/'EXAMPLE-profiler.py';path.write_bytes(raw);base.SOURCE_SHA[MODULE]=sha256_hex(raw)
    module=types.ModuleType(MODULE);base.CheckedLoader(MODULE,importlib.machinery.SourceFileLoader(MODULE,str(path)),observer).exec_module(module)
    manager=module.SchedulerProfilerManager();backend=manager.torch_profiler;failure=RuntimeError('EXAMPLE-private-exception')
    old=sys.getprofile();callback=lambda *args:None
    try:
        if foreign:sys.setprofile(callback)
        if error:
            with pytest.raises(RuntimeError) as caught:manager._stop_profile(failure)
            assert caught.value is failure
        else:
            result=manager._stop_profile();assert result.success and result.private=='EXAMPLE-private-trace-or-prompt'
            assert manager._start_profile() is manager
        if foreign:assert sys.getprofile() is callback
    finally:sys.setprofile(old)
    profile=initialization.source_profile(version)
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['profiler-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_lifecycle_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False}
    modules=[('MODULE',{'module':MODULE,'verified':True,'source_sha256':profile['sources'][MODULE.replace('.','/')+'.py']['sha256'],'code_sha256':'d'*64})]
    frames=[('START',header),*modules,*[(e,p) for e,p in events if e=='SG_PROFILER'],('END',{'reason':'SEALED'})]
    return receipt,frames,backend


def wire(frames):
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate(frames):
        line=profiler_recording.canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':seq+1,'previous_sha256':previous})
        raw+=line;previous=sha256_hex(line)
    return raw


def capture(receipt,raw):
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    profile=recipe['source_inventory']['source_profile']
    sources={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[receipt['version']]},
        'sources':[{'path':p,'size':m['size'],'sha256':m['sha256'],'status':'READ'} for p,m in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{name:{**meta,'mount_readonly':True} for name,meta in recipe['expected']['expected_assets'].items()},
        'mountinfo_sha256':'d'*64,'producer_authenticated':False}
    packet={'schema':'guard-sglang-profiler-recording-capture/1','session':receipt['session'],
        'settings_sha256':receipt['assets']['profiler-settings.json']['sha256'],'action':'read','sealed_marker_verified':True,
        'directory_identity':[1,2,CONTEXT['uid'],0o40700,100,1,1],'reader_context':{**CONTEXT,'pid':CONTEXT['pid']+100},
        'started_ns':0,'finished_ns':100000,'producer_authenticated':False,
        'files':[{'name':f"pid-{CONTEXT['pid']}-{CONTEXT['start_ticks']}.jsonl",'sha256':sha256_hex(raw),'bytes':len(raw),
            'identity':[1,3,CONTEXT['uid'],0o100600,len(raw),1,1],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':CONTEXT,'context_after':CONTEXT,'same_executable_before':True,'same_executable_after':True}]}
    return recipe['project']({'schema':'guard-sglang-live-native-envelope/1','environment_ref':ENV,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':sources,'source_after':sources,'assets_before':assets,'assets_after':assets,'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_backend_stop_and_export_dispatches_reach_evd_without_finalization_claim(tmp_path,monkeypatch,version):
    receipt,frames,backend=produce(tmp_path,monkeypatch,version);assert backend.calls==['stop','export']
    result=profiler_analysis.profiler_evidence_inputs(capture(receipt,wire(frames)),environment_ref=ENV,target_sha256='b'*64)
    step,=result['observations']['activation_steps']['value'];owner,=step['observed_manager_sequences'];stop,=owner['stop_followups']
    dispatched={d['method']:d for d in stop['backend_receiver_dispatches']}
    assert dispatched['stop']['original_python_dispatch_exited'] and dispatched['export_chrome_trace']['original_python_dispatch_exited']
    assert stop['later_start_operations'] and not step['api_to_worker_causality_verified']
    assert not step['actual_trace_output_completed_verified'] and not step['gpu_resource_release_verified']
    assert result['observations']['activation_scope_complete']=={'value':False,'collected':True}
    assert 'EXAMPLE-private-trace' not in repr(result)


def test_foreign_callback_preserved_without_backend_dispatch_claim(tmp_path,monkeypatch):
    receipt,frames,_=produce(tmp_path,monkeypatch,'0.5.23',foreign=True)
    _,summary=profiler_recording.parse_recording(wire(frames),receipt)
    stop=next(c for c in summary['calls'] if c['point'].endswith('._stop_profile'))
    assert not stop['backend_dispatch']['profile_hook_installed'] and stop['backend_dispatch']['profile_hook_restored']
    assert all(v==0 for counts in stop['backend_dispatch']['dispatches'].values() for v in counts.values())


def test_original_raise_and_missing_trace_effect_are_not_promoted(tmp_path,monkeypatch):
    receipt,frames,backend=produce(tmp_path,monkeypatch,'0.5.22',error=True);assert backend.calls==[]
    _,summary=profiler_recording.parse_recording(wire(frames),receipt)
    assert summary['calls'][0]['phase']=='RAISE' and summary['gaps']
    assert 'EXAMPLE-private-exception' not in repr(summary)


@pytest.mark.parametrize('damage',['point','phase','state-extra','gpu','subject','module'])
def test_malformed_wire_and_unproven_effect_fields_are_rejected(tmp_path,monkeypatch,damage):
    receipt,frames,_=produce(tmp_path,monkeypatch,'0.5.23')
    p=next(p for e,p in frames if e=='SG_PROFILER' and p['phase']=='RETURN')
    if damage=='point':p['point']=[]
    elif damage=='phase':p['phase']={}
    elif damage=='state-extra':p['state']['private']='EXAMPLE-private'
    elif damage=='gpu':p['state']['actual_collection_ended_verified']=True
    elif damage=='subject':p['backend_subjects']=[{}]
    else:next(p for e,p in frames if e=='MODULE')['module']=[]
    with pytest.raises(ValueError):profiler_recording.parse_recording(wire(frames),receipt)


def test_shared_bootstrap_has_separate_graph_and_profiler_state_and_no_late_install():
    namespace={}
    for kind in ('graph','profiler'):
        recipe=bootstrap.observer_bootstrap_contract(kind);exec(compile(recipe['source'],'owned-'+kind,'exec'),namespace)
    assert namespace['install_graph_observer'].__closure__[0].cell_contents is not namespace['install_profiler_observer'].__closure__[0].cell_contents
    namespace['os']=types.SimpleNamespace(name='posix');namespace['sys']=types.SimpleNamespace(platform='linux',version_info=(3,12),modules={'sglang.srt':object()})
    for kind in ('graph','profiler'):
        result=namespace['install_'+kind+'_observer']()
        assert not result['installed'] and result['reason']=='engine_source_module_already_loaded'


def test_current_receipt_refuses_historical_or_false_qualification():
    receipt=profiler.prepare_profiler_session('0.5.23')[2]
    for key,value in [('schema','guard-candidate-profiler-session/1'),('gpu_execution',True)]:
        bad=deepcopy(receipt);bad[key]=value
        with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):profiler.validate_profiler_receipt(bad)
    contract=profiler.profiler_bootstrap_contract(receipt)
    assert contract['sensor_sha256']=='3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5'

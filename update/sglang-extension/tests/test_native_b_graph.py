"""Real observer -> parser -> closed capture -> candidate graph consumer."""
import ast
import base64
from copy import deepcopy
import hashlib
import importlib.machinery
import os
from pathlib import Path
import sys
import types

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import graph,graph_sensor as sensor,graph_recording,graph_analysis,supply,live
from test_native_b_collection import template
from test_native_b_live import asset_template,ENV
from test_native_b_initialization import CONTEXT
from test_native_b_graph_fixture import SHAPE_SOURCE,BATCH_SOURCE,BACKEND_SOURCE


def produce(tmp_path,monkeypatch,version,*,foreign=False):
    assets,private,receipt=graph.prepare_graph_session(version);assert not private
    original=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_graph_base');base.__file__=str(original)
    exec(compile(assets['guard_lifecycle_base.py'],str(original),'exec',dont_inherit=True,optimize=0),vars(base))
    dispatch=types.ModuleType('_EXAMPLE_original_dispatch')
    exec(compile(assets['guard_reuse_b_dispatch.py'],'guard_reuse_b_dispatch.py','exec',dont_inherit=True,optimize=0),vars(dispatch))
    def checked(path,digest):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==digest;return raw
    monkeypatch.setattr(sensor,'_artifact',checked) # EXAMPLE Windows fixture source boundary only.
    sensor.configure(base,graph.release(version),dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    # Private fixture export namespace, never replace the interpreter module map.
    module_map=dict(sys.modules);monkeypatch.setattr(sensor,'sys',types.SimpleNamespace(modules=module_map))
    backend=BACKEND_SOURCE.replace(b'    def replay(self):self.calls+=1',b'    def replay(self):self.calls+=1\n    def reset(self):self.calls+=100')
    backend+=b'''    def cleanup(self):
        for graph in self._graphs.values():graph.reset()
        self._graphs.clear()
        self._outputs.clear()
        self._output_buffer=None
'''
    for name,raw in [(sensor.SHAPE,SHAPE_SOURCE),(sensor.BATCH,BATCH_SOURCE),(sensor.BACKEND,backend)]:
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=sha256_hex(raw);module=types.ModuleType(name);module_map[name]=module
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
    owner=module_map[sensor.BACKEND].FullCudaGraphBackend();shape=module_map[sensor.SHAPE].ShapeKey(1)
    batch=module_map[sensor.BATCH].ForwardBatch(1);output=object()
    owner.capture_one(shape,lambda:output);assert owner.can_run(batch,shape)
    previous=sys.getprofile();callback=lambda *args:None
    try:
        if foreign:sys.setprofile(callback)
        assert owner.replay(shape,batch) is output
        owner.cleanup()
        if foreign:assert sys.getprofile() is callback
    finally:sys.setprofile(previous)
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':receipt['source_commit_claim'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['graph-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_graph_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False}
    modules=[('MODULE',{'module':p.removesuffix('.py').replace('/','.'),'verified':True,'source_sha256':m['sha256'],'code_sha256':'d'*64})
        for p,m in graph.release(version)['sources'].items()]
    observed=[(e,p) for e,p in events if e in ('SG_CUDA_GRAPH','SG_CUDA_GRAPH_LIFETIME')]
    frames=[('START',header),*modules,*observed,('END',{'reason':'SEALED'})]
    return receipt,frames


def wire(frames):
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate(frames):
        line=graph_recording.canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':seq+1,'previous_sha256':previous})
        raw+=line;previous=sha256_hex(line)
    return raw


def packet(receipt,raw):
    reader={**CONTEXT,'pid':CONTEXT['pid']+100};mode_dir=0o40700;mode_file=0o100600
    return {'schema':'guard-sglang-cuda-graph-recording-capture/1','session':receipt['session'],
        'settings_sha256':receipt['assets']['graph-settings.json']['sha256'],'action':'read','sealed_marker_verified':True,
        'directory_identity':[1,2,CONTEXT['uid'],mode_dir,100,1,1],'reader_context':reader,'started_ns':0,'finished_ns':100000,
        'files':[{'name':f"pid-{CONTEXT['pid']}-{CONTEXT['start_ticks']}.jsonl",'sha256':sha256_hex(raw),'bytes':len(raw),
            'identity':[1,3,CONTEXT['uid'],mode_file,len(raw),1,1],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':CONTEXT,'context_after':CONTEXT,'same_executable_before':True,'same_executable_after':True}],
        'producer_authenticated':False}


def capture(receipt,raw):
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    profile=recipe['source_inventory']['source_profile']
    sources={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[receipt['version']]},
        'sources':[{'path':p,**{'size':m['size'],'sha256':m['sha256']},'status':'READ'} for p,m in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{name:{**meta,'mount_readonly':True} for name,meta in recipe['expected']['expected_assets'].items()},
        'mountinfo_sha256':'d'*64,'producer_authenticated':False}
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':ENV,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':sources,'source_after':sources,'assets_before':assets,'assets_after':assets,'packet':packet(receipt,raw),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return recipe['project'](envelope)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_dispatch_and_cleanup_reach_closed_candidate_evd_without_gpu_claim(tmp_path,monkeypatch,version):
    receipt,frames=produce(tmp_path,monkeypatch,version);raw=wire(frames)
    result=graph_analysis.graph_evidence_inputs(capture(receipt,raw),environment_ref=ENV,target_sha256='b'*64)
    sequence,=result['lifecycle']['sequences'];reset,=result['original_graph_reset_observations']
    assert sequence['selected_graph_replay_dispatch']['original_python_dispatch_exited']
    assert reset['original_reset_dispatch']['thread_hook_scope_complete']
    assert reset['graph_object_hmac_sha256']==sequence['graph_object_hmac_sha256']
    assert not sequence['actual_gpu_replay_verified'] and not result['whole_scope_complete']
    assert result['observations']['engine_sensor_full_scope']=={'value':False,'collected':True}
    assert 'EXAMPLE-private-output-or-variant' not in repr(result)


def test_foreign_callback_preserved_and_unobserved_dispatch_stays_missing(tmp_path,monkeypatch):
    receipt,frames=produce(tmp_path,monkeypatch,'0.5.23',foreign=True)
    _,summary=graph_recording.parse_recording(wire(frames),receipt)
    assert 'graph_replay_dispatch_hook_unavailable' in summary['gaps']
    replay=next(c for c in summary['calls'] if c['point'].endswith('.replay'))
    assert not replay['native_dispatch']['profile_hook_installed'] and replay['native_dispatch']['profile_hook_restored']


@pytest.mark.parametrize('damage',['unclosed-cleanup','raised-cleanup'])
def test_original_cleanup_attempt_blocks_capture_to_later_replay_lineage(tmp_path,monkeypatch,damage):
    receipt,frames=produce(tmp_path,monkeypatch,'0.5.23');_,summary=graph_recording.parse_recording(wire(frames),receipt)
    summary['physical_process_binding_verified']=True
    calls=summary['calls'];replay=next(c for c in calls if c['point'].endswith('.replay'))
    cleanup=next(c for c in calls if c['point'].endswith('.cleanup'))
    # Own EXAMPLE ordering boundary, keeping its original concrete identity.
    cleanup['call_seq']=replay['call_seq']-1;cleanup['return_seq']=None;cleanup['finished_ns']=None
    if damage=='unclosed-cleanup':calls.remove(cleanup);summary['unclosed_calls']=[{**cleanup,'phase':'CALL'}]
    else:cleanup.update(phase='RAISE',return_seq=replay['return_seq']+1,finished_ns=replay['finished_ns']+1)
    result=graph_analysis.sglang_reuse_b_graph_lifecycle([{'sha256':'e'*64,'summary':summary}])
    assert result['sequences']==[] and result['lifecycle_gaps'][0]['reason']=='graph_capture_replay_interrupted_by_cleanup'


@pytest.mark.parametrize('damage',['point-list','point-map','module-list','gpu-claim','unsealed'])
def test_malformed_wire_or_false_effect_does_not_enter_candidate_consumer(tmp_path,monkeypatch,damage):
    receipt,frames=produce(tmp_path,monkeypatch,'0.5.23')
    payload=next(p for e,p in frames if e=='SG_CUDA_GRAPH' and 'native_dispatch' in p)
    if damage=='point-list':payload['point']=[]
    elif damage=='point-map':payload['point']={}
    elif damage=='module-list':next(p for e,p in frames if e=='MODULE')['module']=[]
    elif damage=='gpu-claim':payload['actual_gpu_replay_verified']=True
    else:frames[-1][1]['reason']='BOUND_REACHED'
    if damage=='unsealed':
        _,summary=graph_recording.parse_recording(wire(frames),receipt);assert 'graph_explicit_seal_unavailable' in summary['gaps']
    else:
        with pytest.raises(ValueError):graph_recording.parse_recording(wire(frames),receipt)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_catalog_and_ast_match_saved_fixed_sources_and_bootstrap_is_stdlib_only(version):
    default=Path(__file__).resolve().parents[2]/'tests/fixtures'
    root=Path(os.environ.get('BYUL_SGLANG_SOURCE_FIXTURES',default));profile=graph.release(version)
    for path,meta in profile['sources'].items():
        raw=(root/('sglang-'+version)/Path(path).name).read_bytes()
        assert len(raw)==meta['size'] and sha256_hex(raw)==meta['sha256']
        for cls in ast.parse(raw).body:
            if isinstance(cls,ast.ClassDef):
                for function in cls.body:
                    name=cls.name+'.'+getattr(function,'name','')
                    if name in profile['points']:assert sha256_hex(ast.dump(function,include_attributes=False).encode())==profile['points'][name]['ast_sha256']
    receipt=graph.prepare_graph_session(version)[2];contract=graph.graph_bootstrap_contract(receipt)
    compile(contract['source'],'owned-graph-bootstrap','exec')
    assert not contract['engine_imported'] and not contract['actual_gpu_capture_and_replay_verified']


def test_existing_receipt_cannot_be_relabelled_and_target_failure_is_rejected(tmp_path,monkeypatch):
    receipt,frames=produce(tmp_path,monkeypatch,'0.5.23');bad=deepcopy(receipt);bad['schema']='guard-sglang-cuda-graph-candidate-session/1'
    with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):graph.validate_graph_receipt(bad)
    captured=capture(receipt,wire(frames));captured['collection_usable']=False
    with pytest.raises(ValueError,match='BOUND_CAPTURE_UNVERIFIED'):
        graph_analysis.graph_evidence_inputs(captured,environment_ref=ENV,target_sha256='b'*64)


@pytest.mark.parametrize('loaded,expected',[(True,'engine_source_module_already_loaded'),(False,'native_runtime_unsupported')])
def test_bootstrap_preflight_rejects_late_install_or_unsupported_runtime_without_source_mutation(loaded,expected):
    contract=graph.graph_bootstrap_contract(graph.prepare_graph_session('0.5.23')[2]);namespace={}
    exec(compile(contract['source'],'owned-graph-bootstrap','exec'),namespace)
    namespace['os']=types.SimpleNamespace(name='posix')
    namespace['sys']=types.SimpleNamespace(platform='linux',version_info=(3,12) if loaded else (3,11),
        modules={'sglang.srt':object()} if loaded else {})
    result=namespace['install_graph_observer']()
    assert not result['installed'] and result['reason']==expected

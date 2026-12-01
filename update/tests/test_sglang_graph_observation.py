"""EXAMPLE source/loader/wire contracts, without importing an engine or torch."""
import ast
from copy import deepcopy
import hashlib
import importlib.machinery
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_graph_sensor as sensor
from guard.adapters.sglang_graph_preparation import candidate_session,release
from guard.adapters.sglang_graph_recording import canonical,parse_recording
from tests.builders import ROOT

CONTEXT={'pid':1234,'start_ticks':11,'uid':1000,'pid_namespace':22,'time_namespace':33,
    'boot_sha256':'b'*64,'time_offsets_sha256':'c'*64}
PRIVATE='EXAMPLE-private-output-or-variant'
SHAPE_SOURCE=b'''HASH_CALLS=0
EQ_CALLS=0
class ShapeKey:
    def __init__(self,size,stream_idx=None,variant_label=None,attention_variant=None):
        self.size=size;self.stream_idx=stream_idx;self.variant_label=variant_label;self.attention_variant=attention_variant
    def __hash__(self):
        global HASH_CALLS
        HASH_CALLS+=1
        return hash((self.size,self.stream_idx,self.variant_label,self.attention_variant))
    def __eq__(self,other):
        global EQ_CALLS
        EQ_CALLS+=1
        return type(self) is type(other) and self.__dict__==other.__dict__
'''
BATCH_SOURCE=b'class ForwardBatch:\n    def __init__(self,batch_size):self.batch_size=batch_size\n'
BACKEND_SOURCE=b'''class Graph:
    def __init__(self):self.calls=0
    def replay(self):self.calls+=1
class FullCudaGraphBackend:
    def __init__(self):
        self._graphs={};self._outputs={};self._output_buffer=None;self._reuse_output_buffer=False
    def capture_one(self,shape_key,forward_fn,capture_inputs=None,post_warmup_hook=None):
        output=forward_fn()
        self._graphs[shape_key]=Graph()
        self._outputs[shape_key]=output
    def can_run(self,forward_batch,shape_key):return shape_key in self._graphs
    def replay(self,shape_key,static_forward_batch,**kwargs):
        self._graphs[shape_key].replay()
        return self._outputs[shape_key]
'''


def native(tmp_path,monkeypatch,version):
    value=types.ModuleType('_EXAMPLE_graph_base')
    p=ROOT/'src/guard/adapters/vllm_lifecycle_sensor.py';value.__file__=str(p)
    exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True,optimize=0),vars(value))
    def artifact(path,expected):
        raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==expected;return raw
    monkeypatch.setattr(sensor,'_artifact',artifact)
    sensor.configure(value,release(version))
    observer=value.Observer({'session':'a'*32},'b'*64)
    events=[];observer.emit=lambda e,p:events.append((e,p))
    modules={}
    for name,raw in ((sensor.SHAPE,SHAPE_SOURCE),(sensor.BATCH,BATCH_SOURCE),(sensor.BACKEND,BACKEND_SOURCE)):
        # Pin only these EXAMPLE modules for the real checked loader. Official
        # source bytes/AST are verified independently; no runtime qualification.
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        value.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        module=types.ModuleType(name);monkeypatch.setitem(sys.modules,name,module)
        value.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        modules[name]=module
    return value,modules,events


def wire(events):
    previous='0'*64;rows=[]
    for seq,(event,payload) in enumerate(events):
        row=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':seq+1,'previous_sha256':previous})
        rows.append(row);previous=hashlib.sha256(row).hexdigest()
    return b''.join(rows)


def framed(prepared,observed):
    # Synthetic framing is deliberately EXAMPLE, never deployed source proof.
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':prepared['source_commit_claim'],
        'session':prepared['session'],'settings_sha256':prepared['assets']['graph-settings.json']['sha256'],
        'sensor_sha256':prepared['assets']['guard_graph_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False}
    modules=[('MODULE',{'module':p.removesuffix('.py').replace('/','.'),'verified':True,
        'source_sha256':m['sha256'],'code_sha256':'d'*64}) for p,m in release(prepared['version'])['sources'].items()]
    return [('START',header),*modules,*[(e,p) for e,p in observed if e=='SG_CUDA_GRAPH'],('END',{'reason':'SEALED'})]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_official_catalog_points_match_exact_tag_fixture_bytes(version):
    row=release(version)
    for name,metadata in row['sources'].items():
        raw=(ROOT/'tests/fixtures'/('sglang-'+version)/Path(name).name).read_bytes()
        assert len(raw)==metadata['size'] and hashlib.sha256(raw).hexdigest()==metadata['sha256']
        tree=ast.parse(raw)
        for cls in tree.body:
            if not isinstance(cls,ast.ClassDef):continue
            for point in (p for p in cls.body if isinstance(p,ast.FunctionDef)):
                key=cls.name+'.'+point.name
                if key in row['points']:
                    assert not point.decorator_list
                    assert hashlib.sha256(ast.dump(point,include_attributes=False).encode()).hexdigest()==row['points'][key]['ast_sha256']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_map_selection_reads_no_tensor_or_key_methods_and_preserves_result(tmp_path,monkeypatch,version):
    base,m,events=native(tmp_path,monkeypatch,version)
    class Opaque:
        @property
        def shape(self):raise AssertionError(PRIVATE)
        def __len__(self):raise AssertionError(PRIVATE)
        def __iter__(self):raise AssertionError(PRIVATE)
    output=Opaque();key=m[sensor.SHAPE].ShapeKey(1,variant_label=PRIVATE)
    owner=m[sensor.BACKEND].FullCudaGraphBackend();batch=m[sensor.BATCH].ForwardBatch(1)
    owner.capture_one(key,lambda:output)
    other=m[sensor.SHAPE].ShapeKey(1,variant_label=PRIVATE)
    assert owner.can_run(batch,other) is True
    assert owner.replay(other,batch) is output
    assert m[sensor.SHAPE].HASH_CALLS==5 and m[sensor.SHAPE].EQ_CALLS==3
    assert next(iter(owner._graphs.values())).calls==1
    assert PRIVATE not in repr(events)
    _,prepared=candidate_session(version)
    _,summary=parse_recording(wire(framed(prepared,events)),prepared)
    replay=next(r for r in summary['calls'] if r['point'].endswith('.replay'))
    assert replay['source_pair_verified'] and replay['returned_native_output_object']
    assert replay['state_before']['graph_object_hmac_sha256']==replay['state']['graph_object_hmac_sha256']
    assert not summary['physical_process_binding_verified'] and not summary['actual_gpu_replay_verified']
    error=RuntimeError(PRIVATE)
    def fail():raise error
    with pytest.raises(RuntimeError) as caught:owner.capture_one(key,fail)
    assert caught.value is error and events[-1][1]['phase']=='RAISE'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_all_observers_with_delay_have_separate_graph_sink_and_no_extra_private_key(version):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined,validate_session
    assets,private,prepared=combined(version,include_log_integrity=True,include_initialization=True,
        initialization_delay={'stage':'model-load','tp_rank':0,'pp_rank':0,'max_hold_ms':120000},
        include_usage_network=True,include_model_selection=True,include_input_path=True,
        include_request_flow=True,include_scheduler_flow=True,include_cuda_graph=True)
    validate_session(prepared)
    assert prepared['schema'].endswith('/10') and len(private)==13
    assert prepared['cuda_graph']['session']!=prepared['profiler']['session']
    assert prepared['cuda_graph']['data_directory']!=prepared['profiler']['data_directory']
    assert prepared['gpu_execution'] is prepared['runtime_qualified'] is False
    from guard.adapters.sglang_profiler_collection import contract as profiler_contract
    from guard.adapters.sglang_log_integrity_collection import _selected
    from tests.test_sglang_startup_target import inputs
    env,_=inputs(version)
    profiler_contract(env,prepared,'read');_selected(prepared)
    for name,key in private.items():assert key not in b''.join(assets.values())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('closed',[False,True])
def test_combined_installs_graph_once_and_sealed_graph_does_not_stop_other_observers(tmp_path,monkeypatch,version,closed):
    from tests.test_sglang_combined_bootstrap import fixture,loaded
    module,assets,private,prepared,bases,writers,core=fixture(monkeypatch,version,
        include_cuda_graph=True,closed=('graph',) if closed else ())
    module.install();module.install()
    assert len(bases)==5 and len(private)==3
    shape=loaded(monkeypatch,module,tmp_path,sensor.SHAPE,SHAPE_SOURCE,bases)
    batch=loaded(monkeypatch,module,tmp_path,sensor.BATCH,BATCH_SOURCE,bases)
    backend=loaded(monkeypatch,module,tmp_path,sensor.BACKEND,BACKEND_SOURCE,bases)
    value=object();key=shape.ShapeKey(1);owner=backend.FullCudaGraphBackend()
    owner.capture_one(key,lambda:value)
    assert owner.replay(key,batch.ForwardBatch(1)) is value
    if closed:assert 'graph' not in writers
    else:
        calls=[p for e,p in writers['graph'].events if e=='SG_CUDA_GRAPH']
        assert [p['phase'] for p in calls]==['CALL','RETURN','CALL','RETURN']
        assert all(p['source_verified'] and not p['actual_gpu_replay_verified'] for p in calls)
    assert all(not w.closed for w in writers.values())


@pytest.mark.parametrize('fault',['raw-output','gpu','foreign-owner','parent','source'])
def test_closed_parser_rejects_forged_graph_claims_or_retains_source_gap(tmp_path,monkeypatch,fault):
    _,m,events=native(tmp_path,monkeypatch,'0.5.23')
    key=m[sensor.SHAPE].ShapeKey(1);owner=m[sensor.BACKEND].FullCudaGraphBackend()
    owner.capture_one(key,object)
    _,prepared=candidate_session('0.5.23')
    records=framed(prepared,events);returned=next(p for e,p in records if e=='SG_CUDA_GRAPH' and p['phase']=='RETURN')
    if fault=='raw-output':returned['raw_output']=PRIVATE
    if fault=='gpu':returned['actual_gpu_capture_verified']=True
    if fault=='foreign-owner':returned['owner_hmac_sha256']='0'*64
    if fault=='parent':returned['parent_operation']=999
    if fault=='source':records=[(e,p) for e,p in records if not(e=='MODULE' and p['module']==sensor.SHAPE)]
    if fault=='source':
        _,summary=parse_recording(wire(records),prepared)
        assert 'graph_call_source_unverified' in summary['gaps'] and not summary['calls'][0]['source_pair_verified']
    else:
        with pytest.raises(ValueError):parse_recording(wire(records),prepared)


def test_literal_fields_never_evaluate_a_shadowed_instance_dictionary():
    class Trap:
        @property
        def __dict__(self):raise AssertionError(PRIVATE)
    class Plain:
        def __init__(self):self.literal=True
    assert sensor._fields(Trap())=={}
    assert sensor._fields(Plain())=={'literal':True}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_reviewed_entry_is_the_exact_engine_selected_class_and_declared_paths(version):
    from guard.core.reviewed_normal_dispatch import eligible
    from guard.executors.registry import build_executor
    from guard.executors.kubernetes_normal_graph_capture import KubernetesNormalGraphCaptureExecutor
    from tests.test_sglang_record_consumers import PACK
    from tests.test_sglang_startup_target import inputs
    env,_=inputs(version);check=PACK.checks['REQ-20']
    settings={'target':'EXAMPLE-target','prepared':'EXAMPLE-prepared','normal_graph_capture_only':True}
    executor=build_executor('engine_sensor','kubernetes',{'engine_sensor':settings},engine='sglang',version=version)
    assert eligible(check,settings,executor,env=env)
    assert not eligible(check,settings,executor)
    assert not eligible(check,{**settings,'unexpected':True},executor,env=env)
    assert not eligible(check,{**settings,'prepared':False},executor,env=env)
    assert not eligible(check,settings,KubernetesNormalGraphCaptureExecutor(settings),env=env)
    legacy={k:v for k,v in settings.items() if k!='prepared'}
    assert eligible(check,legacy,KubernetesNormalGraphCaptureExecutor(legacy))


@pytest.mark.parametrize('descriptor',[
    ['kubernetes_source_bound_graph_capture','KubernetesSourceBoundGraphCaptureExecutor',frozenset({'target'})],
    ('../outside','KubernetesSourceBoundGraphCaptureExecutor',frozenset({'target'})),
    ('kubernetes_source_bound_graph_capture','Other.Nested',frozenset({'target'})),
    ('kubernetes_source_bound_graph_capture','KubernetesSourceBoundGraphCaptureExecutor',{'target'}),
    ('kubernetes_source_bound_graph_capture','KubernetesSourceBoundGraphCaptureExecutor',frozenset({'target','extra'})),
])
def test_malformed_provider_review_descriptor_never_broadens_dispatch(monkeypatch,descriptor):
    from guard.adapters.engine_provider import get_provider
    from guard.core.reviewed_normal_dispatch import eligible
    from guard.executors.registry import build_executor
    from tests.test_sglang_record_consumers import PACK
    from tests.test_sglang_startup_target import inputs
    env,_=inputs('0.5.23');settings={'target':'EXAMPLE-target','normal_graph_capture_only':True}
    executor=build_executor('engine_sensor','kubernetes',{'engine_sensor':settings},engine='sglang',version='0.5.23')
    monkeypatch.setattr(get_provider('sglang'),'evidence_contract',lambda *args:descriptor)
    assert not eligible(PACK.checks['REQ-20'],settings,executor,env=env)


@pytest.mark.parametrize('scheduler',[False,True])
def test_existing_profiler_and_log_consumers_accept_flow_receipts_without_graph(scheduler):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined
    from guard.adapters.sglang_profiler_control import contract as control
    from guard.adapters.sglang_profiler_collection import contract as collection
    from guard.adapters.sglang_log_integrity_collection import _selected
    from tests.test_sglang_startup_target import inputs
    _,_,prepared=combined('0.5.23',include_log_integrity=True,include_request_flow=True,include_scheduler_flow=scheduler)
    assert prepared['schema'].endswith('/9' if scheduler else '/8')
    env,_=inputs('0.5.23')
    control(env,prepared);collection(env,prepared,'read');_selected(prepared)
    forged=deepcopy(prepared);forged['schema']='guard-sglang-combined-candidate-session/11'
    with pytest.raises(ValueError):collection(env,forged,'read')

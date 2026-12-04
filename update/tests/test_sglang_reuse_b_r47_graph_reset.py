"""R47 original reset dispatch -> strict wire -> collection; no GPU or engine."""
from copy import deepcopy
import base64
import hashlib
import importlib.machinery
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_graph_sensor as sensor
from guard.adapters.sglang_profiler_sensor import sglang_reuse_b_dispatch_probe
from guard.adapters.sglang_graph_preparation import release,candidate_session
from guard.adapters.sglang_graph_recording import parse_recording
from guard.adapters.sglang_graph_collection import sglang_reuse_b_reset_observations,parse_packet,SCHEMA
from tests.test_sglang_graph_observation import SHAPE_SOURCE,BATCH_SOURCE,BACKEND_SOURCE,framed,wire,CONTEXT


def produce(tmp_path,monkeypatch,version):
    path=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_r47_reset');base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    # CPU wire/behavior fixture only. Preserve production fstat/nofollow gates;
    # path/fd metadata differ on this Windows host. Still verify fixed bytes.
    def artifact(path,expected):
        raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==expected;return raw
    monkeypatch.setattr(sensor,'_artifact',artifact)
    sensor.configure(base,release(version),dispatch_probe=sglang_reuse_b_dispatch_probe)
    observer=base.Observer({'session':'a'*32},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    source=BACKEND_SOURCE.replace(b'    def replay(self):self.calls+=1',
        b'    def replay(self):self.calls+=1\n    def reset(self):self.calls+=100')+b'''    def cleanup(self):
        for graph in self._graphs.values():graph.reset()
        self._graphs.clear()
        self._outputs.clear()
        self._output_buffer=None
'''
    modules={}
    for name,raw in ((sensor.SHAPE,SHAPE_SOURCE),(sensor.BATCH,BATCH_SOURCE),(sensor.BACKEND,source)):
        p=tmp_path/(name.rsplit('.',1)[-1]+'.py');p.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        mod=types.ModuleType(name);monkeypatch.setitem(sys.modules,name,mod)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(p)),observer).exec_module(mod)
        modules[name]=mod
    return modules,events


def parse(version,events):
    prepared=candidate_session(version)[1]
    _,summary=parse_recording(wire(framed(prepared,events)),prepared)
    summary['physical_process_binding_verified']=True  # EXAMPLE collection boundary only.
    return summary


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_cleanup_reset_has_same_receiver_as_capture_and_no_device_claim(tmp_path,monkeypatch,version):
    modules,events=produce(tmp_path,monkeypatch,version)
    backend=modules[sensor.BACKEND].FullCudaGraphBackend();key=modules[sensor.SHAPE].ShapeKey(1)
    output=object();backend.capture_one(key,lambda:output)
    batch=modules[sensor.BATCH].ForwardBatch(1);assert backend.replay(key,batch) is output
    graph=backend._graphs[key];assert graph.calls==1
    assert backend.cleanup() is None and graph.calls==101
    summary=parse(version,events)
    capture=next(c for c in summary['calls'] if c['point'].endswith('.capture_one'))
    fact,=sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])
    assert fact['graph_object_hmac_sha256']==capture['state']['graph_object_hmac_sha256']
    assert fact['original_reset_dispatch']['original_python_dispatch_exited'] is True
    assert fact['original_reset_dispatch']['thread_hook_scope_complete'] is True
    assert fact['request_identity'] is fact['device_identity'] is fact['attempt_identity'] is None
    assert fact['gpu_completion_verified'] is fact['device_allocator_release_verified'] is False
    summary['physical_process_binding_verified']=False
    assert sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])==[]


def test_empty_normal_cleanup_is_not_a_missing_reset_event(tmp_path,monkeypatch):
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    assert modules[sensor.BACKEND].FullCudaGraphBackend().cleanup() is None
    summary=parse('0.5.23',events)
    assert 'graph_original_reset_dispatch_unobserved' not in summary['gaps']
    assert sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])==[]


def test_foreign_profile_callback_is_untouched_and_unobserved_reset_is_explicit(tmp_path,monkeypatch):
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    backend=modules[sensor.BACKEND].FullCudaGraphBackend();key=modules[sensor.SHAPE].ShapeKey(1)
    backend.capture_one(key,object);graph=backend._graphs[key]
    previous=sys.getprofile();foreign=lambda *args:None
    try:
        sys.setprofile(foreign)
        backend.cleanup()
        assert sys.getprofile() is foreign
    finally:sys.setprofile(previous)
    assert graph.calls==100
    summary=parse('0.5.23',events)
    assert 'graph_cleanup_dispatch_hook_unavailable' in summary['gaps']
    assert 'graph_original_reset_dispatch_unobserved' in summary['gaps']
    assert sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])==[]


def test_bounded_dispatch_prefix_does_not_claim_complete_reset_scope(tmp_path,monkeypatch):
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    backend=modules[sensor.BACKEND].FullCudaGraphBackend()
    for i in range(17):backend._graphs[i]=modules[sensor.BACKEND].Graph()
    graphs=list(backend._graphs.values());backend.cleanup()
    assert all(g.calls==100 for g in graphs)
    summary=parse('0.5.23',events)
    assert 'graph_cleanup_dispatch_order_bound_reached' in summary['gaps']
    facts=sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])
    assert len(facts)==16 and all(not f['original_reset_dispatch']['thread_hook_scope_complete'] for f in facts)


def test_new_dispatch_field_is_rejected_on_other_points_and_dependency_qualification_is_false(tmp_path,monkeypatch):
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    backend=modules[sensor.BACKEND].FullCudaGraphBackend();key=modules[sensor.SHAPE].ShapeKey(1)
    backend.capture_one(key,object);backend.cleanup()
    summary=parse('0.5.23',events)
    fact,=sglang_reuse_b_reset_observations([{'sha256':'a'*64,'summary':summary}])
    assert fact['original_reset_dispatch']['dependency_source_verified'] is False
    changed=deepcopy(events)
    dispatch=next(p['native_dispatch'] for e,p in changed if e=='SG_CUDA_GRAPH' and p['point'].endswith('.cleanup') and p['phase']=='RETURN')
    next(p for e,p in changed if e=='SG_CUDA_GRAPH' and p['point'].endswith('.capture_one') and p['phase']=='RETURN')['native_dispatch']=dispatch
    with pytest.raises(ValueError,match='SGLANG_GRAPH_SAMPLE_INVALID'):parse('0.5.23',changed)


def test_producer_wire_to_owned_sealed_packet_exposes_reset_facts_without_scope_promotion(tmp_path,monkeypatch):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined
    from tests.test_sglang_request_identity_collection import packet
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    backend=modules[sensor.BACKEND].FullCudaGraphBackend();key=modules[sensor.SHAPE].ShapeKey(1)
    backend.capture_one(key,object);backend.cleanup()
    prepared=combined('0.5.23',include_cuda_graph=True)[2];selected=prepared['cuda_graph']
    raw=wire(framed(selected,events));value=packet(prepared,'req12','seal')
    value.update(schema=SCHEMA,session=selected['session'],settings_sha256=selected['assets']['graph-settings.json']['sha256'],
        reader_context={**CONTEXT,'pid':9999,'start_ticks':100})
    f=value['files'][0]
    f.update(name='pid-1234-11.jsonl',wire_b64=base64.b64encode(raw).decode(),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        context_before=deepcopy(CONTEXT),context_after=deepcopy(CONTEXT));f['identity'][4]=len(raw)
    observed=parse_packet(value,prepared,action='seal')
    fact,=observed['original_graph_reset_observations']
    assert fact['original_reset_dispatch']['original_python_dispatch_exited'] is True
    assert observed['whole_scope_complete'] is observed['runtime_qualified'] is observed['gpu_execution'] is False


@pytest.mark.parametrize('bad_point',[[],{}])
def test_structured_point_with_dispatch_is_cleanly_rejected(tmp_path,monkeypatch,bad_point):
    modules,events=produce(tmp_path,monkeypatch,'0.5.23')
    backend=modules[sensor.BACKEND].FullCudaGraphBackend();key=modules[sensor.SHAPE].ShapeKey(1)
    backend.capture_one(key,object);backend.cleanup()
    changed=deepcopy(events)
    payload=next(p for e,p in changed if e=='SG_CUDA_GRAPH' and p['point'].endswith('.cleanup') and p['phase']=='RETURN')
    assert payload['native_dispatch'] is not None
    payload['point']=bad_point
    with pytest.raises(ValueError,match='^SGLANG_GRAPH_SAMPLE_INVALID$'):parse('0.5.23',changed)

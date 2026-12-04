"""EXAMPLE native object dispatch and weak lifetimes; no CUDA import or calls."""
import gc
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
from tests.test_sglang_graph_observation import SHAPE_SOURCE,BATCH_SOURCE,BACKEND_SOURCE,framed,wire


def native(tmp_path,monkeypatch,version):
    p=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_lifetime_base');base.__file__=str(p)
    exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True,optimize=0),vars(base))
    monkeypatch.setattr(sensor,'_artifact',lambda path,expected:Path(path).read_bytes())
    sensor.configure(base,release(version),dispatch_probe=sglang_reuse_b_dispatch_probe)
    obs=base.Observer({'session':'a'*32},'b'*64);events=[];obs.emit=lambda e,p:events.append((e,p))
    source=BACKEND_SOURCE+b'''    def cleanup(self):
        self._graphs.clear()
        self._outputs.clear()
        self._output_buffer=None
'''
    modules={}
    for name,raw in ((sensor.SHAPE,SHAPE_SOURCE),(sensor.BATCH,BATCH_SOURCE),(sensor.BACKEND,source)):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        mod=types.ModuleType(name);monkeypatch.setitem(sys.modules,name,mod)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),obs).exec_module(mod)
        modules[name]=mod
    return modules,events


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_graph_dispatch_cleanup_and_python_object_end_are_separate_facts(tmp_path,monkeypatch,version):
    modules,events=native(tmp_path,monkeypatch,version)
    backend=modules[sensor.BACKEND].FullCudaGraphBackend()
    shape=modules[sensor.SHAPE].ShapeKey(1)
    batch=modules[sensor.BATCH].ForwardBatch(1)
    class Payload:pass
    output=Payload()
    backend.capture_one(shape,lambda:output)
    assert backend.replay(shape,batch) is output
    del output
    backend.cleanup()
    gc.collect()
    prepared=candidate_session(version)[1]
    header=framed(prepared,[])
    body=[(e,p) for e,p in events if e in {'SG_CUDA_GRAPH','SG_CUDA_GRAPH_LIFETIME'}]
    _,summary=parse_recording(wire([*header[:-1],*body,header[-1]]),prepared)
    replay=next(c for c in summary['calls'] if c['point'].endswith('.replay'))
    assert replay['native_dispatch']['dispatches']['replay']['python_entries']==1
    cleanup=next(c for c in summary['calls'] if c['point'].endswith('.cleanup'))
    assert cleanup['state']['native_graph_count']==0
    assert len(summary['python_object_lifetimes'])==2
    assert all(row['unreachable_ns'] is not None and row['source_pair_verified']
               for row in summary['python_object_lifetimes'])
    assert summary['actual_gpu_replay_verified'] is summary['buffer_lifetime_verified'] is False
    assert all(row['device_allocator_release_verified'] is False for row in summary['python_object_lifetimes'])

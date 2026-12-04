"""EXAMPLE callback -> sealed parser -> graph lifecycle, never GPU completion."""
import base64
from copy import deepcopy
import hashlib
import importlib.machinery
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_graph_sensor as sensor
from guard.adapters.sglang_graph_preparation import release,candidate_session
from guard.adapters.sglang_graph_recording import parse_recording,canonical
from guard.adapters.sglang_graph_collection import sglang_reuse_b_graph_lifecycle,parse_packet,SCHEMA
from guard.models import sha256_hex
from tests.test_sglang_graph_observation import SHAPE_SOURCE,BATCH_SOURCE,BACKEND_SOURCE,framed,wire,CONTEXT


def example(tmp_path,monkeypatch,version,*,cleanup_error=False):
    path=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_cleanup_base');base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    def asset(path,expected):
        raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==expected;return raw
    monkeypatch.setattr(sensor,'_artifact',asset)
    sensor.configure(base,release(version))
    observer=base.Observer({'session':'a'*32},'b'*64);events=[]
    observer.emit=lambda e,p:events.append((e,p))
    raw_backend=BACKEND_SOURCE+b'''    def cleanup(self):
        if ERROR is not None: raise ERROR
        self._graphs.clear()
        self._outputs.clear()
        self._output_buffer=None
'''
    modules={};error=RuntimeError('EXAMPLE-cleanup-error') if cleanup_error else None
    for name,raw in ((sensor.SHAPE,SHAPE_SOURCE),(sensor.BATCH,BATCH_SOURCE),(sensor.BACKEND,raw_backend)):
        p=tmp_path/(name.rsplit('.',1)[-1]+'.py');p.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        module=types.ModuleType(name);module.ERROR=error;monkeypatch.setitem(sys.modules,name,module)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(p)),observer).exec_module(module)
        modules[name]=module
    backend=modules[sensor.BACKEND].FullCudaGraphBackend()
    key=modules[sensor.SHAPE].ShapeKey(1);batch=modules[sensor.BATCH].ForwardBatch(1)
    return backend,key,batch,events,error


def parsed(version,events,*,equal_clock=False):
    selected=candidate_session(version)[1]
    frames=framed(selected,events)
    if equal_clock:
        previous='0'*64;raw=b''
        for seq,(event,payload) in enumerate(frames):
            line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':1,'previous_sha256':previous})
            previous=hashlib.sha256(line).hexdigest();raw+=line
    else:raw=wire(frames)
    _,summary=parse_recording(raw,selected)
    summary['physical_process_binding_verified']=True  # Explicit EXAMPLE transport only.
    return summary,raw


def projected(summary):return sglang_reuse_b_graph_lifecycle([{'summary':summary,'sha256':'c'*64}])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('cleanup_mode',['returned','raised','unreturned'])
def test_equal_object_metadata_cannot_bridge_a_cleanup_call(tmp_path,monkeypatch,version,cleanup_mode):
    backend,key,batch,events,error=example(tmp_path,monkeypatch,version,cleanup_error=cleanup_mode=='raised')
    output=object();backend.capture_one(key,lambda:output)
    graph=backend._graphs[key]
    if error is not None:
        with pytest.raises(RuntimeError) as caught:backend.cleanup()
        assert caught.value is error
    else:
        backend.cleanup()
        # Metadata continuity alone must not bridge the observed cleanup.
        # These are ordinary Python EXAMPLE objects, no device state exists.
        backend._graphs[key]=graph;backend._outputs[key]=output
    assert backend.replay(key,batch) is output
    if cleanup_mode=='unreturned':
        events[:]=[(e,p) for e,p in events if not(e=='SG_CUDA_GRAPH' and p['point'].endswith('.cleanup') and p['phase']=='RETURN')]
    summary,_=parsed(version,events)
    result=projected(summary)
    assert not result['sequences']
    gap,=result['lifecycle_gaps'];barrier,=gap['barriers']
    assert gap['reason']=='graph_capture_replay_interrupted_by_cleanup'
    assert barrier['phase']=={'returned':'RETURN','raised':'RAISE','unreturned':'CALL'}[cleanup_mode]
    assert barrier['source_qualified'] and barrier['order_basis']=='recording_sequence'
    assert barrier['selected_graph_reset_verified'] is barrier['device_allocator_release_verified'] is False
    if cleanup_mode=='unreturned':
        open_call,=summary['unclosed_calls']
        assert open_call['call_seq'] is not None and open_call['return_seq'] is None
        assert 'graph_call_return_unavailable' in summary['gaps']
    else:assert summary['unclosed_calls']==[]
    assert summary['actual_gpu_replay_verified'] is summary['buffer_lifetime_verified'] is False
    assert 'EXAMPLE-cleanup-error' not in repr(summary)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('equal_clock',[False,True])
def test_completed_cleanup_before_capture_and_after_replay_preserves_normal_link(tmp_path,monkeypatch,version,equal_clock):
    backend,key,batch,events,_=example(tmp_path,monkeypatch,version)
    backend.cleanup()
    output=object();backend.capture_one(key,lambda:output)
    assert backend.can_run(batch,key) and backend.replay(key,batch) is output
    backend.cleanup()
    summary,_=parsed(version,events,equal_clock=equal_clock)
    result=projected(summary);sequence,=result['sequences']
    assert not result['lifecycle_gaps'] and sequence['capture_replay_cleanup_barrier_checked']
    assert sequence['can_run_operations']==[3]
    assert sequence['actual_gpu_replay_verified'] is sequence['buffer_lifetime_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_recapture_after_cleanup_starts_a_new_lineage_without_changing_sensor(tmp_path,monkeypatch,version):
    backend,key,batch,events,_=example(tmp_path,monkeypatch,version)
    first=object();backend.capture_one(key,lambda:first);assert backend.replay(key,batch) is first
    backend.cleanup()
    second=object();backend.capture_one(key,lambda:second);assert backend.replay(key,batch) is second
    summary,_=parsed(version,events)
    result=projected(summary)
    assert [(r['capture_operation'],r['replay_operation']) for r in result['sequences']]==[(1,2),(4,5)]
    assert result['lifecycle_gaps']==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_different_backend_cleanup_does_not_invalidate_original_backend(tmp_path,monkeypatch,version):
    backend,key,batch,events,_=example(tmp_path,monkeypatch,version)
    other=type(backend)()
    output=object();backend.capture_one(key,lambda:output);other.cleanup();assert backend.replay(key,batch) is output
    summary,_=parsed(version,events)
    assert len(projected(summary)['sequences'])==1 and not projected(summary)['lifecycle_gaps']


def test_legacy_incomplete_summary_requires_raw_reparse_instead_of_inventing_no_cleanup(tmp_path,monkeypatch):
    backend,key,batch,events,_=example(tmp_path,monkeypatch,'0.5.23')
    output=object();backend.capture_one(key,lambda:output);assert backend.replay(key,batch) is output
    summary,_=parsed('0.5.23',events)
    summary.pop('unclosed_calls');summary['gaps'].append('graph_call_return_unavailable')
    result=projected(summary)
    assert result['sequences']==[]
    gap,=result['lifecycle_gaps']
    assert gap['reason']=='graph_cleanup_scope_incomplete' and gap['reparse_original_recording_required']


def test_sealed_packet_keeps_capture_fact_and_original_gaps_but_not_stale_sequence(tmp_path,monkeypatch):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined
    from tests.test_sglang_request_identity_collection import packet
    backend,key,batch,events,_=example(tmp_path,monkeypatch,'0.5.23')
    output=object();backend.capture_one(key,lambda:output);graph=backend._graphs[key]
    backend.cleanup();backend._graphs[key]=graph;backend._outputs[key]=output
    assert backend.replay(key,batch) is output
    prepared=combined('0.5.23',include_cuda_graph=True)[2];selected=prepared['cuda_graph']
    raw=wire(framed(selected,events));value=packet(prepared,'req12','seal')
    value.update(schema=SCHEMA,session=selected['session'],settings_sha256=selected['assets']['graph-settings.json']['sha256'],
        reader_context={**CONTEXT,'pid':9999,'start_ticks':100})
    file=value['files'][0]
    file.update(name='pid-1234-11.jsonl',wire_b64=base64.b64encode(raw).decode(),bytes=len(raw),sha256=sha256_hex(raw),
        context_before=deepcopy(CONTEXT),context_after=deepcopy(CONTEXT));file['identity'][4]=len(raw)
    result=parse_packet(value,prepared,action='seal')
    assert result['capture_call_metadata_collected'] and not result['observed_capture_replay_sequences']
    assert result['capture_replay_lifecycle_gaps'] and 'graph_capture_replay_interrupted_by_cleanup' in result['gaps']
    assert 'native_producer_unregistered' in result['gaps']
    assert result['whole_scope_complete'] is result['runtime_qualified'] is False

"""Original local dispatch order/receiver correspondence; no engine or GPU IO."""
from copy import deepcopy
import sys
import types
import weakref

import pytest

from guard.adapters import sglang_profiler_sensor as sensor
from guard.adapters.sglang_profiler_recording import (
    parse_recording, sglang_reuse_b_backend, sglang_reuse_b_dispatch_correspondence,
    sglang_reuse_b_profiler_sequences)
from guard.adapters.sglang_graph_collection import sglang_reuse_b_graph_sequences
from guard.adapters.sglang_graph_recording import parse_recording as parse_graph
from guard.adapters import sglang_graph_sensor as graph_sensor
from guard.adapters.sglang_graph_preparation import candidate_session as graph_session
from tests.test_sglang_profiler_sensor import base,MODULE
from tests.test_sglang_profiler_recording import fixture,wire
from tests.test_sglang_reuse_b_dev_first_graph_lifetime import native
from tests.test_sglang_graph_observation import framed,wire as graph_wire


def test_actual_builtin_dispatch_order_keeps_original_receivers_and_values_private():
    first=['EXAMPLE-private'];second=['EXAMPLE-private-other']
    identity=lambda value:'a'*64 if value is first else 'b'*64
    probe=sensor.sglang_reuse_b_dispatch_probe([first,second],('clear',),identity=identity,record_order=True)
    previous=sys.getprofile()
    with probe:
        first.clear();second.clear()
    assert sys.getprofile() is previous
    summary=probe.summary()
    assert sglang_reuse_b_backend(summary,methods=('clear',))
    assert [(r['dispatch_id'],r['event'],r['owner_hmac_sha256']) for r in summary['dispatch_order']]==[
        (1,'native_c_entry','a'*64),(1,'native_c_return','a'*64),
        (2,'native_c_entry','b'*64),(2,'native_c_return','b'*64)]
    result=sglang_reuse_b_dispatch_correspondence(summary,'a'*64,'clear')
    assert result['original_c_dispatch_returned'] and result['thread_hook_scope_complete']
    assert result['gpu_completion_verified'] is result['dependency_source_verified'] is False
    assert 'EXAMPLE-private' not in repr(summary)


def test_order_limit_reports_prefix_without_claiming_complete_scope():
    owner=[]
    probe=sensor.sglang_reuse_b_dispatch_probe([owner],('clear',),identity=lambda value:'a'*64,record_order=True)
    with probe:
        for _ in range(18):owner.clear()
    result=probe.summary()
    assert len(result['dispatch_order'])==32 and result['dispatch_order_bound_reached']
    assert result['dispatches']['clear']['native_c_returns']==18
    assert sglang_reuse_b_backend(result,methods=('clear',))
    observed=sglang_reuse_b_dispatch_correspondence(result,'a'*64,'clear')
    assert observed['original_c_dispatch_returned'] and not observed['thread_hook_scope_complete']


def test_python_exception_exit_and_closed_probe_do_not_become_success_or_retain_receiver():
    class Backend:
        def stop(self):raise RuntimeError('EXAMPLE-native-error')
    owner=Backend();reference=weakref.ref(owner)
    error=None
    probe=sensor.sglang_reuse_b_dispatch_probe([owner],('stop',),identity=lambda value:'a'*64,record_order=True)
    try:
        with probe:owner.stop()
    except RuntimeError as caught:error=caught
    assert error is not None
    summary=probe.summary()
    assert sglang_reuse_b_backend(summary,methods=('stop',))
    observed=sglang_reuse_b_dispatch_correspondence(summary,'a'*64,'stop')
    assert observed['original_python_dispatch_exited'] and not observed['original_c_dispatch_returned']
    assert observed['trace_finalization_verified'] is False
    error.__traceback__=None
    del owner
    assert reference() is None
    assert 'EXAMPLE-native-error' not in repr(summary)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('existing_hook',[False,True])
def test_delegated_manual_stop_roundtrips_original_receiver_with_hook_conflict_explicit(version,existing_hook):
    candidate=base(version);observer=candidate.Observer({'session':'a'*32},'b'*64)
    events=[];observer.emit=lambda event,payload:events.append((event,payload))
    result=object()
    class Delegate:
        def manual_stop(self):return result
    owner=types.SimpleNamespace(torch_profiler=None,_profile_manager=Delegate(),profile_in_progress=True)
    observer.modules[MODULE]={}
    def native_stop(self):return self._profile_manager.manual_stop()
    wrapped=observer.wrap(MODULE,'SchedulerProfilerManager._stop_profile',native_stop)
    previous=sys.getprofile()
    def existing(frame,event,result):pass
    try:
        if existing_hook:sys.setprofile(existing)
        assert wrapped(owner) is result
        assert sys.getprofile() is (existing if existing_hook else previous)
    finally:sys.setprofile(previous)
    _,prepared,framing=fixture(version)
    _,summary=parse_recording(wire([*framing[:2],*events,framing[-1]]),prepared)
    call,=summary['calls']
    subject,=call['backend_subjects']
    assert subject['role']=='delegated_manager'
    summary['physical_process_binding_verified']=True  # EXAMPLE transport fixture only.
    sequence,=sglang_reuse_b_profiler_sequences([{'summary':summary,'sha256':'c'*64}])
    stop,=sequence['stop_followups'];observed,=stop['backend_receiver_dispatches']
    assert observed['owner_hmac_sha256']==subject['owner_hmac_sha256']
    assert observed['method']=='manual_stop' and observed['original_python_dispatch_exited'] is (not existing_hook)
    assert observed['original_c_dispatch_returned'] is observed['gpu_completion_verified'] is False
    if existing_hook:assert 'profiler_backend_hook_unavailable' in summary['gaps']
    assert summary['actual_collection_ended_verified'] is sequence['gpu_resource_release_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_torch_stop_and_export_keep_distinct_receivers_and_order(version):
    candidate=base(version);observer=candidate.Observer({'session':'a'*32},'b'*64)
    events=[];observer.emit=lambda e,p:events.append((e,p));observer.modules[MODULE]={}
    class Inner:
        def stop(self):return None
    class Torch:
        def __init__(self):self.profiler=Inner()
        def stop(self):self.profiler.stop()
        def export_chrome_trace(self,path):return None
    owner=types.SimpleNamespace(torch_profiler=Torch(),profile_in_progress=True)
    def native_stop(self):
        self.torch_profiler.stop()
        self.torch_profiler.export_chrome_trace('EXAMPLE-private-trace')
        self.torch_profiler=None
        self.profile_in_progress=False
    assert observer.wrap(MODULE,'SchedulerProfilerManager._stop_profile',native_stop)(owner) is None
    _,prepared,framing=fixture(version)
    _,summary=parse_recording(wire([*framing[:2],*events,framing[-1]]),prepared)
    call,=summary['calls']
    subjects={r['role']:r['owner_hmac_sha256'] for r in call['backend_subjects']}
    rows=call['backend_dispatch']['dispatch_order']
    assert [(r['method'],r['event'],r['owner_hmac_sha256']) for r in rows]==[
        ('stop','python_entry',subjects['torch_profiler']),('stop','python_entry',subjects['nested_profiler']),
        ('stop','python_exit',subjects['nested_profiler']),('stop','python_exit',subjects['torch_profiler']),
        ('export_chrome_trace','python_entry',subjects['torch_profiler']),
        ('export_chrome_trace','python_exit',subjects['torch_profiler'])]
    assert 'EXAMPLE-private-trace' not in repr(events)
    assert call['state_after']['torch_profiler_present'] is False and summary['actual_collection_ended_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('existing_hook',[False,True])
def test_graph_replay_order_joins_selected_graph_and_retains_gpu_unknown(tmp_path,monkeypatch,version,existing_hook):
    modules,events=native(tmp_path,monkeypatch,version)
    backend=modules[graph_sensor.BACKEND].FullCudaGraphBackend()
    shape=modules[graph_sensor.SHAPE].ShapeKey(1);batch=modules[graph_sensor.BATCH].ForwardBatch(1)
    output=object();backend.capture_one(shape,lambda:output)
    previous=sys.getprofile()
    def existing(frame,event,result):pass
    try:
        if existing_hook:sys.setprofile(existing)
        assert backend.can_run(batch,shape) and backend.replay(shape,batch) is output
        assert sys.getprofile() is (existing if existing_hook else previous)
    finally:sys.setprofile(previous)
    prepared=graph_session(version)[1];framing=framed(prepared,[])
    body=[(e,p) for e,p in events if e in {'SG_CUDA_GRAPH','SG_CUDA_GRAPH_LIFETIME'}]
    _,summary=parse_graph(graph_wire([*framing[:-1],*body,framing[-1]]),prepared)
    summary['physical_process_binding_verified']=True  # EXAMPLE transport fixture only.
    sequence,=sglang_reuse_b_graph_sequences([{'summary':summary,'sha256':'c'*64}])
    observed=sequence['selected_graph_replay_dispatch']
    assert observed['owner_hmac_sha256']==sequence['graph_object_hmac_sha256']
    assert observed['original_python_dispatch_entered'] is (not existing_hook)
    assert observed['original_python_dispatch_exited'] is (not existing_hook)
    assert observed['thread_hook_scope_complete'] is (not existing_hook)
    assert not observed['original_c_dispatch_returned']
    if existing_hook:
        assert 'graph_replay_dispatch_hook_unavailable' in summary['gaps']
        assert 'graph_original_replay_dispatch_unobserved' in summary['gaps']
    assert sequence['actual_gpu_replay_verified'] is sequence['buffer_lifetime_verified'] is False


def test_legacy_counts_remain_readable_without_inventing_receiver_order():
    owner=[]
    probe=sensor.sglang_reuse_b_dispatch_probe([owner],('clear',))
    with probe:owner.clear()
    summary=probe.summary()
    assert sglang_reuse_b_backend(summary,methods=('clear',)) and 'dispatch_order' not in summary
    result=sglang_reuse_b_dispatch_correspondence(summary,'a'*64,'clear')
    assert not result['dispatch_order_available'] and not result['original_c_dispatch_returned']


@pytest.mark.parametrize('change',['missing-pair','receiver','counts'])
def test_new_order_must_agree_with_its_aggregate_and_receiver_pair(change):
    owner=[];probe=sensor.sglang_reuse_b_dispatch_probe([owner],('clear',),identity=lambda v:'a'*64,record_order=True)
    with probe:owner.clear()
    summary=deepcopy(probe.summary())
    if change=='missing-pair':summary['dispatch_order'].pop(0)
    if change=='receiver':summary['dispatch_order'][1]['owner_hmac_sha256']='b'*64
    if change=='counts':summary['dispatches']['clear']['native_c_returns']=0
    assert not sglang_reuse_b_backend(summary,methods=('clear',))

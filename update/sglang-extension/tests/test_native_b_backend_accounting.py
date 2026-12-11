"""Existing real thread Probe accounting; no profiler/device API or engine."""
from copy import deepcopy
import hashlib,sys
import pytest
from guard_sglang.native_b import profiler,backend_records as records


def actual_probe(*,native=False,foreign=False,unfinished=False,ordered=False):
    namespace=profiler.sensor_namespace();previous=sys.getprofile();callback=lambda *a:None
    if native:
        owner=[1];methods=('pop',);kwargs={'owner_types':(list,),
            'identity':lambda value:hashlib.sha256(str(id(value)).encode()).hexdigest()}
    else:
        class Owner:
            def stop(self):return sentinel
        owner=Owner();methods=('stop',);kwargs={}
    sentinel=object();probe=namespace.sglang_reuse_b_dispatch_probe((owner,),methods,record_order=ordered,**kwargs)
    try:
        if foreign:sys.setprofile(callback)
        with probe:
            if native:
                assert owner.pop()==1
                with pytest.raises(IndexError):owner.pop()
            else:assert owner.stop() is sentinel
        if foreign:assert sys.getprofile() is callback
    finally:sys.setprofile(previous)
    return probe.summary(),methods


@pytest.mark.parametrize('native',[False,True])
@pytest.mark.parametrize('ordered',[False,True])
@pytest.mark.parametrize('foreign',[False,True])
def test_existing_probe_native_return_error_and_foreign_callback_are_accepted(native,ordered,foreign):
    value,methods=actual_probe(native=native,foreign=foreign,ordered=ordered)
    assert records.sglang_reuse_b_backend(value,methods=methods,owner_counts=native)
    assert value['profile_hook_installed'] is not foreign
    if native and not foreign:
        counts=value['dispatches']['pop'];assert counts['native_c_entries']==2
        assert counts['native_c_returns']==1 and counts['native_c_errors']==1
    assert not value['gpu_completion_verified'] and not value['trace_finalization_verified']
    assert not value['device_allocator_release_verified']


@pytest.mark.parametrize('native',[False,True])
@pytest.mark.parametrize('damage',['unfinished','without-hook','owner-over','owner-bound'])
def test_impossible_aggregate_wire_is_rejected_even_without_detail_order(native,damage):
    value,methods=actual_probe(native=native)
    if damage=='unfinished':value['unfinished_native_entries' if native else 'unfinished_python_entries']=1
    elif damage=='without-hook':value['profile_hook_installed']=False
    else:
        if not native:
            # Owner fields are supported only by the native-owner protocol.
            value['per_owner_dispatches']={};value['owner_observation_bound_reached']=False
        if damage=='owner-over':
            owner=deepcopy(value['dispatches']);owner[methods[0]]['python_entries']+=1
            owner[methods[0]]['python_exits']+=1
            value['per_owner_dispatches']={'a'*64:owner}
        else:value['owner_observation_bound_reached']=True
    assert not records.sglang_reuse_b_backend(value,methods=methods,owner_counts=native or damage.startswith('owner-'))


def test_legacy_absence_and_genuine_unfinished_counts_stay_distinct():
    assert records.sglang_reuse_b_backend(None)
    value,methods=actual_probe()
    value['dispatches']['stop']['python_entries']+=1;value['unfinished_python_entries']=1
    assert records.sglang_reuse_b_backend(value,methods=methods)
    assert not value['gpu_completion_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('family',['profiler','graph'])
def test_actual_recording_consumer_rejects_counter_damage_before_evidence(family,version,tmp_path,monkeypatch):
    if family=='profiler':
        from test_native_b_profiler import produce,wire
        from guard_sglang.native_b import profiler_recording as parser
        receipt,frames,_=produce(tmp_path,monkeypatch,version)
        dispatch=next(p['backend_dispatch'] for e,p in frames if e=='SG_PROFILER' and p.get('backend_dispatch')
            and p['phase']=='RETURN')
        assert sum(n for c in dispatch['dispatches'].values() for n in c.values())>0
        dispatch['profile_hook_installed']=False
    else:
        from test_native_b_graph import produce,wire
        from guard_sglang.native_b import graph_recording as parser
        receipt,frames=produce(tmp_path,monkeypatch,version)
        dispatch=next(p['native_dispatch'] for e,p in frames if e=='SG_CUDA_GRAPH' and p.get('native_dispatch'))
        dispatch['unfinished_native_entries']+=1
    with pytest.raises(ValueError):parser.parse_recording(wire(frames),receipt)

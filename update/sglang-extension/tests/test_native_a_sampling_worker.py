"""Actual CPython CALL arguments with inert owned functions, not a CPU engine.

Fixed SGLang sources are compiled/compared only, never executed/imported. Torch
below is a unit module with an inert callback, never an installed engine stub.
"""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest,_context
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import (
    sampling_source_release,prepare_sampling_site,_tensor_sites,SglangReuseASamplingSite,
    SglangReuseASamplingCallMonitor,SglangReuseASamplingRowBinding)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import review_sampling_host_calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('point',['SamplingBatchInfo.from_schedule_batch','BatchedMinNewTokensPenalizer._prepare'])
def test_fixed_source_and_loaded_code_callsite_abi_without_importing_or_executing_sglang(version,point,tmp_path):
    release=sampling_source_release(version);pin=release['points'][point]
    repo=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
    # On Linux the test source root is a mounted worktree; shared bare repo is
    # a Windows Git repository, so read the immutable snapshot supplied below.
    source_root=Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])
    raw=(source_root/version/pin['path']).read_bytes()
    assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['bytes']
    path=tmp_path/Path(pin['path']).name;path.write_bytes(raw)
    module=compile(raw,str(path),'exec',dont_inherit=True,optimize=0);found=[]
    def visit(code):
        if code.co_qualname==point:found.append(code)
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    visit(module);assert len(found)==1
    function=types.FunctionType(found[0],{'__name__':pin['module']})
    result=prepare_sampling_site(function,version=version,point=point,source_path=path,code_digest=code_digest)
    fields=set(dict(result.offsets).values())
    assert fields==({'temperature','top_p','top_k','min_p'} if point.startswith('SamplingBatch') else {'min_new_tokens'})
    assert result.code is function.__code__
    # A source-byte change and a loaded-code mismatch cannot qualify this ABI.
    path.write_bytes(raw+b'\n')
    with pytest.raises(ValueError,match='SOURCE_BYTES_UNMATCHED'):
        prepare_sampling_site(function,version=version,point=point,source_path=path,code_digest=code_digest)
    assert not any(name=='torch' or name=='sglang' for name in sys.modules)


def inert_site(tmp_path,monkeypatch,*,keyword=False):
    argument='data=[r.sampling_params.temperature for r in reqs]' if keyword else '[r.sampling_params.temperature for r in reqs]'
    raw=('class SamplingBatchInfo:\n @classmethod\n def from_schedule_batch(cls,reqs):\n'
        '  selected=torch.tensor('+argument+')\n'
        '  unowned=torch.tensor(data=[r.private_token for r in reqs])\n'
        '  return selected,unowned\n').encode()
    path=tmp_path/'owned_unit_source.py';path.write_bytes(raw)
    torch=types.ModuleType('torch')
    def tensor(data):return data
    torch.tensor=dict if keyword else tensor;monkeypatch.setitem(sys.modules,'torch',torch)
    namespace={'__name__':'owned_unit_sampling','torch':torch}
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),namespace)
    cls=namespace['SamplingBatchInfo'];original=vars(cls)['from_schedule_batch'].__func__
    site=SglangReuseASamplingSite('0.5.23','SamplingBatchInfo.from_schedule_batch','owned_unit_sampling',
        sha256_hex(raw),code_digest(original.__code__),_tensor_sites(raw,'SamplingBatchInfo.from_schedule_batch',original.__code__),original.__code__)
    return cls,site,torch


@pytest.mark.parametrize('keyword',[False,True])
def test_actual_cpython_call_argument_observation_selects_only_owned_sampling_row_and_never_reads_other_calls(keyword,tmp_path,monkeypatch):
    cls,site,torch=inert_site(tmp_path,monkeypatch,keyword=keyword);events=[];context=_context()
    class Private:
        def __repr__(self):pytest.fail('observed token contents')
        def __str__(self):pytest.fail('observed token contents')
    reqs=[types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.25),private_token=Private()),
          types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=Private()),private_token=Private())]
    binding=SglangReuseASamplingRowBinding('1'*64,'2'*64,'3'*64,'4'*64,sha256_hex(canonical_json(context)),0)
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda site,frame:(binding,),context_provider=lambda:context,
        emit=lambda e,p:events.append((e,p)))
    try:
        result=cls.from_schedule_batch(reqs)
        assert (result[0]['data'] if keyword else result[0])[0]==0.25
        assert len(events)==(2 if keyword else 1)
        event=events[0][1]
        assert event['scalar_argument_observed'] is True and event['scalar']==0.25
        assert event['native_return_observed'] is event['device_values_verified'] is event['device_completion_verified'] is False
        assert event['producer_authenticated'] is event['whole_scope_complete'] is False
        if keyword:
            assert events[1][1]['phase']=='C_RETURN' and events[1][1]['native_return_observed'] is True
            assert events[1][1]['device_values_verified'] is events[1][1]['device_completion_verified'] is False
            assert events[1][1]['operation_sha256']==event['operation_sha256']
            review=review_sampling_host_calls([p for e,p in events],(site,))
            assert review['pairs'][0]['scalar_argument_stable'] is True
            assert review['incomplete_call_count']==0 and review['device_completion_verified'] is False
            wrong={**events[1][1],'thread_id':events[1][1]['thread_id']+1}
            with pytest.raises(ValueError,match='RETURN_UNBOUND'):
                review_sampling_host_calls([event,wrong],(site,))
        assert sys.monitoring.get_events(3)==0
        assert sys.monitoring.get_local_events(3,site.code)==sys.monitoring.events.CALL
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0
    prior=len(events);monitor.close();cls.from_schedule_batch(reqs);assert len(events)==prior


def test_occupied_slot_bad_context_and_missing_row_do_not_replace_other_tool_or_infer_a_value(tmp_path,monkeypatch):
    cls,site,torch=inert_site(tmp_path,monkeypatch);context=_context();events=[]
    sys.monitoring.use_tool_id(3,'owned-test-existing-tool')
    try:
        with pytest.raises(ValueError,match='SLOT_OCCUPIED'):
            SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
                binding_provider=lambda *a:(),context_provider=lambda:context,emit=lambda *a:None)
        assert sys.monitoring.get_tool(3)=='owned-test-existing-tool'
    finally:sys.monitoring.free_tool_id(3)
    bad=SglangReuseASamplingRowBinding('1'*64,'2'*64,'3'*64,'4'*64,'0'*64,0)
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *a:(bad,),context_provider=lambda:context,emit=lambda *a:events.append(a))
    try:cls.from_schedule_batch([types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.5),private_token=None)])
    finally:monitor.close()
    assert events==[]


def test_bootstrap_is_explicit_stdlib_target_closure_and_needs_no_guard_or_engine(tmp_path):
    from copy import deepcopy
    import json
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from test_native_a_exact_asgi import fixture
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    scope=deepcopy(fixture('0.5.23')[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    recipe=evidence_contract('sglang_owned_sampling_worker_bootstrap',prepared,tool_id=3)
    for name,raw in recipe['assets'].items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    code='import sys;sys.path.insert(0,sys.argv[1]);from owned_a.sglang_reuse_a_sampling_worker import sampling_source_release;from owned_a.sglang_reuse_a_sampling_session import SglangReuseASamplingSession;from owned_a.sglang_reuse_a_sampling_loader import configure_sampling_loader;assert sampling_source_release("0.5.23");assert not any(n=="guard" or n.startswith(("guard.","torch.","sglang.")) for n in sys.modules)'
    subprocess.run([sys.executable,'-I','-c',code,str(tmp_path)],check=True,capture_output=True)
    assert recipe['installed'] is recipe['producer_authenticated'] is recipe['device_execution_verified'] is False


def test_simultaneous_same_case_calls_keep_independent_native_thread_and_operation_pairs(tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    cls,site,torch=inert_site(tmp_path,monkeypatch,keyword=True);context=_context();events=[]
    binding=SglangReuseASamplingRowBinding('1'*64,'2'*64,'3'*64,'4'*64,sha256_hex(canonical_json(context)),0)
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *a:(binding,),context_provider=lambda:context,emit=lambda e,p:events.append(p))
    barrier=threading.Barrier(2)
    def run():
        barrier.wait(timeout=5)
        return cls.from_schedule_batch([types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.5),private_token=None)])
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(run) for _ in range(2)]
            for future in futures:future.result(timeout=10)
    finally:monitor.close()
    review=review_sampling_host_calls(events,(site,))
    assert len(review['pairs'])==2 and review['incomplete_call_count']==0
    assert len({pair['call']['thread_id'] for pair in review['pairs']})==2
    assert len({pair['call']['operation_sha256'] for pair in review['pairs']})==2


@pytest.mark.parametrize('value,category',[(True,'bool'),(float('nan'),'nan'),(float('inf'),'positive_infinity'),
    (float('-inf'),'negative_infinity')])
def test_v2_preserves_invalid_numeric_category_without_raw_nonfinite_export(value,category,tmp_path,monkeypatch):
    cls,site,torch=inert_site(tmp_path,monkeypatch,keyword=True);context=_context();events=[]
    binding=SglangReuseASamplingRowBinding('1'*64,'2'*64,'3'*64,'4'*64,sha256_hex(canonical_json(context)),0)
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *a:(binding,),context_provider=lambda:context,emit=lambda e,p:events.append(p))
    try:cls.from_schedule_batch([types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=value),private_token=None)])
    finally:monitor.close()
    assert len(events)==2 and all(e['schema']=='guard-sglang-sampling-host-call/2' for e in events)
    assert all(e['argument_shape_observed'] and e['scalar_category']==category and e['scalar'] is None for e in events)
    review=review_sampling_host_calls(events,(site,))
    assert review['pairs'][0]['scalar_argument_stable'] is False
    assert b'NaN' not in canonical_json(review) and b'Infinity' not in canonical_json(review)


def test_earlier_v1_source_events_keep_their_original_limited_contract(tmp_path,monkeypatch):
    cls,site,torch=inert_site(tmp_path,monkeypatch,keyword=True);context=_context();events=[]
    binding=SglangReuseASamplingRowBinding('1'*64,'2'*64,'3'*64,'4'*64,sha256_hex(canonical_json(context)),0)
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *a:(binding,),context_provider=lambda:context,emit=lambda e,p:events.append(p))
    try:cls.from_schedule_batch([types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.5),private_token=None)])
    finally:monitor.close()
    archive=[]
    for event in events:
        old={k:v for k,v in event.items() if k not in {'argument_shape_observed','scalar_category'}}
        old['schema']='guard-sglang-sampling-host-call/1';archive.append(old)
    review=review_sampling_host_calls(archive,(site,))
    assert len(review['pairs'])==1 and review['pairs'][0]['scalar_argument_stable'] is True
    assert review['producer_authenticated'] is review['whole_scope_complete'] is False

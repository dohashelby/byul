"""Synthetic native API lineage only; never engine/GPU/allocator-return proof."""
import json

import pytest

from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters.sglang_scheduler_flow_recording import Parser
from guard.adapters.sglang_scheduler_flow_analysis import _request_free_range_candidates
from tests.test_sglang_combined_bootstrap import fixture,loaded
from tests.test_sglang_scheduler_flow import IO,IO_SOURCE,BATCH_SOURCE,SCHED_SOURCE,RUNNER_SOURCE,WORKER_SOURCE
from tests.test_sglang_reuse_a_allocator_copy import PROCESSOR


PREFIX = b'''class BasePrefixCache:
    def free_kv_row(self,kv,ranges):
        self.calls+=1
        if self.error is not None: raise self.error
        self.token_to_kv_pool_allocator.free_group.append(object())
        return self.result
'''
RADIX = b'''from sglang.srt.mem_cache.base_prefix_cache import BasePrefixCache
class RadixCache(BasePrefixCache):
    def __init__(self,allocator):
        self.token_to_kv_pool_allocator=allocator
        self.calls=0;self.error=None;self.result=object();self.target=self
'''
CACHE = b'''def release_kv_cache(req,tree_cache,*,checkpoint):
    tree_cache.target.free_kv_row(tree_cache.kv_argument,tree_cache.ranges)
    req.kv.req_pool_idx=None;req.kv.kv_allocated_len=0
    return req
'''


def setup(monkeypatch,tmp_path,version):
    boot,_,_,_,bases,writers,_=fixture(monkeypatch,version,include_request_flow=True,include_scheduler_flow=True)
    boot.install()
    sources={IO:IO_SOURCE,sensor.BATCH:BATCH_SOURCE,sensor.SCHED:SCHED_SOURCE,
        sensor.RUNNER:RUNNER_SOURCE,sensor.WORKER:WORKER_SOURCE,
        sensor.ALLOC_BASE:b'class BaseTokenToKVPoolAllocator: pass\n',
        sensor.ALLOC_TOKEN:b'class TokenToKVPoolAllocator: pass\n',
        sensor.PREFIX_CACHE:PREFIX,sensor.RADIX_CACHE:RADIX,sensor.CACHE:CACHE,sensor.PROCESSOR:PROCESSOR}
    modules={name:loaded(monkeypatch,boot,tmp_path,name,raw,bases) for name,raw in sources.items()}
    allocator=modules[sensor.ALLOC_TOKEN].TokenToKVPoolAllocator()
    allocator.page_size=1;allocator.need_sort=False;allocator.free_group=[];allocator.num_staged_pages=0
    req=modules[sensor.BATCH].Req('EXAMPLE-private-request',7)
    cache=modules[sensor.RADIX_CACHE].RadixCache(allocator)
    cache.kv_argument=req.kv;cache.ranges=[(3,7),(7,9)]
    modules[sensor.PROCESSOR].release_kv_cache=modules[sensor.CACHE].release_kv_cache
    sc=modules[sensor.SCHED].Scheduler([],[req])
    proc=modules[sensor.PROCESSOR].SchedulerBatchResultProcessor(sc.abort_request,allocator,cache)
    return modules,bases,writers,req,cache,proc


def parse(writers):
    # JSON roundtrip mirrors independent wire rows; CALL/RETURN dictionaries
    # must not accidentally share mutable objects in a negative unit test.
    rows=json.loads(json.dumps([p for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW']))
    ready=set().union(*sensor.REQUIRED.values())|{sensor.ALLOC_BASE,sensor.ALLOC_TOKEN}
    parser=Parser(ready)
    for seq,row in enumerate(rows):parser.consume(row,100+seq,seq,set())
    pairs,gaps=parser.finish();assert not gaps
    return rows,pairs


def projected(pairs):
    result={}
    for pair in pairs:
        if not pair['requests']:continue
        result[pair['operation']]={**pair,'process_context':{'pid':1},
            'state_before':pair['requests_before'][0],'state_after':pair['requests'][0],
            'native_request_hmac_sha256':pair['requests'][0]['native_request_hmac_sha256']}
    return result


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_request_kv_range_call_and_queued_allocator_metadata_are_separate_from_device(monkeypatch,tmp_path,version):
    modules,_,writers,req,cache,proc=setup(monkeypatch,tmp_path,version)
    result=object()
    assert proc.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]),result) is result
    _,pairs=parse(writers);calls=projected(pairs)
    release,=[p for p in calls.values() if p['point']=='common.release_kv_cache']
    free,=[p for p in calls.values() if p['point']==sensor.KV_FREE_POINT]
    assert free['parent_operation']==release['operation'] and free['parent_encloses_call']
    assert free['request_free_ranges']['kv_object_hmac_sha256']==release['state_before']['kv_object_hmac_sha256']
    candidate,=_request_free_range_candidates(release,calls)
    assert (candidate['range_count'],candidate['range_span_tokens_sum'])==(2,6)
    assert candidate['native_free_method_return_observed'] is True
    assert candidate['same_allocator_object_as_release'] is True
    assert candidate['device_completion_verified'] is candidate['allocator_return_verified'] is False
    assert candidate['request_exclusive_resource_return_verified'] is False
    before,after=free['allocator_observation_before'],free['allocator_observation']
    assert (before['queued_fragment_count'],after['queued_fragment_count'])==(0,1)
    assert before['free_group_open'] is after['free_group_open'] is True
    assert cache.calls==1 and req.kv.req_pool_idx is None
    assert not any(p['point']==sensor.KV_FREE_POINT for slot in ('lif12','req12')
        for e,p in writers[slot].events if e=='SG_SCHEDULER_FLOW')
    assert 'EXAMPLE-private-request' not in json.dumps(pairs)


@pytest.mark.parametrize('fault',['other-kv','other-cache','source-unverified','custom-ranges'])
def test_unsupported_or_unbound_row_never_gets_this_request_ownership(monkeypatch,tmp_path,fault):
    modules,bases,writers,req,cache,proc=setup(monkeypatch,tmp_path,'0.5.23')
    if fault=='other-kv':cache.kv_argument=modules[sensor.BATCH].Req('EXAMPLE-another',9).kv
    if fault=='other-cache':cache.target=modules[sensor.RADIX_CACHE].RadixCache(cache.token_to_kv_pool_allocator)
    if fault=='source-unverified':
        for base in bases:base._OBSERVER.modules.pop(sensor.RADIX_CACHE,None)
    if fault=='custom-ranges':
        class Custom(list):
            def __len__(self):pytest.fail('observer called custom range accessor')
            def __iter__(self):pytest.fail('observer iterated custom ranges')
        cache.ranges=Custom()
    assert modules[sensor.CACHE].release_kv_cache(req,cache,checkpoint=False) is req
    assert cache.target.calls==1
    assert not any(p['point']==sensor.KV_FREE_POINT for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW')


def test_outside_release_and_original_exception_remain_native_behaviour(monkeypatch,tmp_path):
    modules,_,writers,req,cache,_=setup(monkeypatch,tmp_path,'0.5.23')
    assert cache.free_kv_row(req.kv,cache.ranges) is cache.result
    assert not any(p['point']==sensor.KV_FREE_POINT for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW')
    marker=RuntimeError('EXAMPLE-private-error');cache.error=marker
    with pytest.raises(RuntimeError) as raised:modules[sensor.CACHE].release_kv_cache(req,cache,checkpoint=False)
    assert raised.value is marker
    events=[p for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW' and p['point']==sensor.KV_FREE_POINT]
    assert [p['phase'] for p in events]==['CALL','RAISE']
    assert all(p['gpu_completion_verified'] is False for p in events)
    assert 'EXAMPLE-private-error' not in json.dumps(events)
    parser=Parser(set().union(*sensor.REQUIRED.values())|{sensor.ALLOC_BASE,sensor.ALLOC_TOKEN})
    for seq,(event,payload) in enumerate(writers['lif10'].events):
        if event=='SG_SCHEDULER_FLOW':parser.consume(payload,100+seq,seq,set())
    pairs,gaps=parser.finish();calls=projected(pairs)
    release,=[p for p in calls.values() if p['point']=='common.release_kv_cache']
    assert 'scheduler_flow_call_raised' in gaps
    assert _request_free_range_candidates(release,calls)==[]


@pytest.mark.parametrize('fault',['parent','kv-hash','promote','changed-range'])
def test_parser_rejects_cross_parent_row_substitution_and_completion_promotion(monkeypatch,tmp_path,fault):
    modules,_,writers,req,cache,_=setup(monkeypatch,tmp_path,'0.5.23')
    modules[sensor.CACHE].release_kv_cache(req,cache,checkpoint=False)
    rows,_=parse(writers)
    selected=[p for p in rows if p['point']==sensor.KV_FREE_POINT]
    if fault=='parent':
        for p in selected:p['parent_operation']=None
    if fault=='kv-hash':selected[0]['request_free_ranges']['kv_object_hmac_sha256']='f'*64
    if fault=='promote':selected[0]['request_free_ranges']['allocator_return_verified']=True
    if fault=='changed-range':selected[-1]['request_free_ranges']['ranges_hmac_sha256']='f'*64
    parser=Parser(set().union(*sensor.REQUIRED.values())|{sensor.ALLOC_BASE,sensor.ALLOC_TOKEN})
    with pytest.raises(ValueError,match='SGLANG_'):
        for seq,row in enumerate(rows):parser.consume(row,100+seq,seq,set())

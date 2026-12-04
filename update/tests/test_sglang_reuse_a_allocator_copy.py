"""Synthetic API regression only; no engine, GPU or installed-source evidence."""
import array
from copy import deepcopy
import time
import types

import pytest

from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters.sglang_scheduler_flow_recording import Parser
from guard.adapters.sglang_scheduler_flow_analysis import _allocator_boundary_candidates
from guard.adapters.sglang_scheduler_flow_analysis import _disconnect_boundary_timing
from guard.adapters.sglang_scheduler_flow_sources import release
from tests.test_sglang_combined_bootstrap import fixture, loaded
from tests.test_sglang_scheduler_flow import (IO, IO_SOURCE, BATCH_SOURCE, SCHED_SOURCE,
    RUNNER_SOURCE, WORKER_SOURCE)
from tests.test_sglang_reuse_a_deadline_boundaries import sample

HOST = b'''import threading
class HostCopyDone:
    def __init__(self): self._done=threading.Event();self.error=None;self.calls=0
    def query(self): self.calls+=1;return self._done.is_set()
    def record(self): raise AssertionError('observer added record')
    def synchronize(self): raise AssertionError('observer added synchronization')
'''
CACHE = b'''class TreeCache:
    def __init__(self, allocator): self.token_to_kv_pool_allocator=allocator
def release_kv_cache(req, tree_cache, *, checkpoint):
    tree_cache.token_to_kv_pool_allocator.free_group.append(object())
    req.kv.req_pool_idx=None;req.kv.kv_allocated_len=0
    return req
'''
PROCESSOR = b'''from dataclasses import dataclass
@dataclass(slots=True,frozen=True)
class SchedulerBatchResultProcessor:
    abort_request: object
    token_to_kv_pool_allocator: object
    tree_cache: object
    def process_batch_result_prefill(self,batch,result): return self.process_batch_result_decode(batch,result)
    def process_batch_result_decode(self,batch,result):
        for req in batch.reqs:
            release_kv_cache(req,self.tree_cache,checkpoint=False)
        allocator=self.token_to_kv_pool_allocator
        allocator.free_group=None
        allocator.num_staged_pages+=4
        return result
'''


def setup(monkeypatch, tmp_path, version, kind='token', *, metadata_property=False):
    module, _, _, _, bases, writers, _ = fixture(monkeypatch, version,
        include_request_flow=True, include_scheduler_flow=True)
    module.install()
    sources = {IO:IO_SOURCE, sensor.BATCH:BATCH_SOURCE, sensor.SCHED:SCHED_SOURCE,
        sensor.CACHE:CACHE, sensor.PROCESSOR:PROCESSOR, sensor.RUNNER:RUNNER_SOURCE,
        sensor.WORKER:WORKER_SOURCE, sensor.RESULTS:b'class GenerationBatchResult: pass\n',
        sensor.ALLOC_BASE:b'class BaseTokenToKVPoolAllocator: pass\n',
        sensor.ALLOC_TOKEN:b'class TokenToKVPoolAllocator: pass\n',
        sensor.ALLOC_PAGED:b'class PagedTokenToKVPoolAllocator: pass\n'}
    if version == '0.5.23': sources[sensor.HOST_COPY] = HOST
    modules = {name:loaded(monkeypatch,module,tmp_path,name,raw,bases) for name,raw in sources.items()}
    class Tensor(array.array):
        numel = array.array.__len__
        def __iter__(self): pytest.fail('observer read tensor values')
        def __len__(self): pytest.fail('observer used tensor len')
        def __bool__(self): pytest.fail('observer tested tensor truth')
    if metadata_property:
        Tensor.numel = property(lambda self: pytest.fail('custom tensor getter called'))
    torch = types.ModuleType('torch'); torch.Tensor = Tensor
    monkeypatch.setitem(sensor.sys.modules,'torch',torch)
    selected = sensor.ALLOC_TOKEN if kind == 'token' else sensor.ALLOC_PAGED
    cls = getattr(modules[selected], sensor.ALLOCATOR_CLASSES[selected][0])
    allocator = cls()
    allocator.page_size = 1 if kind == 'token' else 4
    allocator.need_sort = kind == 'paged'
    allocator.free_group = []
    allocator.free_page_ids_group = []
    allocator.free_pages = Tensor('q',[0,0,0])
    allocator.release_pages = Tensor('q',[])
    allocator.num_staged_pages = 0
    req = modules[sensor.BATCH].Req('EXAMPLE-private',7)
    sc = modules[sensor.SCHED].Scheduler([],[req])
    proc = modules[sensor.PROCESSOR]
    proc.release_kv_cache = modules[sensor.CACHE].release_kv_cache
    processor = proc.SchedulerBatchResultProcessor(sc.abort_request, allocator,
        modules[sensor.CACHE].TreeCache(allocator))
    result = modules[sensor.RESULTS].GenerationBatchResult()
    result.copy_done = None
    modules[sensor.SCHED].GenerationBatchResult = modules[sensor.RESULTS].GenerationBatchResult
    return modules, bases, writers, allocator, req, processor, result


def parsed(writers, version):
    ready = set().union(*sensor.REQUIRED.values()) | {sensor.RESULTS, sensor.ALLOC_BASE,
        sensor.ALLOC_TOKEN,sensor.ALLOC_PAGED}
    if version == '0.5.23': ready.add(sensor.HOST_COPY)
    parser = Parser(ready)
    # CALL must precede the one query emitted at enclosing RETURN.
    start = time.monotonic_ns()-1_000_000_000
    for seq,(event,payload) in enumerate(writers['lif10'].events):
        if event == 'SG_SCHEDULER_FLOW':
            stamp = time.monotonic_ns()+seq if 'native_completion' in payload else start+seq
            parser.consume(payload,stamp,seq,set())
    pairs,gaps = parser.finish()
    assert not gaps
    return pairs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['token','paged'])
def test_release_queue_and_enclosing_allocator_counts_stay_candidates(monkeypatch,tmp_path,version,kind):
    modules,_,writers,allocator,req,processor,result = setup(monkeypatch,tmp_path,version,kind)
    assert processor.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]),result) is result
    pairs = parsed(writers,version)
    cache, = [p for p in pairs if p['source_module']==sensor.CACHE]
    processed, = [p for p in pairs if p['source_module']==sensor.PROCESSOR]
    before,after = cache['allocator_observation_before'],cache['allocator_observation']
    assert (before['queued_fragment_count'],after['queued_fragment_count']) == (0,1)
    assert before['free_page_id_count'] == after['free_page_id_count'] == 3
    candidate = _allocator_boundary_candidates(cache,processed)
    assert candidate['request_release_delta']['queued_fragment_count'] == 1
    assert candidate['enclosing_result_batch_delta']['staged_page_id_count'] == (4 if kind=='paged' else None)
    assert candidate['counter_scope'] == 'shared_allocator_batch'
    assert candidate['concurrent_allocator_activity_excluded'] is False
    assert candidate['allocator_return_verified'] is candidate['device_completion_verified'] is False
    assert candidate['request_exclusive_resource_return_verified'] is False
    wrong = deepcopy(processed);wrong['allocator_observation']['allocator_hmac_sha256']='e'*64
    assert _allocator_boundary_candidates(cache,wrong) is None
    assert allocator.free_group is None and req.kv.req_pool_idx is None
    assert not any('allocator_observation' in p for slot in ('lif12','req12')
        for e,p in writers[slot].events if e=='SG_SCHEDULER_FLOW')


@pytest.mark.parametrize('mode',['pending','success','error'])
def test_host_done_query_records_error_without_wait_or_error_text(monkeypatch,tmp_path,mode):
    modules,_,writers,_,req,processor,result = setup(monkeypatch,tmp_path,'0.5.23')
    event = modules[sensor.HOST_COPY].HostCopyDone();result.copy_done=event
    if mode != 'pending': event._done.set()
    if mode == 'error': event.error=RuntimeError('EXAMPLE-private-error')
    assert processor.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]),result) is result
    pair, = [p for p in parsed(writers,'0.5.23') if 'native_completion' in p]
    observed = pair['native_completion']
    assert observed['kind']=='existing_host_copy_done_query' and observed['status']=='observed'
    assert observed['query_result'] is (mode!='pending')
    assert observed['host_copy_error_present'] is (mode=='error')
    assert observed['copy_source_verified'] is True and event.calls == 1
    assert observed['initialized_handle_observed'] is observed['added_synchronization'] is False
    assert 'EXAMPLE-private-error' not in repr(writers['lif10'].events)
    assert pair['gpu_completion_verified'] is observed['allocator_return_verified'] is False


def test_custom_tensor_metadata_descriptor_is_not_called(monkeypatch,tmp_path):
    modules,_,writers,_,req,processor,result=setup(monkeypatch,tmp_path,'0.5.23',metadata_property=True)
    processor.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]),result)
    pair, = [p for p in parsed(writers,'0.5.23') if p['source_module']==sensor.CACHE]
    assert pair['allocator_observation']['free_page_id_count'] is None


def test_unverified_allocator_source_does_not_emit_snapshot(monkeypatch,tmp_path):
    modules,bases,writers,_,req,processor,result=setup(monkeypatch,tmp_path,'0.5.23')
    for base in bases: base._OBSERVER.modules.pop(sensor.ALLOC_BASE,None)
    processor.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]),result)
    assert all('allocator_observation' not in p for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_copy_allocator_source_inventory_is_version_specific(version):
    sources = release(version)['sources']
    assert all(m.replace('.','/')+'.py' in sources for m in (sensor.RESULTS,sensor.ALLOC_BASE,
        sensor.ALLOC_TOKEN,sensor.ALLOC_PAGED))
    assert (sensor.HOST_COPY.replace('.','/')+'.py' in sources) is (version=='0.5.23')


@pytest.mark.parametrize('error',[False,True])
def test_failed_host_copy_never_becomes_success_boundary(error):
    args = sample();_,_,rows,chains=args
    chains[0]['batch_result_operation']=12
    rows.append(dict(point='SchedulerBatchResultProcessor.process_batch_result_decode',operation=12,
        process_context=chains[0]['process_context'],finished_ns=48_000_000,
        native_completion=dict(kind='existing_host_copy_done_query',status='observed',query_result=True,
            initialized_handle_observed=False,host_copy_error_present=error,query_finished_ns=47_000_000)))
    result = _disconnect_boundary_timing(*args)
    kinds = {r['kind'] for r in result['boundaries']}
    assert ('host_copy_done_query_true_without_recorded_error' in kinds) is (not error)
    assert 'native_copy_event_query_true' not in kinds
    assert result['device_completion_verified'] is result['allocator_return_verified'] is False


def test_allocator_metadata_cannot_claim_source_ready_or_resource_return():
    from tests.test_sglang_scheduler_flow import scheduler_events
    events = scheduler_events(disconnect=True)
    payload = next(p for _,p in events if p['source_module']==sensor.PROCESSOR)
    observation = dict(schema='guard-sglang-allocator-boundary/1',allocator_kind='token',
        allocator_hmac_sha256='a'*64,page_size=1,need_sort=False,free_group_open=True,
        queued_fragment_count=0,queued_page_id_fragment_count=None,free_page_id_count=3,
        release_page_id_count=0,staged_page_id_count=None,source_modules_verified=True,
        tensor_values_observed=False,allocator_return_verified=False)
    payload['allocator_observation']=observation
    parser = Parser(set().union(*sensor.REQUIRED.values()))
    # The base call still records an explicit source gap if the allocator files
    # were not verified. A payload flag alone cannot qualify the pair.
    for seq,(_,row) in enumerate(events): parser.consume(row,seq+1,seq,set())
    pairs,gaps=parser.finish()
    assert 'scheduler_flow_source_unverified' in gaps
    assert any(p['source_pair_verified'] is False for p in pairs if p['source_module']==sensor.PROCESSOR)
    observation['allocator_return_verified']=True
    with pytest.raises(ValueError,match='SGLANG_ALLOCATOR_BOUNDARY_INVALID'):
        Parser(set()).consume(payload,1000,1,set())

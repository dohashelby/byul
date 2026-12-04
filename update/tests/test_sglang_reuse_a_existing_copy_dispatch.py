"""Normal owned CPU calls only; shared dispatch observation is not GPU evidence."""
import ast
import hashlib
import os
from pathlib import Path
import re
import sys
import threading
import time
import types

import pytest

from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters import sglang_profiler_recording as shared_recording
from guard.adapters.sglang_scheduler_flow_recording import Parser
from guard.adapters.sglang_scheduler_flow_analysis import passive_resource_boundaries
from tests.test_sglang_combined_bootstrap import fixture, loaded
from tests.test_sglang_scheduler_flow import IO, IO_SOURCE, BATCH_SOURCE, SCHED_SOURCE
from tests.test_sglang_reuse_a_allocator_copy import CACHE

SHARED = {
    'sglang_profiler_sensor.py': '3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5',
    'sglang_profiler_recording.py': '5889af03e4d42589bec3386f6d2698fa0c31159b88d030c7b76e197f7970b5a5',
}


def shared_helpers(monkeypatch):
    # The old A snapshot predates these immutable B helpers. Read exact current
    # main bytes, compile only their reviewed functions, never edit B files.
    root = Path(os.environ['BYUL_A_SHARED_DISPATCH_ROOT'])
    ns = dict(sys=sys, threading=threading, types=types, re=re)
    selected = {'sglang_reuse_b_dispatch_probe', '_hash', '_integer',
                'sglang_reuse_b_backend', 'sglang_reuse_b_dispatch_order'}
    for filename, expected in SHARED.items():
        raw = (root / filename).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
        tree = ast.parse(raw)
        tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in selected]
        exec(compile(tree, str(root / filename), 'exec', dont_inherit=True, optimize=0), ns)
    monkeypatch.setattr(shared_recording, 'sglang_reuse_b_backend', ns['sglang_reuse_b_backend'], raising=False)
    return ns['sglang_reuse_b_dispatch_probe']


PROCESSOR = b'''from dataclasses import dataclass
@dataclass(slots=True,frozen=True)
class SchedulerBatchResultProcessor:
    abort_request: object
    token_to_kv_pool_allocator: object
    tree_cache: object
    def process_batch_result_prefill(self,batch,result): return result
    def process_batch_result_decode(self,batch,result):
        if result.use_copy: result.copy_done.synchronize()
        return result
'''


@pytest.mark.parametrize('version,event_kind', [('0.5.22','cuda'),('0.5.23','cuda'),('0.5.23','host')])
@pytest.mark.parametrize('use_copy', [False, True])
@pytest.mark.parametrize('profile_in_use', [False, True])
def test_exact_existing_owner_dispatch_without_extra_sync_or_profile_replacement(
        tmp_path, monkeypatch, version, event_kind, use_copy, profile_in_use):
    shared_helpers(monkeypatch)
    boot, _, _, _, bases, writers, _ = fixture(monkeypatch, version,
        include_request_flow=True, include_scheduler_flow=True)
    boot.install()
    source = {IO: IO_SOURCE, sensor.BATCH: BATCH_SOURCE, sensor.SCHED: SCHED_SOURCE,
        sensor.CACHE: CACHE, sensor.PROCESSOR: PROCESSOR,
        sensor.RESULTS: b'class GenerationBatchResult:\n    def copy_to_cpu(self,return_logprob,return_hidden_states=True): return self\n'}
    if event_kind == 'host':
        source[sensor.HOST_COPY] = b'class HostCopyDone:\n    def __init__(self): self.calls=0;self.query_calls=0;self.error=None\n    def synchronize(self): self.calls+=1\n    def query(self): self.query_calls+=1;return True\n'
    modules = {name: loaded(monkeypatch, boot, tmp_path, name, raw, bases) for name, raw in source.items()}
    modules[sensor.SCHED].GenerationBatchResult = modules[sensor.RESULTS].GenerationBatchResult
    class ExistingCPUExampleEvent:
        calls = 0
        def synchronize(self): self.calls += 1  # Chosen by the original CPU fixture only.
        def query(self): pytest.fail('dispatch observer queried a device')
        def record(self): pytest.fail('dispatch observer recorded a device event')
    cuda = types.ModuleType('torch.cuda'); cuda.Event = ExistingCPUExampleEvent
    monkeypatch.setitem(sys.modules, 'torch.cuda', cuda)
    event = modules[sensor.HOST_COPY].HostCopyDone() if event_kind == 'host' else ExistingCPUExampleEvent()
    result = modules[sensor.RESULTS].GenerationBatchResult()
    result.copy_done, result.use_copy = event, use_copy
    sc = modules[sensor.SCHED].Scheduler([], [])
    processor = modules[sensor.PROCESSOR].SchedulerBatchResultProcessor(sc.abort_request, None, None)
    req = modules[sensor.BATCH].Req('EXAMPLE-only-request', 7)
    batch = modules[sensor.BATCH].ScheduleBatch([req])
    prior = sys.getprofile()
    hook = (lambda *args: None) if profile_in_use else None
    sys.setprofile(hook)
    call_started = time.monotonic_ns()
    try:
        assert processor.process_batch_result_decode(batch, result) is result
        assert sys.getprofile() is hook
    finally:
        sys.setprofile(prior)
    assert event.calls == int(use_copy)
    observed = [p for e, p in writers['lif10'].events if e == 'SG_SCHEDULER_FLOW']
    returned, = [p for p in observed if p['phase'] == 'RETURN']
    copy = returned['copy_dispatch']; dispatch = copy['native_dispatch']
    assert copy['kind'] == ('existing_host_copy_done' if event_kind == 'host' else 'existing_cuda_event')
    if event_kind == 'host': assert event.query_calls == 1  # Unchanged legacy query, not a new dispatch query.
    assert copy['same_result_event'] is True
    assert dispatch['profile_hook_installed'] is (not profile_in_use)
    assert dispatch['profile_hook_restored'] is True
    assert dispatch['dispatches']['synchronize']['python_entries'] == int(use_copy and not profile_in_use)
    assert dispatch['dispatches']['synchronize']['python_exits'] == int(use_copy and not profile_in_use)
    assert dispatch['dispatches']['synchronize']['native_c_returns'] == 0
    assert copy['added_synchronization'] is copy['added_device_query'] is copy['device_completion_verified'] is False
    assert dispatch['dependency_source_verified'] is dispatch['device_allocator_release_verified'] is False
    assert not any('copy_dispatch' in p for slot in ('lif12', 'req12')
        for e, p in writers[slot].events if e == 'SG_SCHEDULER_FLOW')
    parser = Parser(set().union(*sensor.REQUIRED.values()) | {sensor.RESULTS} | ({sensor.HOST_COPY} if event_kind == 'host' else set()))
    stamp = time.monotonic_ns()
    for seq, payload in enumerate(observed):
        parser.consume(payload, call_started if payload['phase'] == 'CALL' else stamp + seq, seq, set())
    pairs, gaps = parser.finish(); assert not gaps and len(pairs) == 1
    row = dict(pairs[0], process_context=dict(pid=1, start_ticks=2, uid=2000,
        boot_sha256='a'*64, pid_namespace=3, time_namespace=4, time_offsets_sha256='b'*64),
        native_request_hmac_sha256='c'*64,
        source_reference=dict(recording_name='pid-1-2.jsonl', recording_sha256='d'*64,
            recording_bytes=1000, call_seq=0, return_seq=1))
    boundary, = passive_resource_boundaries([row])['copy_observations']
    assert boundary['original_copy_dispatch'] == copy
    assert boundary['device_completion_verified'] is boundary['all_request_streams_covered'] is False

"""One nonblocking native event query, using a synthetic event API only."""
import time
import types

import pytest

from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters.sglang_scheduler_flow_recording import Parser
from tests.test_sglang_scheduler_flow import native


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode', ['ready','pending','uninitialized','query-error','property'])
def test_existing_event_query_never_creates_events_or_waits(monkeypatch, tmp_path, version, mode):
    _, modules, writers = native(monkeypatch, tmp_path, version)
    class Event:
        __slots__ = ('cuda_event','calls')
        def __init__(self): self.cuda_event = 0 if mode=='uninitialized' else 11; self.calls=0
        def query(self):
            self.calls += 1
            if mode=='query-error': raise RuntimeError('EXAMPLE-private-error')
            return mode=='ready'
        def synchronize(self): pytest.fail('observer added synchronization')
        def record(self, *args, **kwargs): pytest.fail('observer added a GPU fence')
    cuda = types.ModuleType('torch.cuda'); cuda.Event = Event
    monkeypatch.setitem(sensor.sys.modules, 'torch.cuda', cuda)
    class Result:
        __slots__ = ('copy_done',)
    modules[sensor.SCHED].GenerationBatchResult = Result
    result = Result(); result.copy_done = Event()
    if mode=='property':
        Event.cuda_event = property(lambda self: pytest.fail('custom event property executed'))
    req = modules[sensor.BATCH].Req('EXAMPLE-owned',7); req.to_finish=object()
    scheduler = modules[sensor.SCHED].Scheduler([], [req])
    processor = modules[sensor.PROCESSOR].SchedulerBatchResultProcessor(scheduler.abort_request)
    assert processor.process_batch_result_decode(modules[sensor.BATCH].ScheduleBatch([req]), result) is result
    p, = [p for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW'
        and p['point'].endswith('process_batch_result_decode') and p['phase']=='RETURN']
    c = p['native_completion']
    assert c['added_synchronization'] is c['allocator_return_verified'] is False
    assert c['query_result'] is (mode=='ready') if mode in {'ready','pending'} else c['query_result'] is None
    assert result.copy_done.calls == (1 if mode in {'ready','pending','query-error'} else 0)
    assert not any('native_completion' in row for slot in ('lif12','req12') for e,row in writers[slot].events)
    parser = Parser(set().union(*sensor.REQUIRED.values()))
    began = (c['query_started_ns'] or time.monotonic_ns()) - 1_000_000
    for i,(e,row) in enumerate(writers['lif10'].events):
        if e=='SG_SCHEDULER_FLOW':
            stamp = time.monotonic_ns()+i if 'native_completion' in row else began+i
            parser.consume(row, stamp, i, set())
    pairs,_ = parser.finish()
    assert pairs and all(row['gpu_completion_verified'] is False for row in pairs)

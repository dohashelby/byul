"""Observe real local Python/C dispatch events with EXAMPLE owners, no GPU API."""
import sys
import weakref

import pytest

from guard.adapters import sglang_profiler_sensor as sensor
from guard.adapters.sglang_profiler_recording import parse_recording
from tests.test_sglang_profiler_sensor import base, MODULE
from tests.test_sglang_profiler_recording import fixture, wire


def test_scoped_probe_counts_returned_c_dispatch_without_inspecting_contents():
    owner = ['EXAMPLE-private-value']
    probe = sensor.sglang_reuse_b_dispatch_probe([owner], ('clear',))
    previous = sys.getprofile()
    with probe: owner.clear()
    assert sys.getprofile() is previous
    result = probe.summary()
    assert result['dispatches']['clear']['native_c_entries'] == 1
    assert result['dispatches']['clear']['native_c_returns'] == 1
    assert result['gpu_completion_verified'] is result['dependency_source_verified'] is False
    assert 'EXAMPLE-private-value' not in repr(result)


def test_probe_preserves_native_error_and_existing_profile_hook():
    owner = {}
    previous = sys.getprofile()
    probe = sensor.sglang_reuse_b_dispatch_probe([owner], ('pop',))
    with pytest.raises(KeyError):
        with probe: owner.pop('EXAMPLE-private-key')
    assert sys.getprofile() is previous
    assert probe.summary()['dispatches']['pop']['native_c_errors'] == 1
    def existing(frame,event,result): pass
    try:
        sys.setprofile(existing)
        busy = sensor.sglang_reuse_b_dispatch_probe([owner], ('clear',))
        with busy: owner.clear()
        assert not busy.summary()['profile_hook_installed']
        assert sys.getprofile() is existing
    finally:sys.setprofile(previous)


def test_closed_probe_does_not_retain_subject_through_callback_cycle():
    class Owner:
        def stop(self):return None
    owner=Owner();reference=weakref.ref(owner)
    probe=sensor.sglang_reuse_b_dispatch_probe([owner],('stop',))
    with probe: owner.stop()
    del owner
    assert reference() is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_profiler_stop_records_backend_exits_and_export_separately_from_gpu_end(version):
    candidate = base(version)
    observer = candidate.Observer({'session':'a'*32},'b'*64)
    events = []; observer.emit=lambda e,p:events.append((e,p))
    class Backend:
        def stop(self):return None
        def export_chrome_trace(self,path):return None
    class Manager:
        def __init__(self):self.torch_profiler=Backend();self.profile_in_progress=True
    def native(owner):
        owner.torch_profiler.stop()
        owner.torch_profiler.export_chrome_trace('EXAMPLE-private-trace-name')
        owner.profile_in_progress=False
        return None
    owner=Manager()
    wrapped=observer.wrap(MODULE,'SchedulerProfilerManager._stop_profile',native)
    assert wrapped(owner) is None
    _,prepared,framing=fixture(version)
    _,summary=parse_recording(wire([framing[0],*events,framing[-1]]),prepared)
    call,=summary['calls']
    backend=call['backend_dispatch']
    assert backend['dispatches']['stop']['python_entries']==1
    assert backend['dispatches']['export_chrome_trace']['python_exits']==1
    assert backend['trace_finalization_verified'] is backend['gpu_completion_verified'] is False
    assert call['source_verified'] is False
    assert 'EXAMPLE-private-trace-name' not in repr(events)

from types import ModuleType, SimpleNamespace
from threading import Lock
import sys

from serving_runtime.audit_plugin.resource_usage import _wrap_kv_allocate
from test_kv_prefix_audit import core_request_id


def test_peak_uses_total_held_not_last_allocation_delta(monkeypatch):
    class Cache:
        def allocate_slots(self, request, count):
            self.total = count
            return [[1]]

        def get_blocks(self, request_id):
            return SimpleNamespace(get_block_ids=lambda: [list(range(self.total))])

    name = "vllm.v1.core.kv_cache_manager"
    module = ModuleType(name)
    module.KVCacheManager = Cache
    monkeypatch.setitem(sys.modules, name, module)
    peaks = {}
    assert _wrap_kv_allocate(peaks, Lock(), kv_resource_audit=True, writer=SimpleNamespace())
    cache = Cache()
    request = SimpleNamespace(request_id=core_request_id("a" * 32))
    assert cache.allocate_slots(request, 12) == [[1]]
    assert cache.allocate_slots(request, 3) == [[1]]
    assert peaks[request.request_id] == 12


def test_pressure_distinguishes_failure_candidate_and_preempted():
    from serving_runtime.audit_plugin.kv_pressure import KVPressureAudit
    from unittest.mock import Mock

    failed, high, victim, normal = (
        SimpleNamespace(request_id=core_request_id(letter * 32)) for letter in "abcd"
    )
    writer = Mock(spec=["write_event", "pod_uid"])
    writer.pod_uid = None
    pressure = KVPressureAudit(writer, len)

    class Cache:
        usage = 0.9

        def get_blocks(self, request_id):
            return [None] * {high.request_id: 8, victim.request_id: 2}.get(request_id, 0)

    class Scheduler:
        kv_cache_manager = Cache()
        running = [failed, high, victim, normal]

        def schedule(self):
            pressure.note_allocation(self.kv_cache_manager, failed, None)
            self._preempt_request(victim)
            pressure.note_allocation(self.kv_cache_manager, failed, [])
            return "unchanged"

        def _preempt_request(self, request):
            return None

    pressure.install(Scheduler)
    assert Scheduler().schedule() == "unchanged"
    row = writer.write_event.call_args.args[0]
    assert row["allocation_failed_request_id"] == "a" * 32
    assert row["occupancy_candidates"][0] == {"request_id": "b" * 32, "held_blocks": 8}
    assert row["preempted_request_ids"] == ["c" * 32]
    assert row["kv_cache_usage"] == 0.9
    assert "d" * 32 not in str(row)


def test_resource_finish_reuses_engine_preemption_count_and_survives_writer_error(monkeypatch):
    from unittest.mock import Mock
    from serving_runtime.audit_plugin.resource_usage import _wrap_scheduler_free

    class Scheduler:
        kv_cache_manager = None

        def _free_request(self, request):
            return "freed"

    name = "vllm.v1.core.sched.scheduler"
    module = ModuleType(name)
    module.Scheduler = Scheduler
    monkeypatch.setitem(sys.modules, name, module)
    writer = Mock(spec=["write_event"])
    writer.write_event.side_effect = OSError("simulated audit write failure")
    core_id = core_request_id("a" * 32, prefix="cmpl-")
    peaks = {core_id: 12}
    assert _wrap_scheduler_free(writer, peaks, Lock(), None, kv_resource_audit=True)
    request = SimpleNamespace(request_id=core_id, num_preemptions=3)
    assert Scheduler()._free_request(request) == "freed"
    row = writer.write_event.call_args.args[0]
    assert row["request_id"] == core_id
    assert row["gateway_request_id"] == "a" * 32
    assert row["max_kv_blocks"] == 12
    assert row["num_preemptions"] == 3
    assert writer.kv_hook_errors == 1
    assert not peaks


def test_pressure_hooks_preserve_schedule_and_preemption_on_audit_error():
    from serving_runtime.audit_plugin.kv_pressure import KVPressureAudit

    calls = []
    victim = SimpleNamespace(request_id=core_request_id("c" * 32))
    writer = SimpleNamespace()
    pressure = KVPressureAudit(writer, len)

    def fail(*args):
        raise RuntimeError("synthetic audit failure")

    class Scheduler:
        def schedule(self):
            calls.append("schedule")
            pressure.step["failures"].append({})
            return self._preempt_request(victim)

        def _preempt_request(self, request):
            calls.append(request)
            return "done"

    writer.write_event = fail
    pressure.note_preemption = fail
    pressure.install(Scheduler)
    assert Scheduler().schedule() == "done"
    assert calls == ["schedule", victim]
    assert writer.kv_hook_errors == 2


def test_resource_allocation_keeps_result_when_hold_count_fails(monkeypatch):
    original_result = object()

    class Cache:
        def allocate_slots(self, request, count):
            self.count = count
            return original_result

        def get_blocks(self, request_id):
            raise RuntimeError("synthetic audit failure")

    name = "vllm.v1.core.kv_cache_manager"
    module = ModuleType(name)
    module.KVCacheManager = Cache
    monkeypatch.setitem(sys.modules, name, module)
    writer = SimpleNamespace()
    assert _wrap_kv_allocate({}, Lock(), kv_resource_audit=True, writer=writer)
    manager = Cache()
    assert manager.allocate_slots(SimpleNamespace(request_id=core_request_id("a" * 32)), 7) is original_result
    assert manager.count == 7
    assert writer.kv_hook_errors == 1

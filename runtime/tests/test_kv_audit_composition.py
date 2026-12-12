"""Exercise both switches through the production installation path."""

import sys
from types import ModuleType, SimpleNamespace as NS

import pytest

from serving_runtime.audit_plugin import kv_contract, resource_usage, vllm_hooks
from serving_runtime.audit_plugin.process_setup import install_aux_collectors
from test_kv_prefix_audit import request


@pytest.fixture
def engine(monkeypatch):
    class Pool:
        def cache_full_blocks(self, request, blocks, num_cached_blocks, num_full_blocks,
                              block_size, kv_cache_group_id, block_mask=None):
            blocks[0].block_hash = b"fixture"

        def _remove_cached_block_hashes(self, block):
            block.block_hash = None

        def reset_prefix_cache(self):
            return True

    class Manager:
        usage = 0.75

        def __init__(self):
            self.block_pool = Pool()
            self.held = {}
            self.allocations = []

        def allocate_slots(self, request, num_new_tokens, num_new_computed_tokens=0,
                           new_computed_blocks=None, num_lookahead_tokens=0,
                           num_external_computed_tokens=0, delay_cache_blocks=False,
                           num_encoder_tokens=0, full_sequence_must_fit=False,
                           reserved_blocks=0, has_scheduled_reqs=True, skip_zeroing_group_ids=()):
            self.allocations.append(request.request_id)
            if request.fail:
                return None
            self.held[request.request_id] = 4
            if request.produce:
                self.block_pool.cache_full_blocks(request, [request.block], 0, 1, 4, 0)
            return [request.block]

        def get_blocks(self, request_id):
            return NS(blocks=([NS(is_null=False)] * self.held.get(request_id, 0),))

    class Scheduler:
        connector = None
        scheduler_config = NS(async_scheduling=False)

        def __init__(self):
            self.kv_cache_manager = Manager()
            self.running = []
            self.freed = []

        def schedule(self, throttle_prefills=False):
            req = self.incoming
            hits = None if req.produce else NS(blocks=([req.block],))
            manager = self.kv_cache_manager
            allocated = manager.allocate_slots(req, 4, new_computed_blocks=hits)
            if allocated is None:
                self._preempt_request(self.running[-1], 1.0)
                req.fail = False
                allocated = manager.allocate_slots(req, 4, new_computed_blocks=hits)
            return NS(scheduled_new_reqs=[NS(req_id=req.request_id)], blocks=allocated)

        def update_from_output(self, scheduler_output, model_runner_output):
            return model_runner_output

        def _preempt_request(self, request, timestamp, drop_stale_output=False):
            request.num_preemptions += 1
            self.running.remove(request)

        def _free_request(self, request, delay_free_blocks=False):
            self.freed.append(request.request_id)
            self.kv_cache_manager.held.pop(request.request_id, None)
            return "freed"

    for module_name, cls_name, cls in (
        ("core.sched.scheduler", "Scheduler", Scheduler),
        ("core.kv_cache_manager", "KVCacheManager", Manager),
        ("core.block_pool", "BlockPool", Pool),
    ):
        name = "vllm.v1." + module_name
        module = ModuleType(name)
        setattr(module, cls_name, cls)
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(kv_contract, "version", lambda name: "0.34.0")
    # The fixture models engine core, without vLLM's API frontend imports.
    monkeypatch.setattr(vllm_hooks, "install_request_context_bindings", lambda: None)
    monkeypatch.setattr(vllm_hooks, "install_make_async_context_propagation", lambda: None)
    return Scheduler, Manager, Pool


def install(tmp_path, writer, **flags):
    env = {"BYUL_AUDIT_SYS_HOOK": "false", "BYUL_AUDIT_MEM_SAMPLE_INTERVAL_S": "0",
           "BYUL_AUDIT_KV_RESOURCE": "true", **flags}
    install_aux_collectors(env, writer, str(tmp_path / "audit.jsonl"), "vllm")


@pytest.mark.parametrize("failure", ["contract", "partial_install"])
@pytest.mark.parametrize("legacy", ["true", "false"])
def test_resource_install_failure_restores_legacy_when_enabled(
    tmp_path, monkeypatch, engine, failure, legacy,
):
    scheduler_cls, manager_cls, _ = engine
    original_schedule = scheduler_cls.schedule
    original_preempt = scheduler_cls._preempt_request
    original_allocate = manager_cls.allocate_slots

    if failure == "contract":
        monkeypatch.setattr(kv_contract, "version", lambda name: "unsupported")
    else:
        wrap_free = resource_usage._wrap_scheduler_free

        def fail_after_allocate(writer, peaks, lock, pod_uid, kv_resource_audit):
            if kv_resource_audit:
                assert manager_cls.allocate_slots is not original_allocate
                raise RuntimeError("synthetic partial installation")
            return wrap_free(writer, peaks, lock, pod_uid, kv_resource_audit)

        monkeypatch.setattr(resource_usage, "_wrap_scheduler_free", fail_after_allocate)

    rows = []
    writer = NS(plugin_sha256=None, write_event=rows.append)
    install(tmp_path, writer, BYUL_AUDIT_RESOURCE_USAGE=legacy)
    assert writer.kv_hook_install_errors == 1
    assert scheduler_cls.schedule is original_schedule
    assert scheduler_cls._preempt_request is original_preempt
    scheduler = scheduler_cls()
    manager = scheduler.kv_cache_manager
    req = request("a", NS(is_null=False))
    assert manager.allocate_slots(req, 4) == [req.block]
    manager.held[req.request_id] = 0
    assert scheduler._free_request(req) == "freed"
    if legacy == "true":
        assert len(rows) == 1
        assert rows[0]["record_kind"] == "request_resource"
        assert rows[0]["max_kv_blocks"] == 1
        assert "num_preemptions" not in rows[0]
    else:
        assert manager_cls.allocate_slots is original_allocate
        assert rows == []


@pytest.mark.parametrize("failing_kind", [None, "kv_prefix_reuse", "kv_resource_pressure"])
def test_combined_hooks_keep_signatures_records_and_engine_calls(tmp_path, engine, failing_kind):
    rows = []

    def write_event(row):
        if row["record_kind"] == failing_kind and row.get("request_id") != "a" * 32:
            raise OSError("synthetic audit output failure")
        rows.append(row)

    writer = NS(plugin_sha256=None, write_event=write_event)
    install(tmp_path, writer, BYUL_AUDIT_KV_PREFIX_REUSE="true", BYUL_AUDIT_KV_HMAC_KEY="61" * 32)
    assert not hasattr(writer, "kv_hook_install_errors")
    assert kv_contract.load_kv_contract() == engine
    scheduler = engine[0]()
    manager = scheduler.kv_cache_manager
    block = NS(block_id=4, block_hash=None, is_null=False)
    source = request("a", block, produce=True)
    next_req = request("b", block, failed=True)
    high = request("c", block)
    victim = request("d", block)

    scheduler.incoming = source
    step = scheduler.schedule()
    answer = NS(req_ids=[source.request_id])
    assert scheduler.update_from_output(step, answer) is answer
    scheduler.running = [high, victim]
    manager.held.update({high.request_id: 8, victim.request_id: 2})
    scheduler.incoming = next_req
    step = scheduler.schedule()
    assert step.blocks == [block]
    assert step.scheduled_new_reqs[0].req_id == next_req.request_id
    assert manager.allocations == [source.request_id, next_req.request_id, next_req.request_id]
    assert victim.num_preemptions == 1
    manager.held[next_req.request_id] = 1
    assert scheduler._free_request(next_req) == "freed"
    assert scheduler.freed == [next_req.request_id]

    by_kind = {row["record_kind"]: row for row in rows}
    resource = by_kind["request_resource"]
    assert resource["request_id"] == next_req.request_id
    assert resource["gateway_request_id"] == "b" * 32
    assert resource["max_kv_blocks"] == 4
    if failing_kind != "kv_prefix_reuse":
        assert by_kind["kv_prefix_reuse"]["request_id"] == "b" * 32
        assert by_kind["kv_prefix_reuse"]["hits"][0]["source_request_id"] == "a" * 32
    else:
        assert by_kind["kv_prefix_reuse"]["request_id"] == "a" * 32
    if failing_kind != "kv_resource_pressure":
        pressure = by_kind["kv_resource_pressure"]
        assert pressure["allocation_failed_request_id"] == "b" * 32
        assert pressure["occupancy_candidates"][0] == {"request_id": "c" * 32, "held_blocks": 8}
        assert pressure["preempted_request_ids"] == ["d" * 32]
    else:
        assert "kv_resource_pressure" not in by_kind
    assert getattr(writer, "kv_hook_errors", 0) == int(failing_kind is not None)



def test_disabled_kv_preserves_engine_calls_and_legacy_audit(tmp_path, engine):
    scheduler_cls, manager_cls, pool_cls = engine
    originals = (scheduler_cls.schedule, scheduler_cls.update_from_output,
                 scheduler_cls._preempt_request, pool_cls.cache_full_blocks)
    rows = []
    writer = NS(plugin_sha256=None, write_event=rows.append)
    install(tmp_path, writer, BYUL_AUDIT_KV_RESOURCE="false", BYUL_AUDIT_KV_PREFIX_REUSE="false",
            BYUL_AUDIT_RESOURCE_USAGE="true")
    assert originals == (scheduler_cls.schedule, scheduler_cls.update_from_output,
                         scheduler_cls._preempt_request, pool_cls.cache_full_blocks)
    scheduler = scheduler_cls()
    block = NS(block_id=4, block_hash=None, is_null=False)
    req = request("a", block, produce=True)
    scheduler.incoming = req
    step = scheduler.schedule()
    assert step.scheduled_new_reqs[0].req_id == req.request_id
    assert step.blocks == [block]
    answer = NS(req_ids=[req.request_id])
    assert scheduler.update_from_output(step, answer) is answer
    assert scheduler._free_request(req) == "freed"
    record, = rows
    assert record["record_kind"] == "request_resource"
    assert record["gateway_request_id"] == "byul-cb-" + "a" * 32
    assert "num_preemptions" not in record
    assert not hasattr(writer, "kv_hook_install_errors")


def test_stage_fail_open_coexists_with_both_kv_hooks_and_sglang(tmp_path, monkeypatch, engine):
    import json

    from serving_runtime.audit_plugin import plugin, sglang_plugin
    from test_sglang_audit_plugin import _fake_registry, _HookRegistry

    _fake_registry(monkeypatch)
    vllm_path = tmp_path / "vllm-audit.jsonl"
    writer = plugin.AuditSpanWriter(vllm_path, options=plugin.WriterOptions(async_write=False))
    writer.slot_table = install_aux_collectors({
        "BYUL_AUDIT_SYS_HOOK": "false", "BYUL_AUDIT_MEM_SAMPLE_INTERVAL_S": "0",
        "BYUL_AUDIT_KV_RESOURCE": "true", "BYUL_AUDIT_KV_PREFIX_REUSE": "true",
        "BYUL_AUDIT_KV_HMAC_KEY": "61" * 32,
    }, writer, str(vllm_path), "vllm")
    def fail(_span):
        raise RuntimeError("synthetic stage record failure")

    try:
        sglang_plugin.register(environ={
            "BYUL_AUDIT_LOG_PATH": str(tmp_path / "sglang-audit.jsonl"), "BYUL_AUDIT_ASYNC_WRITE": "false",
        })
        monkeypatch.setattr(plugin, "is_lab_inject_enabled", lambda: False)
        monkeypatch.setattr(writer, "write_record", fail)
        scheduler = engine[0]()
        plugin.wrap_sync_stage(scheduler, "schedule", "tokenize", writer)
        block = NS(block_id=4, block_hash=None, is_null=False)
        scheduler.incoming = request("a", block, produce=True)
        scheduler.schedule()
        scheduler.incoming = request("b", block)
        assert scheduler.schedule().blocks == [block]
        scheduler._free_request(scheduler.incoming)
        accept = _HookRegistry.hooks[sglang_plugin._ACCEPT_TARGET]
        assert accept(lambda _self, req: req.rid, object(), NS(rid="c" * 32)) == "c" * 32

        records = [json.loads(line) for line in vllm_path.read_text().splitlines()]
        assert {"kv_prefix_reuse", "request_resource"} <= {row["record_kind"] for row in records}
        assert writer.health_status()["vllm_hook_errors"] == 2
        sglang_status = sglang_plugin._REGISTERED_WRITER.health_status()
        assert sglang_status["sglang_hook_errors"] == 0 and "vllm_hook_errors" not in sglang_status
    finally:
        sglang_plugin.reset_registered_plugin()
        writer.close()

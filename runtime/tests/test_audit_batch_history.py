"""Exercise actual audit wrappers with in-process engine stand-ins and harmless Python events."""
import asyncio
from contextvars import copy_context
import json
from types import ModuleType, SimpleNamespace
import sys

import pytest

from serving_runtime.audit_plugin import sglang_plugin, vllm_hooks
from serving_runtime.audit_plugin.context import WriterOptions, current_request_id, request_context
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, wrap_async_stage, wrap_sync_stage
from serving_runtime.audit_plugin.sys_audit import SysAuditCollector, active_batch_context, get_active_batch_request_ids

A = "a" * 32
B = "b" * 32


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_copied_scope_expires_and_child_task_cannot_claim_parent():
    async def observe():
        return current_request_id(), get_active_batch_request_ids()

    async def run():
        with request_context(A):
            child = await asyncio.create_task(observe())
            request_copy = copy_context()
            assert current_request_id() == A
            with active_batch_context([A, B]):
                batch_child = await asyncio.create_task(observe())
                batch_copy = copy_context()
                assert get_active_batch_request_ids() == (A, B)
        assert request_copy.run(current_request_id) is None
        assert batch_copy.run(get_active_batch_request_ids) == ()
        assert child == batch_child == (None, ())

    asyncio.run(run())


def test_vllm_membership_changes_partial_batch_and_error_cleanup(tmp_path, monkeypatch):
    class Executor:
        parallel_config = SimpleNamespace(tensor_parallel_size=1, world_size=1)

        def execute_model(self, scheduler_output, non_block=False):
            collector.handle("pickle.find_class", ("builtins", "complex"))
            if scheduler_output.fail:
                raise ValueError("engine error")
            return non_block

    module = ModuleType("vllm.v1.executor.uniproc_executor")
    module.UniProcExecutor = Executor
    monkeypatch.setitem(sys.modules, module.__name__, module)
    log = tmp_path / "vllm.jsonl"
    with AuditSpanWriter(log, options=WriterOptions(async_write=False, pod_uid="local")) as writer:
        collector = SysAuditCollector(writer, pod_uid="local")
        assert vllm_hooks.install_uniproc_batch_attribution(writer)
        executor = Executor()
        a, b = "byul-cb-" + A, "byul-cb-" + B
        batch = SimpleNamespace(num_scheduled_tokens={a: 2, b: 1}, fail=False)
        with request_context(A):
            assert not executor.execute_model(batch)
            batch.num_scheduled_tokens = {a: 0, b: 2}
            assert executor.execute_model(batch, non_block=True)
            batch.num_scheduled_tokens = {b: 2, "SENSITIVE_INVALID": 1}
            batch.fail = True
            with pytest.raises(ValueError, match="engine error"):
                executor.execute_model(batch)
            assert current_request_id() == A and not get_active_batch_request_ids()
    assert "SENSITIVE_INVALID" not in log.read_text()
    events = [r for r in rows(log) if r["record_kind"] == "sys_audit"]
    windows = [r for r in rows(log) if r["record_kind"] == "batch_window"]
    assert [w["batch_request_ids"] for w in windows] == [[a, b], [b], [b]]
    assert [w["batch_complete"] for w in windows] == [True, False, False]
    assert windows[-1]["outcome"] == "error"
    assert len({w["batch_tick"] for w in windows}) == 3
    for event, window in zip(events, windows, strict=True):
        assert event["batch_tick"] == window["batch_tick"]
        assert event["scope"] == "batch" and not event["gateway_request_id"]
        assert window["start_mono_ns"] <= event["mono_ns"] <= window["end_mono_ns"]


def test_sglang_registered_batch_hooks_never_disclose_invalid_members(tmp_path, monkeypatch):
    from test_sglang_audit_plugin import _fake_registry, _HookRegistry
    _fake_registry(monkeypatch)
    log = tmp_path / "sg.jsonl"
    with sglang_plugin._SGLangAuditWriter(log, options=WriterOptions(engine="sglang", async_write=True)) as writer:
        sglang_plugin._register_hooks(writer)
        run = _HookRegistry.hooks[sglang_plugin._BATCH_TARGET]
        tokenize = _HookRegistry.hooks[sglang_plugin._BATCH_TOKENIZE_TARGET]

        async def process(*args):
            await asyncio.sleep(0)
            return get_active_batch_request_ids()

        assert asyncio.run(tokenize(process, None, 3, SimpleNamespace(rid=[A, B]))) == (A, B)
        for ids in ([A, B], [A, A], [B, "SENSITIVE_INVALID"], []):
            batch = SimpleNamespace(reqs=[SimpleNamespace(rid=rid) for rid in ids])
            run(lambda *_: None, None, batch)
        assert not get_active_batch_request_ids()
    assert "SENSITIVE_INVALID" not in log.read_text()
    windows = [r for r in rows(log) if r["record_kind"] == "batch_window"]
    assert [w["batch_complete"] for w in windows] == [False, True, False, False, False]
    assert [w["batch_size"] for w in windows] == [3, 2, 2, 2, 0]
    assert all(w.get("gateway_request_id") is None and w.get("request_id") is None for w in windows)


def test_nested_stage_identity_resets_after_cancel(tmp_path):
    log = tmp_path / "stages.jsonl"
    with AuditSpanWriter(log, options=WriterOptions(async_write=False)) as writer:
        collector = SysAuditCollector(writer)
        def inner():
            collector.handle("pickle.find_class", ("builtins", "complex"))

        async def outer():
            await asyncio.to_thread(worker.inner)
            raise asyncio.CancelledError

        worker = SimpleNamespace(inner=inner, outer=outer)
        wrap_sync_stage(worker, "inner", "tokenize", writer)
        wrap_async_stage(worker, "outer", "chat_template_render", writer)
        with request_context("chatcmpl-" + A), pytest.raises(asyncio.CancelledError):
            asyncio.run(worker.outer())
        collector.handle("pickle.find_class", ("builtins", "complex"))
    event, inner_span, outer_span, after = rows(log)
    assert event["stage_id"] == inner_span["stage_id"]
    assert event["active_stage"] == "tokenize"
    assert inner_span["parent_stage_id"] == outer_span["stage_id"]
    assert inner_span["gateway_request_id"] == outer_span["gateway_request_id"] == A
    assert outer_span["outcome"] == "error"
    assert not after.get("stage_id") and not after.get("request_id")


def test_changed_during_dispatch_does_not_promote_nested_stage_or_slot(tmp_path):
    from serving_runtime.audit_plugin.batch_history import batch_window, sglang_members
    from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable, read_sync_slots
    log = tmp_path / "batch.jsonl"
    members = [A, B]
    with AuditSpanWriter(log, options=WriterOptions(engine="sglang", async_write=False)) as writer:
        from serving_runtime.audit_plugin.sglang_plugin import _request_stage
        writer.slot_table = SyncStageSlotTable(tmp_path / "batch.slots", engine="sglang",
                                               plugin_sha256=writer.plugin_sha256, pod_uid="demo", writer=writer)
        with batch_window(writer, "sglang_run_batch", lambda: sglang_members(members)):
            with _request_stage(writer, "scheduler_accept", A):
                entered, = read_sync_slots(tmp_path / "batch.slots")
                members.remove(B)
    span, tick = rows(log)
    assert entered["stage_id"] == span["stage_id"]
    assert entered["scope"] == span["scope"] == "batch"
    assert entered["batch_tick"] == span["batch_tick"] == tick["batch_tick"]
    assert tick["batch_changed"] is True and not tick["batch_complete"]
    assert tick["batch_request_ids"] == [A, B]


def test_overflow_missing_ids_and_untrusted_sizes_are_incomplete():
    from serving_runtime.audit_plugin.batch_history import MAX_MEMBERS, sglang_members, vllm_members
    ids = [f"{i:032x}" for i in range(MAX_MEMBERS + 1)]
    sg = sglang_members(ids)
    vl = vllm_members(SimpleNamespace(num_scheduled_tokens={"byul-cb-" + rid: 1 for rid in ids}))
    for snapshot in (sg, vl):
        assert not snapshot.complete
        assert len(snapshot.ids) == MAX_MEMBERS
    assert not sglang_members([A], True).complete
    assert not vllm_members(SimpleNamespace(num_scheduled_tokens={"byul-cb-" + A: True})).complete
    assert not vllm_members(SimpleNamespace()).complete


def test_concurrent_batches_stay_separate_and_late_copies_lose_tick(tmp_path):
    from serving_runtime.audit_plugin.batch_history import batch_window, event_fields, sglang_members
    log = tmp_path / "concurrent.jsonl"
    with AuditSpanWriter(log, options=WriterOptions(engine="sglang", async_write=True)) as writer:
        collector = SysAuditCollector(writer)
        async def run(rid):
            with batch_window(writer, "sglang_batch_tokenize", lambda: sglang_members([rid])) as ids:
                with active_batch_context(ids):
                    await asyncio.sleep(0)
                    collector.handle("pickle.find_class", ("builtins", "complex"))
                    return copy_context()

        async def both():
            return await asyncio.gather(run(A), run(B))
        for context in asyncio.run(both()):
            assert context.run(event_fields) == {}
            assert context.run(get_active_batch_request_ids) == ()
    records = rows(log)
    windows = {r["batch_tick"]: r for r in records if r["record_kind"] == "batch_window"}
    assert len(windows) == 2
    assert sorted(w["batch_request_ids"] for w in windows.values()) == [[A], [B]]
    for event in (r for r in records if r["record_kind"] == "sys_audit"):
        assert event["batch_request_ids"] == windows[event["batch_tick"]]["batch_request_ids"]


@pytest.mark.parametrize("engine", ["vllm", "sglang"])
def test_produced_windows_join_only_correct_gateway_members(tmp_path, engine):
    from datetime import datetime, timedelta, timezone
    from serving_runtime.audit_plugin.batch_history import batch_window, sglang_members, vllm_members
    from serving_runtime.observation.stage_latency import query_stage_latency_window
    from test_plugin_attribution import _gateway_pair
    log = tmp_path / "engine.jsonl"
    base = datetime.now(timezone.utc) - timedelta(seconds=2)
    gateway = []
    native = {}
    for rid, external in ((A, "1"*32), (B, "2"*32)):
        upstream = "byul-cb-" + external if engine == "vllm" else external
        pair = _gateway_pair(base, request_id=external, upstream_id=upstream,
                             start_s=0, end_s=8, pod_uid="local-pod")
        for entry in pair:
            entry["backend_kind"] = engine
        if engine == "sglang":
            pair[-1]["delivery"]["sglang_response_rid"] = rid
        native[rid] = rid if engine == "sglang" else "chatcmpl-" + upstream + "-aabbccdd"
        gateway.extend(pair)
    with AuditSpanWriter(log, options=WriterOptions(engine=engine, async_write=False, pod_uid="local-pod")) as writer:
        for selection in ([A, B], [B]):
            members = [native[k] for k in selection]
            stage = "vllm_execute_model" if engine == "vllm" else "sglang_run_batch"
            def snapshot():
                if engine == "sglang":
                    return sglang_members(members)
                return vllm_members(SimpleNamespace(num_scheduled_tokens=dict.fromkeys(members, 1)))
            with batch_window(writer, stage, snapshot):
                pass
    result = query_stage_latency_window(gateway, log, start_at=base.isoformat(),
                                        end_at=(base + timedelta(seconds=7)).isoformat())
    assert [r["request_ids"] for r in result["batch_windows"]] == [["1"*32, "2"*32], ["2"*32]]
    assert all(r["complete"] for r in result["batch_windows"])
    assert not result["matched_stages"] and result["sole_request"] is None
    assert A not in json.dumps(result["batch_windows"])

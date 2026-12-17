from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from serving_runtime.audit_plugin.kv_observation import kv_request_id
from serving_runtime.audit_plugin.kv_prefix import PrefixReuseAudit, install_prefix_wrappers
from serving_runtime.gateway.backend import upstream_request_id


def fixture(enabled=True, *, limit=4, writer=None):
    writer = writer or Mock(spec=["write_event"])

    class Pool:
        def cache_full_blocks(self, request, blocks, num_cached_blocks, num_full_blocks,
                              block_size, kv_cache_group_id, block_mask=None):
            for block in blocks[num_cached_blocks:num_full_blocks]:
                block.block_hash = b"SYNTHETIC-PREFIX"

        def _remove_cached_block_hashes(self, block):
            block.block_hash = None
            return True

        def reset_prefix_cache(self):
            return True

    class Manager:
        block_pool = Pool()

        def allocate_slots(self, req, num_new_tokens, num_new_computed_tokens=0,
                           new_computed_blocks=None, num_lookahead_tokens=0,
                           num_external_computed_tokens=0, delay_cache_blocks=False):
            if req.fail:
                return None
            if req.produce and not delay_cache_blocks:
                blocks, size = getattr(req, "cache_layout", ([req.block], 4))
                self.block_pool.cache_full_blocks(req, blocks, 0, len(blocks), size, 0)
            return object()

    class Scheduler:
        connector = None
        scheduler_config = NS(async_scheduling=False)
        kv_cache_manager = Manager()

        def schedule(self, req, *, positional=False, delay=False):
            blocks, _ = getattr(req, "cache_layout", ([req.block], 4))
            hits = NS(blocks=(blocks,)) if not req.produce and blocks[0].block_hash is not None else None
            if positional:
                allocated = self.kv_cache_manager.allocate_slots(req, 4, 0, hits, 0, 0, delay)
            else:
                allocated = self.kv_cache_manager.allocate_slots(
                    req, 4, new_computed_blocks=hits, delay_cache_blocks=delay
                )
            return NS(scheduled_new_reqs=[NS(req_id=req.request_id)] if allocated is not None else [])

        def update_from_output(self, scheduled, answer):
            if req := getattr(answer, "publish", None):
                blocks, size = getattr(req, "cache_layout", ([req.block], 4))
                self.kv_cache_manager.block_pool.cache_full_blocks(req, blocks, 0, len(blocks), size, 0)
            return answer

    audit = PrefixReuseAudit(writer, b"a" * 32, limit)
    if enabled:
        install_prefix_wrappers(audit, Scheduler, Manager, Pool)
    return Scheduler(), audit


class Request(NS):
    __hash__ = object.__hash__
    __eq__ = object.__eq__


def core_request_id(gateway_id, prefix="chatcmpl-"):
    return prefix + upstream_request_id("vllm", gateway_id) + "-deadbeef"


def request(letter, block, *, produce=False, failed=False, preemptions=0):
    return Request(request_id=core_request_id(letter * 32), external_req_id=None, num_preemptions=preemptions,
              num_prompt_tokens=4, num_output_tokens=0, num_computed_tokens=0,
              status=NS(name="WAITING"), produce=produce, block=block, fail=failed,
              prompt="PRIVATE-MARKER", token_ids=[1234567], cache_salt="PRIVATE-SALT")


def test_first_admission_only_and_provenance_requires_completed_prefill():
    scheduler, audit = fixture()
    block = NS(block_id=7, block_hash=None, is_null=False)
    source = request("a", block, produce=True)
    first = scheduler.schedule(source)
    assert not audit.origins
    answer = NS(req_ids=[source.request_id], response="normal response")
    assert scheduler.update_from_output(first, answer) is answer
    scheduler.schedule(request("b", block, failed=True))
    reused = request("b", block)
    scheduler.schedule(reused)
    scheduler.schedule(reused)
    scheduler.schedule(request("b", block, preemptions=1))
    first, second = [call.args[0] for call in audit.writer.write_event.call_args_list]
    assert first["hits"] == []
    assert second["request_id"] == "b" * 32
    assert second["hits"][0]["source_request_id"] == "a" * 32
    assert len(second["hits"][0]["block_hmac"]) == 64
    serialized = str((first, second))
    for marker in ("PRIVATE-MARKER", "PRIVATE-SALT", "1234567", "SYNTHETIC-PREFIX", "token_ids"):
        assert marker not in serialized
    scheduler.kv_cache_manager.block_pool._remove_cached_block_hashes(block)
    assert not audit.origins


def test_omission_counter_and_unknown_origin():
    scheduler, audit = fixture(limit=1)
    blocks = [NS(block_id=i, block_hash=None, is_null=False) for i in range(2)]
    for letter, block in zip("ab", blocks):
        req = request(letter, block, produce=True)
        scheduler.update_from_output(scheduler.schedule(req), NS(req_ids=[req.request_id]))
    assert len(audit.origins) == 1
    assert audit.writer.kv_prefix_omitted == 1
    scheduler.schedule(request("c", blocks[1]))
    assert audit.writer.write_event.call_args.args[0]["hits"][0]["source_request_id"] is None


def test_disabled_schedule_and_audit_failure_keep_response():
    block = NS(block_id=1, block_hash=b"fixture", is_null=False)
    req = request("a", block)
    disabled, audit = fixture(False)
    broken, audit_broken = fixture()
    audit_broken.writer.write_event.side_effect = OSError("simulated queue overflow")
    expected = disabled.schedule(req)
    assert broken.schedule(req) == expected
    answer = NS(req_ids=[req.request_id], response="normal response")
    assert broken.update_from_output(expected, answer) == disabled.update_from_output(expected, answer)
    assert audit_broken.writer.kv_hook_errors == 1
    audit.writer.write_event.assert_not_called()


def test_real_writer_queue_full_keeps_scheduled_request(tmp_path):
    from queue import Queue
    from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions

    writer = AuditSpanWriter(tmp_path / "audit.jsonl",
                             options=WriterOptions(async_write=False, runtime_fail_closed=True))
    full = Queue(maxsize=1)
    full.put_nowait("occupied")
    writer._queue = full
    try:
        scheduler, _ = fixture(writer=writer)
        request_a = request("a", NS(block_id=0, block_hash=None, is_null=False))
        scheduled = scheduler.schedule(request_a)
        assert scheduled.scheduled_new_reqs[0].req_id == request_a.request_id
        answer = NS(req_ids=[request_a.request_id], response="normal response")
        assert scheduler.update_from_output(scheduled, answer).response == "normal response"
        assert writer.health_status()["dropped_spans"] == 1
    finally:
        writer._queue = None
        writer.close()


def test_positional_hit_and_delayed_admission():
    scheduler, audit = fixture()
    block = NS(block_id=7, block_hash=None, is_null=False)
    source = request("a", block, produce=True)
    scheduler.update_from_output(scheduler.schedule(source), NS(req_ids=[source.request_id]))
    scheduler.schedule(request("b", block), positional=True, delay=True)
    assert audit.writer.write_event.call_count == 1
    scheduler.schedule(request("c", block), positional=True)
    row = audit.writer.write_event.call_args.args[0]
    assert row["hits"][0]["source_request_id"] == "a" * 32


def test_cache_publish_preserves_keyword_call():
    scheduler, _ = fixture()
    pool = scheduler.kv_cache_manager.block_pool
    block = NS(block_id=7, block_hash=None, is_null=False)
    pool.cache_full_blocks(request=request("a", block), blocks=[block], num_cached_blocks=0,
                           num_full_blocks=1, block_size=4, kv_cache_group_id=0)
    assert block.block_hash == b"SYNTHETIC-PREFIX"


def test_all_prefix_hooks_preserve_engine_calls_when_audit_raises(monkeypatch):
    def error(*args):
        raise ValueError("synthetic audit failure")

    scheduler, audit = fixture()
    manager = scheduler.kv_cache_manager
    pool = manager.block_pool
    block = NS(block_id=7, block_hash=b"synthetic", is_null=False)
    req = request("a", block)

    # schedule: failure before the original function still admits the request.
    with monkeypatch.context() as ctx:
        ctx.setattr(type(scheduler), "connector", property(error))
        assert scheduler.schedule(req).scheduled_new_reqs[0].req_id == req.request_id

    # allocate: hit collection fails before the original allocation.
    with monkeypatch.context() as ctx:
        ctx.setattr(audit, "hits", error)
        assert scheduler.schedule(req).scheduled_new_reqs[0].req_id == req.request_id

    # update: pre-call eligibility collection fails on a pending request.
    with monkeypatch.context() as ctx:
        ctx.setattr(type(scheduler), "requests", property(error), raising=False)
        output = object()
        audit.pending[id(output)] = (output, {})
        answer = object()
        assert scheduler.update_from_output(output, answer) is answer

    # publish: the original write is visible despite the post-call failure.
    with monkeypatch.context() as ctx:
        ctx.setattr(audit, "published", error)
        block.block_hash = None
        audit.scope = {"local": True, "writes": {}, "live": None}
        pool.cache_full_blocks(req, [block], 0, 1, 4, 0)
        audit.scope = None
        assert block.block_hash == b"SYNTHETIC-PREFIX"

    # remove: both a failing snapshot and failing deletion of audit state
    # leave the engine block removed.
    with monkeypatch.context() as ctx:
        ctx.setattr(audit, "fingerprint", error)
        assert pool._remove_cached_block_hashes(block) is True
        assert block.block_hash is None

    class BrokenOrigins(dict):
        def pop(self, *args):
            return error()

    audit.origins = BrokenOrigins(stale="a" * 32)
    block.block_hash = b"synthetic"
    assert pool._remove_cached_block_hashes(block) is True
    assert block.block_hash is None
    assert audit.origins == {}

    # reset: clearing the audit scope may fail after the original reset.
    audit.scope = object()
    assert pool.reset_prefix_cache() is True
    assert audit.writer.kv_hook_errors == 7


def test_wheel_core_id_without_external_id_keeps_gateway_request_id():
    scheduler, audit = fixture()
    block = NS(block_id=1, block_hash=None, is_null=False)
    source = request("a", block, produce=True)
    del source.external_req_id
    scheduler.update_from_output(scheduler.schedule(source), NS(req_ids=[source.request_id]))
    followup = request("b", block)
    followup.request_id = core_request_id("b" * 32, prefix="cmpl-")
    del followup.external_req_id
    scheduler.schedule(followup)
    row = audit.writer.write_event.call_args.args[0]
    assert row["request_id"] == "b" * 32
    assert row["hits"][0]["source_request_id"] == "a" * 32


@pytest.mark.parametrize("prefix", ["chatcmpl-", "cmpl-"])
def test_core_id_recovers_tagged_gateway_id(prefix):
    gateway_id = "0123456789abcdef" * 2
    req = NS(request_id=core_request_id(gateway_id, prefix))
    assert kv_request_id(req) == gateway_id
    req.external_req_id = prefix + upstream_request_id("vllm", gateway_id)
    assert kv_request_id(req) == gateway_id


@pytest.mark.parametrize("form", [
    "{id}",
    "chatcmpl-{id}-deadbeef",
    "sglang-byul-cb-{id}-deadbeef",
    "cmpl-byul-cb-{id}0-deadbeef",
    "cmpl-byul-cb-z{id}-deadbeef",
])
def test_non_gateway_request_ids_remain_unknown(form):
    assert kv_request_id(NS(request_id=form.format(id="a" * 32))) is None


@pytest.mark.parametrize("replace_then_fail", [False, True])
def test_prefix_install_restores_all_classes_on_partial_failure(replace_then_fail):
    scheduler, audit = fixture(False)
    scheduler_cls = type(scheduler)
    manager_cls = type(scheduler.kv_cache_manager)
    original_pool = type(scheduler.kv_cache_manager.block_pool)

    class InterruptedInstall(type):
        def __setattr__(cls, name, value):
            if name == "_remove_cached_block_hashes" and value is not original_pool._remove_cached_block_hashes:
                if replace_then_fail:
                    super().__setattr__(name, value)
                raise RuntimeError("synthetic mid-install failure")
            super().__setattr__(name, value)

    class Pool(original_pool, metaclass=InterruptedInstall):
        _remove_cached_block_hashes = original_pool._remove_cached_block_hashes

    attributes = (
        (scheduler_cls, "schedule"),
        (scheduler_cls, "update_from_output"),
        (manager_cls, "allocate_slots"),
        (Pool, "cache_full_blocks"),
        (Pool, "_remove_cached_block_hashes"),
        (Pool, "reset_prefix_cache"),
    )
    before = [(getattr(cls, name), name in vars(cls)) for cls, name in attributes]
    with pytest.raises(RuntimeError, match="synthetic mid-install failure"):
        install_prefix_wrappers(audit, scheduler_cls, manager_cls, Pool)
    assert [(getattr(cls, name), name in vars(cls)) for cls, name in attributes] == before


@pytest.mark.parametrize("publish_on_update", [False, True])
def test_async_salted_aa_bb(publish_on_update):
    scheduler, audit = fixture(limit=32)
    scheduler.scheduler_config = NS(async_scheduling=True)
    scheduler.requests = {}
    blocks_by_user = {
        user: [NS(block_id=group * 5 + index, block_hash=None, is_null=False) for index in range(5)]
        for group, user in enumerate("AB")
    }

    for letter, user, hit in (("a", "A", False), ("b", "A", True), ("c", "B", False), ("d", "B", True)):
        blocks = blocks_by_user[user]
        req = request(letter, blocks[0], produce=not hit and not publish_on_update)
        req.cache_layout = (blocks, 64)
        req.num_prompt_tokens = 350
        req.prefill_stats = NS(num_cached_tokens=320 if hit else 0, num_external_cached_tokens=0)
        req.external_req_id = "chatcmpl-" + upstream_request_id("vllm", letter * 32)
        req.num_stale_output_tokens = 0
        req.is_finished = lambda: False
        scheduler.requests[req.request_id] = req

        output = scheduler.schedule(req)
        output.num_scheduled_tokens = {req.request_id: 30 if hit else 350}
        if publish_on_update and not hit:
            req.num_output_tokens = 1
        published = req if publish_on_update and not hit else None
        scheduler.update_from_output(output, NS(req_ids=[req.request_id], publish=published))

    rows = [call.args[0] for call in audit.writer.write_event.call_args_list]
    assert [row["num_cached_tokens"] for row in rows] == [0, 320, 0, 320]
    assert [[block["source_request_id"] for block in row["hits"]] for row in rows] == [
        [], ["a" * 32] * 5, [], ["c" * 32] * 5,
    ]


def test_pending_publications_are_bound_to_their_runner_output():
    scheduler, audit = fixture()
    scheduler.scheduler_config = NS(async_scheduling=True)
    a, b = [request(letter, NS(block_id=i, block_hash=None, is_null=False), produce=True)
            for i, letter in enumerate("ab")]

    first = scheduler.schedule(a)
    second = scheduler.schedule(b)
    assert not audit.origins
    scheduler.update_from_output(first, NS(req_ids=[a.request_id]))
    assert set(audit.origins.values()) == {"a" * 32}
    scheduler.update_from_output(second, NS(req_ids=[b.request_id]))
    assert set(audit.origins.values()) == {"a" * 32, "b" * 32}


def test_kv_mismatched_gateway_tag_is_counted_and_never_claimed():
    scheduler, audit = fixture()
    block = NS(block_id=1, block_hash=None, is_null=False)
    req = request("a", block, produce=True)
    req.external_req_id = "chatcmpl-" + upstream_request_id("vllm", "b" * 32)
    scheduler.update_from_output(scheduler.schedule(req), NS(req_ids=[req.request_id]))

    assert audit.writer.kv_prefix_confirm_invalid_id == 1
    assert not audit.origins

from types import SimpleNamespace as NS
from unittest.mock import Mock

from serving_runtime.audit_plugin.kv_prefix import PrefixReuseAudit, install_prefix_wrappers


def fixture(enabled=True, *, limit=4, writer=None):
    writer = writer or Mock(spec=["write_event"])

    class Pool:
        def cache_full_blocks(self, req, blocks, first, end, size, group, mask=None):
            for block in blocks[first:end]:
                block.block_hash = b"SYNTHETIC-PREFIX"

        def _remove_cached_block_hashes(self, block):
            block.block_hash = None
            return True

        def reset_prefix_cache(self):
            return True

    class Manager:
        block_pool = Pool()

        def allocate_slots(self, req, num_new_tokens, **kwargs):
            if req.fail:
                return None
            if req.produce:
                self.block_pool.cache_full_blocks(req, [req.block], 0, 1, 4, 0)
            return object()

    class Scheduler:
        connector = None
        scheduler_config = NS(async_scheduling=False)
        kv_cache_manager = Manager()

        def schedule(self, req):
            hits = NS(blocks=([req.block],)) if not req.produce else None
            allocated = self.kv_cache_manager.allocate_slots(req, 4, new_computed_blocks=hits)
            return NS(scheduled_new_reqs=[NS(req_id=req.request_id)] if allocated is not None else [])

        def update_from_output(self, scheduled, answer):
            return answer

    audit = PrefixReuseAudit(writer, b"a" * 32, limit)
    if enabled:
        install_prefix_wrappers(audit, Scheduler, Manager, Pool)
    return Scheduler(), audit


class Request(NS):
    __hash__ = object.__hash__
    __eq__ = object.__eq__


def request(letter, block, *, produce=False, failed=False, preemptions=0):
    return Request(request_id=letter * 32, external_req_id=None, num_preemptions=preemptions,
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

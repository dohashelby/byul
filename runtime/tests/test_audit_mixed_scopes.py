"""Actual harmless Python pickle/file operations; engine classes are local stand-ins."""
import asyncio
from contextvars import copy_context
from concurrent.futures import ThreadPoolExecutor
import json
import pickle
from pathlib import Path

import pytest

from serving_runtime.audit_plugin.context import current_request_id
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks, request_context
from serving_runtime.audit_plugin.sys_audit import (
    SysAuditCollector, active_batch_context, audited_read_bytes, install_sys_audit_hook,
    set_active_batch_request_ids, uninstall_sys_audit_hook,
)

FIRST, SECOND = "a" * 32, "b" * 32
PRIVATE_VALUE = "SYNTHETIC_PRIVATE_PICKLE_1216"
SAFE_PICKLE = pickle.dumps({"value": complex(3, 4), "private": PRIVATE_VALUE}, protocol=4)


def deserialize():
    assert pickle.loads(SAFE_PICKLE)["value"] == complex(3, 4)


@pytest.fixture
def audit(tmp_path):
    log = tmp_path / "engine_audit.jsonl"
    set_active_batch_request_ids(())
    with AuditSpanWriter(log, options=WriterOptions(async_write=False, runtime_fail_closed=True)) as writer:
        collector = SysAuditCollector(writer, pod_uid="synthetic-pod-a")
        install_sys_audit_hook(collector)
        try:
            yield writer, collector, log
        finally:
            uninstall_sys_audit_hook()
            set_active_batch_request_ids(())


def records(log, kind="sys_audit"):
    return [row for line in log.read_text().splitlines()
            if (row := json.loads(line)).get("record_kind") == kind]


def test_actual_pickle_startup_request_batch_background_and_nested_restore(audit):
    _, collector, log = audit
    deserialize()
    with request_context("chatcmpl-" + FIRST):
        deserialize()
        with active_batch_context(["chatcmpl-" + FIRST, "chatcmpl-" + SECOND]):
            deserialize()
            with request_context("chatcmpl-" + SECOND):
                deserialize()
            deserialize()
        deserialize()
    deserialize()
    rows = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    assert [r["scope"] for r in rows] == ["startup", "request", "batch", "request", "batch", "request", "background"]
    assert [r["gateway_request_id"] for r in rows] == [None, FIRST, None, SECOND, None, FIRST, None]
    assert rows[2]["batch_request_ids"] == [FIRST, SECOND]
    assert all(r["detail"] == {"module": "builtins", "name": "complex"} for r in rows)
    assert PRIVATE_VALUE not in log.read_text()
    assert collector.hook_errors == 0 and current_request_id() is None


def test_empty_batch_suppresses_inherited_request_and_restores_on_error(audit):
    _, collector, log = audit
    collector.mark_startup_complete()
    with request_context("chatcmpl-" + FIRST):
        with pytest.raises(ValueError, match="synthetic failure"):
            with active_batch_context([]):
                deserialize()
                raise ValueError("synthetic failure")
        assert current_request_id() == "chatcmpl-" + FIRST
    row, = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    assert row["scope"] == "background" and row["request_id"] is None


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("fail", [False, True])
def test_extracted_stage_id_binds_actual_worker_pickle_and_restores(audit, asynchronous, fail):
    writer, _, log = audit
    worker_tids = []
    class Worker:
        def work(self):
            import threading
            worker_tids.append(threading.get_native_id())
            deserialize()
            if fail:
                raise ValueError(PRIVATE_VALUE)
            return "ok"
        async def async_work(self):
            return await asyncio.to_thread(self.work)
    worker = Worker()
    name = "async_work" if asynchronous else "work"
    install_audit_hooks([HookSpec(worker, name, "grammar_compile",
        request_id_extractor=lambda: ("chatcmpl-" + SECOND + "-12345678", "chatcmpl-" + SECOND))], writer)
    with request_context("chatcmpl-" + FIRST):
        try:
            result = asyncio.run(worker.async_work()) if asynchronous else worker.work()
            assert not fail and result == "ok"
        except ValueError as error:
            assert fail and str(error) == PRIVATE_VALUE
        assert current_request_id() == "chatcmpl-" + FIRST
    row, = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    assert row["scope"] == "request" and row["gateway_request_id"] == SECOND
    assert row["tid"] == worker_tids[0]
    spans = [json.loads(line) for line in log.read_text().splitlines()
             if json.loads(line).get("stage") == "grammar_compile"]
    span, = spans
    assert span["gateway_request_id"] == SECOND
    assert span["outcome"] == ("error" if fail else "ok")
    assert span["error_type"] == ("ValueError" if fail else None)
    assert PRIVATE_VALUE not in log.read_text()
    assert current_request_id() is None


def test_batch_file_read_cannot_claim_inherited_single_request(audit, tmp_path):
    _, _, log = audit
    target = tmp_path / "synthetic.json"
    target.write_bytes(b"{\"synthetic\":true}")
    with request_context("chatcmpl-" + FIRST):
        with active_batch_context(["chatcmpl-" + FIRST, "chatcmpl-" + SECOND]):
            with ThreadPoolExecutor(max_workers=1) as pool:
                assert pool.submit(copy_context().run, audited_read_bytes, target).result(timeout=5)
    row, = [r for r in records(log) if r["audit_event"] == "byul.file.read"]
    assert row["scope"] == "batch" and row["gateway_request_id"] is None
    assert row["batch_request_ids"] == [FIRST, SECOND]


def test_actual_pickle_load_from_safe_local_file(audit, tmp_path):
    _, _, log = audit
    path = tmp_path / "harmless.pickle"
    path.write_bytes(SAFE_PICKLE)
    with request_context("chatcmpl-" + SECOND):
        with path.open("rb") as source:
            assert pickle.load(source)["value"] == complex(3, 4)
    row, = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    assert row["gateway_request_id"] == SECOND and row["scope"] == "request"
    assert PRIVATE_VALUE not in log.read_text()


def test_worker_without_propagated_context_stays_background(audit):
    _, collector, log = audit
    collector.mark_startup_complete()
    with request_context("chatcmpl-" + FIRST):
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(deserialize).result(timeout=5)
    row, = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    assert row["scope"] == "background" and row["request_id"] is None


def test_async_batch_contexts_do_not_exchange_request_or_members(audit):
    _, _, log = audit
    async def run(rid):
        with request_context("chatcmpl-" + rid):
            with active_batch_context(["chatcmpl-" + rid]):
                await asyncio.sleep(0)
                deserialize()
                with request_context("chatcmpl-" + rid):
                    await asyncio.to_thread(deserialize)
                assert current_request_id() is None
            assert current_request_id() == "chatcmpl-" + rid
    async def both():
        await asyncio.gather(run(FIRST), run(SECOND))
    asyncio.run(both())
    rows = [r for r in records(log) if r["audit_event"] == "pickle.find_class"]
    batches = [r for r in rows if r["scope"] == "batch"]
    singles = [r for r in rows if r["scope"] == "request"]
    assert sorted(r["batch_request_ids"] for r in batches) == [[FIRST], [SECOND]]
    assert sorted(r["gateway_request_id"] for r in singles) == [FIRST, SECOND]
    assert all(r["gateway_request_id"] is None for r in batches)
    assert current_request_id() is None


def test_verified_lab_read_in_batch_rejects_before_file_operation(audit, tmp_path, monkeypatch):
    from serving_runtime.audit_plugin import sys_audit
    def unexpected(*args):
        raise AssertionError("verified read must reject ambiguous scope before I/O")
    monkeypatch.setattr(sys_audit, "_read_verified_bytes", unexpected)
    with request_context("chatcmpl-" + FIRST):
        with active_batch_context(["chatcmpl-" + FIRST, "chatcmpl-" + SECOND]):
            with pytest.raises(RuntimeError, match="synchronous request auditing"):
                audited_read_bytes(tmp_path / "not-read.json", expected_sha256="1" * 64)

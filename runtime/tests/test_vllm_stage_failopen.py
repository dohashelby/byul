"""Fault injection at the vLLM stage AROUND boundary, without an engine or LAB effects."""

import asyncio
from types import SimpleNamespace

import pytest

from serving_runtime.audit_plugin import plugin
from serving_runtime.audit_plugin.context import WriterOptions


ENTRY_STEPS = ("ensure_healthy", "_extract_hook_request_ids", "input_extractor", "_digest_input",
               "net_key_extractor", "enter")
EXIT_STEPS = ("exit", "write_record")


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("step", ENTRY_STEPS + EXIT_STEPS)
@pytest.mark.parametrize("fail_closed", [False, True])
@pytest.mark.parametrize("engine_raises", [False, True])
def test_stage_audit_exception_preserves_engine_outcome(
    tmp_path, monkeypatch, asynchronous, step, fail_closed, engine_raises,
):
    result = object()
    audit_error = RuntimeError("synthetic audit failure")
    engine_error = ValueError("synthetic engine failure")
    calls = []

    def fail(*args, **kwargs):
        raise audit_error

    def original(*args, **kwargs):
        calls.append((args, kwargs))
        if engine_raises:
            raise engine_error
        return result

    async def original_async(*args, **kwargs):
        return original(*args, **kwargs)

    target = SimpleNamespace(run=original_async if asynchronous else original)
    options = WriterOptions(async_write=False, runtime_fail_closed=fail_closed)
    writer = plugin.AuditSpanWriter(tmp_path / "audit.jsonl", options=options)
    writer.slot_table = SimpleNamespace(enter=lambda *args: 1, exit=lambda *args, **kwargs: None, close=lambda: None)
    extractors = {"request_id_extractor": lambda *args, **kwargs: "test-request",
                  "input_extractor": lambda *args, **kwargs: "synthetic input",
                  "net_key_extractor": lambda *args, **kwargs: None}
    if step in {"input_extractor", "net_key_extractor"}:
        extractors[step] = fail
    elif step in {"ensure_healthy", "write_record"}:
        monkeypatch.setattr(writer, step, fail)
    elif step in {"enter", "exit"}:
        monkeypatch.setattr(writer.slot_table, step, fail)
    else:
        monkeypatch.setattr(plugin, step, fail)
    monkeypatch.setattr(plugin, "is_lab_inject_enabled", lambda: False)
    wrap = plugin.wrap_async_stage if asynchronous else plugin.wrap_sync_stage
    wrap(target, "run", "tokenize", writer, **extractors)

    def invoke():
        result = target.run("test-argument", option=True)
        return asyncio.run(result) if asynchronous else result

    try:
        expected_error = audit_error if fail_closed else engine_error if engine_raises else None
        if expected_error is None:
            assert invoke() is result
        else:
            with pytest.raises(type(expected_error)) as caught:
                invoke()
            assert caught.value is expected_error
        assert calls == ([] if fail_closed and step in ENTRY_STEPS else [(("test-argument",), {"option": True})])
        assert writer.health_status().get("vllm_hook_errors", 0) == (0 if fail_closed else 1)
    finally:
        writer.close()


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("stop_at", [None, "17-2", "17-3"])
def test_stage_lab_hooks_keep_order_and_exception_propagation(tmp_path, monkeypatch, asynchronous, stop_at):
    trace = []
    lab_error = RuntimeError("synthetic LAB result")

    def mark(name):
        trace.append(name)
        if stop_at == name:
            raise lab_error

    def lab_17_2(value, *, stage):
        assert value == "test-payload" and stage == "chat_template_render"
        mark("17-2")

    def lab_17_3(value):
        assert value == "test-payload"
        mark("17-3")

    def original(*args):
        mark("original")
        return "ok"

    async def original_async(*args):
        return original(*args)

    monkeypatch.setattr(plugin, "is_lab_inject_enabled", lambda: True)
    monkeypatch.setattr(plugin, "maybe_run_lab_17_2_injection", lab_17_2)
    monkeypatch.setattr(plugin, "maybe_run_lab_17_3_injection", lab_17_3)
    writer = plugin.AuditSpanWriter(tmp_path / "audit.jsonl", options=WriterOptions(async_write=False))
    writer.slot_table = SimpleNamespace(enter=lambda *args: mark("enter"),
                                         exit=lambda *args, **kwargs: mark("exit"), close=lambda: None)
    monkeypatch.setattr(writer, "write_record", lambda _span: mark("write"))
    target = SimpleNamespace(run=original_async if asynchronous else original)
    wrap = plugin.wrap_async_stage if asynchronous else plugin.wrap_sync_stage
    wrap(target, "run", "chat_template_render", writer)

    def invoke():
        result = target.run(object(), "test-payload")
        return asyncio.run(result) if asynchronous else result

    try:
        expected = ["enter", "17-2", "17-3", "original", "exit", "write"]
        if stop_at is None:
            assert invoke() == "ok"
        else:
            with pytest.raises(RuntimeError) as caught:
                invoke()
            assert caught.value is lab_error
            expected = expected[:expected.index(stop_at) + 1]
        assert trace == expected
        assert writer.health_status().get("vllm_hook_errors", 0) == 0
    finally:
        writer.close()


def test_vllm_hook_error_heartbeat_distinguishes_zero_and_absent(tmp_path, monkeypatch):
    from serving_runtime.observation.audit_health import collect_audit_writer_health

    writer = plugin.AuditSpanWriter(tmp_path / "audit.jsonl")
    try:
        assert "vllm_hook_errors" not in collect_audit_writer_health(tmp_path)
        for count in (0, 1):
            if count:
                writer.note_vllm_hook_error()
            loop = iter((False, True))
            monkeypatch.setattr(writer._heartbeat_stop, "wait", lambda _interval: next(loop))
            writer._heartbeat_loop(1)
            status = collect_audit_writer_health(tmp_path)
            assert status["writers"][0]["vllm_hook_errors"] == status["vllm_hook_errors"] == count
            assert status["dropped_spans"] == 0
    finally:
        writer.close()


@pytest.mark.parametrize("asynchronous", [False, True])
def test_shared_stage_wrapper_fails_open_with_non_vllm_writer(tmp_path, monkeypatch, asynchronous):
    result = object()

    def original():
        return result

    async def original_async():
        return original()

    def fail(_span):
        raise RuntimeError("synthetic shared writer failure")

    target = SimpleNamespace(run=original_async if asynchronous else original)
    writer = plugin.AuditSpanWriter(tmp_path / "audit.jsonl", options=WriterOptions(engine="sglang", async_write=False))
    try:
        assert "vllm_hook_errors" not in writer.health_status()
        monkeypatch.setattr(writer, "write_record", fail)
        monkeypatch.setattr(plugin, "is_lab_inject_enabled", lambda: False)
        wrap = plugin.wrap_async_stage if asynchronous else plugin.wrap_sync_stage
        wrap(target, "run", "tokenize", writer)
        actual = asyncio.run(target.run()) if asynchronous else target.run()
        assert actual is result
        assert writer.health_status()["vllm_hook_errors"] == 1
    finally:
        writer.close()

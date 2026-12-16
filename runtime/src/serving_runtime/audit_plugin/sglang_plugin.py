"""SGLang 0.5.23 general plugin using its per-process HookRegistry.

The same bounded audit writer and JSONL schemas as the vLLM plugin are used.
Only SGLang-generated lowercase UUID request IDs are bound to a request;
other IDs remain unassigned rather than creating an unverified attribution.
"""

from __future__ import annotations

import atexit
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterator, Mapping

from serving_runtime.audit_plugin.context import WriterOptions, request_context
from serving_runtime.audit_plugin.batch_history import MAX_MEMBERS, Membership, batch_window, sglang_members
from serving_runtime.audit_plugin.plugin import AuditSpan, AuditSpanWriter, rotation_settings
from serving_runtime.audit_plugin.process_setup import env_bool, resolve_process_log_path
from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable, resolve_process_slot_path
from serving_runtime.audit_plugin.sys_audit import (
    DEFAULT_ALLOWED_IMPORT_ROOTS,
    SysAuditCollector,
    active_batch_context,
    install_sys_audit_hook,
    uninstall_sys_audit_hook,
)
from serving_runtime.common.request_ids import validated_sglang_response_rid


_TOKENIZE_TARGET = "sglang.srt.managers.tokenizer_manager.TokenizerManager._tokenize_one_request"
_BATCH_TOKENIZE_TARGET = "sglang.srt.managers.tokenizer_manager.TokenizerManager._batch_tokenize_and_process"
_ACCEPT_TARGET = "sglang.srt.managers.scheduler.Scheduler.handle_generate_request"
_BATCH_TARGET = "sglang.srt.managers.scheduler.Scheduler.run_batch"
_REGISTER_LOCK = threading.Lock()
_REGISTERED_WRITER: _SGLangAuditWriter | None = None
_REGISTERED_PID: int | None = None
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _request_id(value: object) -> str | None:
    return validated_sglang_response_rid(value)


def _batch_members(batch):
    reqs = getattr(batch, "reqs", None)
    if not isinstance(reqs, (list, tuple)):
        return Membership()
    return sglang_members([getattr(req, "rid", None) for req in reqs[:MAX_MEMBERS]], len(reqs))


class _SGLangAuditWriter(AuditSpanWriter):
    sglang_hook_errors = 0

    def note_hook_error(self) -> None:
        with self._lock:
            self.sglang_hook_errors += 1

    def write_event_deferred(self, serializer: Callable[[Any], str], payload: Any) -> bool:
        # Batch hooks emit sys.audit events through this path, without per-request spans.
        return bool(_audit_step(self, super().write_event_deferred, serializer, payload))


def _audit_step(writer: _SGLangAuditWriter, action: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
    try:
        return action(*args, **kwargs)
    except Exception:
        if writer.runtime_fail_closed:
            raise
        writer.note_hook_error()
        return None


@contextmanager
def _audit_context(writer: _SGLangAuditWriter, factory: Callable[..., Any], *args: Any) -> Iterator[None]:
    stack = ExitStack()
    _audit_step(writer, lambda: stack.enter_context(factory(*args)))
    try:
        yield
    finally:
        _audit_step(writer, stack.close)


@contextmanager
def _request_stage(writer: _SGLangAuditWriter, stage: str, rid: str | None) -> Iterator[None]:
    _audit_step(writer, writer.ensure_healthy)
    timing = _audit_step(writer, lambda: (
        datetime.now(timezone.utc).isoformat(), time.monotonic_ns(), time.thread_time_ns(),
    ))
    slot_table = writer.slot_table
    with request_context(rid, stage=stage) as frame:
        slot_idx = _audit_step(writer, slot_table.enter, stage, rid) if slot_table is not None else None
        outcome, error_type = "ok", None
        try:
            yield
        except BaseException as exc:
            outcome, error_type = "error", type(exc).__name__
            raise
        finally:
            if slot_table is not None:
                _audit_step(writer, slot_table.exit, slot_idx, stage, rid, outcome=outcome)
            if timing is not None:
                start_wall, start_mono, start_cpu = timing
                _audit_step(writer, lambda: writer.write_record(AuditSpan(
                    stage=stage, request_id=rid, stage_id=frame.stage_id, parent_stage_id=frame.parent_stage_id,
                    start_mono_ns=start_mono, end_mono_ns=time.monotonic_ns(),
                    start_wall=start_wall, end_wall=datetime.now(timezone.utc).isoformat(),
                    outcome=outcome, error_type=error_type,
                    input_bytes=0, input_sha256=_EMPTY_SHA256,
                    cpu_ns=max(0, time.thread_time_ns() - start_cpu),
                )))


def _register_hooks(writer: _SGLangAuditWriter) -> None:
    # Import only when SGLang loads this official general-plugin entry point.
    from sglang.srt.plugins.hook_registry import HookRegistry, HookType

    async def tokenize(original: Callable[..., Any], manager: Any, obj: Any, *args: Any, **kwargs: Any) -> Any:
        rid = _audit_step(writer, lambda: _request_id(getattr(obj, "rid", None)))
        with _request_stage(writer, "tokenize", rid):
            return await original(manager, obj, *args, **kwargs)

    async def tokenize_batch(
        original: Callable[..., Any], manager: Any, batch_size: int, obj: Any,
        *args: Any, **kwargs: Any,
    ) -> Any:
        with batch_window(writer, "sglang_batch_tokenize",
                          lambda: sglang_members(getattr(obj, "rid", None), batch_size)) as ids:
            with _audit_context(writer, active_batch_context, ids):
                return await original(manager, batch_size, obj, *args, **kwargs)

    def accept(original: Callable[..., Any], scheduler: Any, recv_req: Any, *args: Any, **kwargs: Any) -> Any:
        rid = _audit_step(writer, lambda: _request_id(getattr(recv_req, "rid", None)))
        with _request_stage(writer, "scheduler_accept", rid):
            return original(scheduler, recv_req, *args, **kwargs)

    def run_batch(original: Callable[..., Any], scheduler: Any, batch: Any, *args: Any, **kwargs: Any) -> Any:
        with batch_window(writer, "sglang_run_batch", lambda: _batch_members(batch)) as ids:
            with _audit_context(writer, active_batch_context, ids):
                return original(scheduler, batch, *args, **kwargs)

    HookRegistry.register(_TOKENIZE_TARGET, tokenize, HookType.AROUND)
    HookRegistry.register(_BATCH_TOKENIZE_TARGET, tokenize_batch, HookType.AROUND)
    HookRegistry.register(_ACCEPT_TARGET, accept, HookType.AROUND)
    HookRegistry.register(_BATCH_TARGET, run_batch, HookType.AROUND)


def reset_registered_plugin() -> None:
    """Release the process-local writer; useful for mock-flow tests."""
    global _REGISTERED_WRITER, _REGISTERED_PID
    uninstall_sys_audit_hook()
    with _REGISTER_LOCK:
        writer = _REGISTERED_WRITER
        _REGISTERED_WRITER = None
        _REGISTERED_PID = None
    if writer is not None:
        writer.close()


def register(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Register process-local audit collectors and SGLang HookRegistry hooks."""
    global _REGISTERED_WRITER, _REGISTERED_PID
    env = os.environ if environ is None else environ
    log_path_raw = (env.get("BYUL_AUDIT_LOG_PATH") or "").strip()
    if not log_path_raw:
        raise RuntimeError("BYUL_AUDIT_LOG_PATH is required for SGLang byul_audit")
    pid = os.getpid()
    path = resolve_process_log_path(log_path_raw, role=env.get("BYUL_AUDIT_PROCESS_ROLE"), pid=pid)
    with _REGISTER_LOCK:
        if _REGISTERED_WRITER is not None and _REGISTERED_PID == pid:
            return {"plugin": "byul_audit", "engine": "sglang", "status": "already_registered"}
        max_bytes, backup_count = rotation_settings(env)
        writer = _SGLangAuditWriter(path, max_bytes=max_bytes, backup_count=backup_count, options=WriterOptions(
            engine="sglang", plugin_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            pod_uid=env.get("BYUL_AUDIT_POD_UID") or env.get("POD_UID"),
            runtime_fail_closed=env_bool(env, "BYUL_AUDIT_RUNTIME_FAIL_CLOSED", False),
            async_write=env_bool(env, "BYUL_AUDIT_ASYNC_WRITE", True),
        ))
        _REGISTERED_WRITER, _REGISTERED_PID = writer, pid
    try:
        slot_path = resolve_process_slot_path(log_path_raw, role=env.get("BYUL_AUDIT_PROCESS_ROLE"), pid=pid)
        writer.slot_table = SyncStageSlotTable(
            slot_path, engine="sglang", plugin_sha256=writer.plugin_sha256,
            pod_uid=writer.pod_uid, writer=writer,
            container_name=env.get("BYUL_AUDIT_CONTAINER_NAME"),
        )
        collector = SysAuditCollector(
            writer, pod_uid=writer.pod_uid,
            allowed_import_roots=DEFAULT_ALLOWED_IMPORT_ROOTS | frozenset({"sglang"}),
        )
        install_sys_audit_hook(collector)
        _register_hooks(writer)
        writer.start_heartbeat()
        atexit.register(reset_registered_plugin)
    except Exception:
        reset_registered_plugin()
        raise
    return {"plugin": "byul_audit", "engine": "sglang", "status": "registered"}

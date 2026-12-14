"""Engine-side audit plugin prototype for request-to-event attribution.

Uses only the Python standard library so it can run inside minimal vLLM
containers without extra dependencies. Records only stage metadata, thread/PID,
monotonic & wall-clock bounds, outcome/exception class, and input length/SHA-256
(never prompt text, tool arguments, URL queries, or media bytes).
"""

from __future__ import annotations

from contextlib import contextmanager
import atexit
import contextvars
from dataclasses import dataclass
from datetime import datetime, timezone
import functools
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import queue
import threading
import time
from typing import Any, Callable, Iterator, Mapping, TextIO
from uuid import uuid4


from serving_runtime.audit_plugin.context import (
    AUDIT_SCHEMA_VERSION,
    PLUGIN_VERSION,
    WriterOptions,
    current_request_id,
    gateway_request_id as _gateway_request_id,
    request_context,
    stage_cpu_accumulator,
)
from serving_runtime.audit_plugin.lab_adapter import (
    is_lab_inject_enabled, maybe_run_lab_17_2_injection, maybe_run_lab_17_3_injection,
)
from serving_runtime.audit_plugin.dependencies import start_dependency_monitor
from serving_runtime.audit_plugin.process_setup import (
    infer_process_role,
    env_bool as _env_bool,
    install_aux_collectors as _install_aux_collectors,
    resolve_process_log_path as resolve_process_log_path,
)
from serving_runtime.observation.audit_health import (
    AUDIT_HEARTBEAT_INTERVAL_S, AUDIT_HEARTBEAT_OPTIONAL_COUNTERS, AUDIT_HEARTBEAT_SCHEMA, AUDIT_HEARTBEAT_SUFFIX,
    AUDIT_SPAN_LOSS_KIND, AUDIT_SPAN_LOSS_SCHEMA,
)
from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic


def compute_file_sha256(path: str | Path) -> str:
    """Return the lowercase SHA-256 hex digest of a file."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest_input(value: object) -> tuple[int, str]:
    """Return (byte_length, sha256_hex) without ever returning raw content."""
    if value is None:
        return 0, hashlib.sha256(b"").hexdigest()
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8", errors="replace")
    else:
        try:
            raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode(
                "utf-8", errors="replace"
            )
        except Exception:
            raw = repr(type(value).__name__).encode("utf-8")
    return len(raw), hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class AuditSpan:
    stage: str
    request_id: str | None
    start_mono_ns: int
    end_mono_ns: int
    start_wall: str
    end_wall: str
    outcome: str
    error_type: str | None = None
    input_bytes: int = 0
    input_sha256: str | None = None
    net_key: dict[str, Any] | None = None
    external_request_id: str | None = None
    cpu_ns: int | None = None


def rotation_settings(environ: Mapping[str, str]) -> tuple[int, int]:
    try:
        size = int(environ.get("BYUL_AUDIT_MAX_BYTES", str(32 * 1024 * 1024)))
        backups = int(environ.get("BYUL_AUDIT_BACKUP_COUNT", "3"))
    except ValueError as exc:
        raise ValueError("audit rotation settings must be integers") from exc
    if size <= 0 or backups < 0:
        raise ValueError("audit rotation requires positive max bytes and nonnegative backup count")
    return size, backups


class AuditSpanWriter:
    """Thread-safe rotating JSONL writer for engine audit spans.

    By default (``async_write=True``), ``write_span`` enqueues a span into a
    bounded in-memory queue and returns in microseconds so the vLLM asyncio
    event loop is never blocked by disk I/O or log rotation. A dedicated
    background thread drains batches to a persistent file handle and tracks
    file size in memory (no per-span ``open``/``stat`` syscalls).
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int | None = None,
        backup_count: int | None = None,
        max_queue_size: int = 8192,
        options: WriterOptions | None = None,
    ) -> None:
        if max_bytes is None or backup_count is None:
            configured_bytes, configured_backups = rotation_settings(os.environ)
            max_bytes = configured_bytes if max_bytes is None else max_bytes
            backup_count = configured_backups if backup_count is None else backup_count
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if backup_count < 0:
            raise ValueError("backup_count must be non-negative")
        if max_queue_size <= 0:
            raise ValueError("max_queue_size must be positive")
        opts = options or WriterOptions()
        self.path = Path(path)
        self.engine = opts.engine
        self.pod_uid = opts.pod_uid or os.environ.get("BYUL_AUDIT_POD_UID") or os.environ.get("POD_UID")
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.plugin_sha256 = opts.plugin_sha256 or compute_file_sha256(__file__)
        self.runtime_fail_closed = opts.runtime_fail_closed
        self.async_write = opts.async_write
        self._batch_size = max(1, opts.batch_size)
        self._lock = threading.Lock()
        self.dropped_spans = 0
        self._unreported_drops = 0
        self._first_drop_at: str | None = None
        self._last_drop_at: str | None = None
        self.written_spans = 0
        self.rotation_count = 0
        self.rotation_generation = uuid4().hex
        if self.engine == "vllm":
            self.vllm_hook_errors = 0
        self.slot_table: Any = None
        self.memory_sampler: Any = None
        self.dependency_monitor: Any = None
        self._unhealthy_error: str | None = None
        self._closed = False
        self._heartbeat_stop = threading.Event()
        self._heartbeat_worker: threading.Thread | None = None
        # Fail-closed at startup: verify output directory and file can be opened.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh: TextIO = open(self.path, "a", encoding="utf-8")
        os.fchmod(self._fh.fileno(), 0o640)
        self._current_bytes = self.path.stat().st_size if self.path.exists() else 0

        self._queue: queue.Queue[str | None] | None = None
        self._worker: threading.Thread | None = None
        if self.async_write:
            self._queue = queue.Queue(maxsize=max_queue_size)
            self._worker = threading.Thread(
                target=self._drain_loop,
                name="byul-audit-writer",
                daemon=True,
            )
            self._worker.start()

    def __enter__(self) -> "AuditSpanWriter":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _rotate_locked(self) -> None:
        if self._current_bytes < self.max_bytes:
            return
        self._fh.flush()
        self._fh.close()
        if self.backup_count == 0:
            self.path.unlink(missing_ok=True)
        else:
            for idx in range(self.backup_count - 1, 0, -1):
                src = Path(f"{self.path}.{idx}")
                dst = Path(f"{self.path}.{idx + 1}")
                if src.exists():
                    src.replace(dst)
            if self.path.exists():
                self.path.replace(Path(f"{self.path}.1"))
        self._fh = open(self.path, "a", encoding="utf-8")
        os.fchmod(self._fh.fileno(), 0o640)
        self._current_bytes = 0
        self.rotation_count += 1

    def _write_lines_locked(self, lines: list[str], *, count_spans: bool = True) -> None:
        for line in lines:
            self._rotate_locked()
            self._fh.write(line)
            self._current_bytes += len(line.encode("utf-8"))
            if count_spans:
                self.written_spans += 1
        self._fh.flush()

    def _note_drops_locked(self, count: int) -> None:
        self.dropped_spans += count
        self._unreported_drops += count
        stamp = _utc_iso_now()
        self._first_drop_at = min(self._first_drop_at or stamp, stamp)
        self._last_drop_at = max(self._last_drop_at or stamp, stamp)

    def _write_drop_report_locked(self) -> None:
        if not self._unreported_drops:
            return
        row = {
            "schema_version": AUDIT_SPAN_LOSS_SCHEMA, "record_kind": AUDIT_SPAN_LOSS_KIND,
            "pid": os.getpid(), "pod_uid": self.pod_uid, "dropped_spans": self._unreported_drops,
            "start_wall": self._first_drop_at, "end_wall": self._last_drop_at,
        }
        try:
            self._write_lines_locked([json.dumps(row, separators=(",", ":")) + "\n"], count_spans=False)
        except OSError:
            return  # Keep the same loss range pending while storage is unavailable.
        self._unreported_drops = 0
        self._first_drop_at = self._last_drop_at = None

    @property
    def healthy(self) -> bool:
        with self._lock:
            return self._unhealthy_error is None

    def health_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "healthy": self._unhealthy_error is None,
                "unhealthy_error": self._unhealthy_error,
                "dropped_spans": self.dropped_spans,
                "written_spans": self.written_spans,
                "runtime_fail_closed": self.runtime_fail_closed,
                "rotation_max_bytes": self.max_bytes,
                "rotation_backup_count": self.backup_count,
                **{key: getattr(self, key) for key in AUDIT_HEARTBEAT_OPTIONAL_COUNTERS
                   if hasattr(self, key)},
            }

    def start_heartbeat(self, interval_s: float = AUDIT_HEARTBEAT_INTERVAL_S) -> None:
        if interval_s <= 0:
            raise ValueError("audit heartbeat interval must be positive")
        with self._lock:
            if self._closed or self._heartbeat_worker is not None:
                return
            self._heartbeat_worker = threading.Thread(
                target=self._heartbeat_loop, args=(interval_s,), name="byul-audit-heartbeat", daemon=True,
            )
            self._heartbeat_worker.start()

    def _heartbeat_loop(self, interval_s: float) -> None:
        pod_key = hashlib.sha256(self.pod_uid.encode()).hexdigest()[:16] if self.pod_uid else "local"
        path = self.path.with_name(f"{self.path.stem[:80]}.{pod_key}{AUDIT_HEARTBEAT_SUFFIX}")
        while not self._heartbeat_stop.wait(interval_s):
            with self._lock:
                self._write_drop_report_locked()
            status = self.health_status()
            document = {
                "schema_version": AUDIT_HEARTBEAT_SCHEMA, "updated_at": _utc_iso_now(),
                "pid": os.getpid(), "pod_uid": self.pod_uid, "healthy": status["healthy"],
                "dropped_spans": status["dropped_spans"], "written_spans": status["written_spans"],
                "rotation_max_bytes": status["rotation_max_bytes"],
                "rotation_backup_count": status["rotation_backup_count"],
                "rotation_generation": self.rotation_generation,
                **{key: status[key] for key in AUDIT_HEARTBEAT_OPTIONAL_COUNTERS if key in status},
            }
            if self.dependency_monitor is not None:
                document["dependencies"] = self.dependency_monitor.snapshot(self.write_event)
            try:
                write_atomic(
                    path, json.dumps(document, separators=(",", ":")).encode() + b"\n",
                    options=AtomicWriteOptions(mkstemp=True, final_mode=0o640, cleanup_after_close_error=True),
                )
            except OSError:
                # Keep the last successful timestamp. The reader exposes an
                # absent or stale heartbeat as unavailable, never as zero.
                pass

    def note_vllm_hook_error(self) -> None:
        with self._lock:
            self.vllm_hook_errors = getattr(self, "vllm_hook_errors", 0) + 1

    def ensure_healthy(self) -> None:
        if not self.runtime_fail_closed:
            return
        with self._lock:
            err = self._unhealthy_error
        if err is not None:
            raise OSError(f"audit writer unhealthy: {err}")

    def _drain_loop(self) -> None:
        assert self._queue is not None
        q = self._queue
        while True:
            first = q.get()
            if first is None:
                q.task_done()
                return
            batch = [first]
            stop_after = False
            for _ in range(self._batch_size - 1):
                try:
                    nxt = q.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    stop_after = True
                    break
                batch.append(nxt)
            try:
                lines = [item[0](item[1]) if isinstance(item, tuple) else item for item in batch]
                with self._lock:
                    self._write_lines_locked(lines)
            except Exception as exc:
                with self._lock:
                    self._note_drops_locked(len(batch))
                    if self._unhealthy_error is None:
                        self._unhealthy_error = f"{type(exc).__name__}: {exc}"
            finally:
                for _ in range(len(batch)):
                    q.task_done()
                if stop_after:
                    q.task_done()
            if stop_after:
                return

    def flush(self, timeout: float = 2.0) -> None:
        """Wait for queued spans to be written to disk."""
        if self._queue is not None:
            deadline = time.monotonic() + timeout
            while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
                time.sleep(0.002)
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()

    def close(self) -> None:
        """Flush pending spans and close the persistent file handle."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._heartbeat_stop.set()
        if self._heartbeat_worker is not None:
            self._heartbeat_worker.join(timeout=1.0)
        if self._queue is not None and self._worker is not None:
            try:
                self._queue.put(None, timeout=1.0)
            except queue.Full:
                pass
            self._worker.join(timeout=2.0)
        if self.memory_sampler is not None:
            self.memory_sampler.stop()
            self.memory_sampler = None
        with self._lock:
            if not self._fh.closed:
                if self._heartbeat_worker is not None:
                    self._write_drop_report_locked()
                self._fh.flush()
                self._fh.close()
        if self.slot_table is not None:
            self.slot_table.close()
            self.slot_table = None

    def write_record(self, span: AuditSpan) -> bool:
        if self.runtime_fail_closed:
            with self._lock:
                unhealthy = self._unhealthy_error
                if unhealthy is not None:
                    self._note_drops_locked(1)
            if unhealthy is not None:
                raise OSError(f"audit writer unhealthy: {unhealthy}")
        ext_req_id = span.external_request_id
        if ext_req_id is None and isinstance(span.request_id, str) and span.request_id.startswith(("chatcmpl-", "cmpl-")):
            ext_req_id = span.request_id
        record: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "engine": self.engine,
            "plugin_version": PLUGIN_VERSION,
            "plugin_sha256": self.plugin_sha256,
            "request_id": span.request_id,
            "external_request_id": ext_req_id,
            "gateway_request_id": (
                None if self.engine == "sglang"
                else _gateway_request_id(span.request_id, explicit_external_id=ext_req_id)
            ),
            "stage": span.stage,
            "pod_uid": self.pod_uid,
            "pid": os.getpid(),
            "tid": threading.get_native_id(),
            "start_mono_ns": span.start_mono_ns,
            "end_mono_ns": span.end_mono_ns,
            "cpu_ns": span.cpu_ns,
            "start_wall": span.start_wall,
            "end_wall": span.end_wall,
            "outcome": span.outcome,
            "error_type": span.error_type,
            "input_bytes": span.input_bytes,
            "input_sha256": span.input_sha256,
            "net_key": dict(span.net_key) if span.net_key is not None else None,
        }
        if span.stage == "grammar_compile": record["elapsed_ns"] = max(0, span.end_mono_ns - span.start_mono_ns)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        return self._enqueue_line(line)

    def write_event(self, record: dict[str, Any]) -> bool:
        """Write an arbitrary pre-sanitized audit event JSONL record through the bounded writer."""
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        return self._enqueue_line(line)

    def write_event_deferred(self, serializer: Callable[[Any], str], payload: Any) -> bool:
        """Enqueue raw event payload so JSON serialization runs on the background writer thread."""
        if self._queue is not None:
            if self.runtime_fail_closed:
                self.ensure_healthy()
            try:
                self._queue.put_nowait((serializer, payload))
                return True
            except queue.Full:
                with self._lock:
                    self._note_drops_locked(1)
                if self.runtime_fail_closed:
                    raise OSError("audit span queue is full")
                return False
        return self._enqueue_line(serializer(payload))

    def _enqueue_line(self, line: str) -> bool:
        if self.runtime_fail_closed:
            self.ensure_healthy()
        if self._queue is not None:
            try:
                self._queue.put_nowait(line)
                return True
            except queue.Full:
                with self._lock:
                    self._note_drops_locked(1)
                if self.runtime_fail_closed:
                    raise OSError("audit span queue is full")
                return False
        try:
            with self._lock:
                self._write_lines_locked([line])
            return True
        except OSError as exc:
            with self._lock:
                self._note_drops_locked(1)
                if self._unhealthy_error is None:
                    self._unhealthy_error = f"{type(exc).__name__}: {exc}"
            if self.runtime_fail_closed:
                raise
            return False

    def write_span(
        self,
        *,
        stage: str,
        request_id: str | None,
        start_mono_ns: int,
        end_mono_ns: int,
        start_wall: str,
        end_wall: str,
        outcome: str = "ok",
    ) -> bool:
        return self.write_record(
            AuditSpan(
                stage=stage,
                request_id=request_id,
                start_mono_ns=start_mono_ns,
                end_mono_ns=end_mono_ns,
                start_wall=start_wall,
                end_wall=end_wall,
                outcome=outcome,
            )
        )


@dataclass(frozen=True)
class HookSpec:
    target: Any
    attr_name: str
    stage: str
    input_extractor: Callable[..., object] | None = None
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None
    request_id_extractor: Callable[..., str | None] | None = None


@dataclass(frozen=True)
class InstallReport:
    plugin_version: str
    plugin_sha256: str
    hooked_stages: tuple[str, ...]
    skipped_stages: tuple[str, ...]


def _extract_hook_request_ids(
    extractor: Callable[..., Any] | None,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[str | None, str | None]:
    extracted = extractor(*args, **kwargs) if extractor is not None else None
    if isinstance(extracted, tuple) and len(extracted) == 2:
        req_id, ext_id = extracted
        return (req_id or current_request_id()), (ext_id if isinstance(ext_id, str) and ext_id else None)
    return (extracted if isinstance(extracted, str) and extracted else current_request_id()), None


_UNOBSERVED_STAGE_INPUT = object()


def _vllm_audit_step(
    writer: AuditSpanWriter, action: Callable[..., Any], /, *args: Any, fallback: Any = None, **kwargs: Any,
) -> Any:
    try:
        return action(*args, **kwargs)
    except Exception:
        if writer.runtime_fail_closed:
            raise
        writer.note_vllm_hook_error()
        return fallback


def _vllm_stage_inputs(writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor):
    _vllm_audit_step(writer, writer.ensure_healthy)
    req_id, ext_req_id = _vllm_audit_step(
        writer, _extract_hook_request_ids, request_id_extractor, args, kwargs, fallback=(None, None),
    )
    raw_input = (
        _vllm_audit_step(writer, lambda: input_extractor(*args, **kwargs), fallback=_UNOBSERVED_STAGE_INPUT)
        if input_extractor is not None else None
    )
    if raw_input is _UNOBSERVED_STAGE_INPUT:
        raw_input, in_bytes, in_hash = None, 0, None
    else:
        in_bytes, in_hash = _vllm_audit_step(writer, _digest_input, raw_input, fallback=(0, None))
    net_key = (
        _vllm_audit_step(writer, lambda: net_key_extractor(*args, **kwargs))
        if net_key_extractor is not None else None
    )
    return req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key


def wrap_sync_stage(
    target: Any,
    attr_name: str,
    stage: str,
    writer: AuditSpanWriter,
    *,
    input_extractor: Callable[..., object] | None = None,
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None,
    request_id_extractor: Callable[..., Any] | None = None,
) -> bool:
    """Idempotently wrap a synchronous function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key = _vllm_stage_inputs(
            writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor,
        )
        start_wall = _utc_iso_now()
        start_mono = time.monotonic_ns()
        start_cpu = time.thread_time_ns()
        slot_table = writer.slot_table
        slot_idx = (
            _vllm_audit_step(writer, slot_table.enter, stage, req_id, ext_req_id) if slot_table is not None else None
        )
        if is_lab_inject_enabled():
            # Keep audit-input extraction separate from the LAB marker check.
            lab_payload = raw_input if stage not in {"chat_template_render", "tokenize", "grammar_compile"} else None
            if lab_payload is None:
                lab_payload = args[1] if len(args) > 1 else kwargs
            maybe_run_lab_17_2_injection(lab_payload, stage=stage)
            if stage == "chat_template_render":
                maybe_run_lab_17_3_injection(lab_payload)
        outcome = "ok"
        error_type: str | None = None
        try:
            return original(*args, **kwargs)
        except BaseException as exc:
            outcome = "error"
            error_type = type(exc).__name__
            raise
        finally:
            if slot_table is not None:
                _vllm_audit_step(writer, slot_table.exit, slot_idx, stage, req_id, ext_req_id, outcome=outcome)
            end_cpu = time.thread_time_ns()
            end_mono = time.monotonic_ns()
            end_wall = _utc_iso_now()
            _vllm_audit_step(
                writer, writer.write_record,
                AuditSpan(
                    stage=stage, request_id=req_id, start_mono_ns=start_mono, end_mono_ns=end_mono,
                    start_wall=start_wall, end_wall=end_wall, outcome=outcome, error_type=error_type,
                    input_bytes=in_bytes, input_sha256=in_hash, net_key=net_key,
                    external_request_id=ext_req_id, cpu_ns=max(0, end_cpu - start_cpu),
                )
            )

    wrapped._byul_audit_wrapped = True  # type: ignore[attr-defined]
    wrapped._byul_audit_original = original  # type: ignore[attr-defined]
    setattr(target, attr_name, wrapped)
    return True


def wrap_async_stage(
    target: Any,
    attr_name: str,
    stage: str,
    writer: AuditSpanWriter,
    *,
    input_extractor: Callable[..., object] | None = None,
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None,
    request_id_extractor: Callable[..., Any] | None = None,
) -> bool:
    """Idempotently wrap an async coroutine function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key = _vllm_stage_inputs(
            writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor,
        )
        start_wall = _utc_iso_now()
        start_mono = time.monotonic_ns()
        slot_table = writer.slot_table
        slot_idx = (
            _vllm_audit_step(writer, slot_table.enter, stage, req_id, ext_req_id) if slot_table is not None else None
        )
        if is_lab_inject_enabled():
            # Keep audit-input extraction separate from the LAB marker check.
            lab_payload = raw_input if stage not in {"chat_template_render", "tokenize", "grammar_compile"} else None
            if lab_payload is None:
                lab_payload = args[1] if len(args) > 1 else kwargs
            maybe_run_lab_17_2_injection(lab_payload, stage=stage)
            if stage == "chat_template_render":
                maybe_run_lab_17_3_injection(lab_payload)
        outcome = "ok"
        error_type: str | None = None
        cpu_ns: int | None = None
        try:
            with stage_cpu_accumulator() as cpu_acc:
                try:
                    return await original(*args, **kwargs)
                finally:
                    cpu_ns = cpu_acc.total_ns if cpu_acc.samples > 0 else None
        except BaseException as exc:
            outcome = "error"
            error_type = type(exc).__name__
            raise
        finally:
            if slot_table is not None:
                _vllm_audit_step(writer, slot_table.exit, slot_idx, stage, req_id, ext_req_id, outcome=outcome)
            end_mono = time.monotonic_ns()
            end_wall = _utc_iso_now()
            _vllm_audit_step(
                writer, writer.write_record,
                AuditSpan(
                    stage=stage, request_id=req_id, start_mono_ns=start_mono, end_mono_ns=end_mono,
                    start_wall=start_wall, end_wall=end_wall, outcome=outcome, error_type=error_type,
                    input_bytes=in_bytes, input_sha256=in_hash, net_key=net_key,
                    external_request_id=ext_req_id, cpu_ns=cpu_ns,
                )
            )

    wrapped._byul_audit_wrapped = True  # type: ignore[attr-defined]
    wrapped._byul_audit_original = original  # type: ignore[attr-defined]
    setattr(target, attr_name, wrapped)
    return True


def install_audit_hooks(
    specs: list[HookSpec] | tuple[HookSpec, ...],
    writer: AuditSpanWriter,
    *,
    fail_closed_startup: bool = True,
    slot_table: Any = None,
) -> InstallReport:
    """Install sync/async audit hooks across target engine classes or modules."""
    if slot_table is not None:
        writer.slot_table = slot_table
    hooked: list[str] = []
    skipped: list[str] = []
    for spec in specs:
        original = getattr(spec.target, spec.attr_name, None)
        if original is None or not callable(original):
            if fail_closed_startup:
                raise RuntimeError(f"required audit hook missing: {spec.stage} ({spec.attr_name})")
            skipped.append(spec.stage)
            continue
        if inspect.iscoroutinefunction(original):
            installed = wrap_async_stage(
                spec.target,
                spec.attr_name,
                spec.stage,
                writer,
                input_extractor=spec.input_extractor,
                net_key_extractor=spec.net_key_extractor,
                request_id_extractor=spec.request_id_extractor,
            )
        else:
            installed = wrap_sync_stage(
                spec.target,
                spec.attr_name,
                spec.stage,
                writer,
                input_extractor=spec.input_extractor,
                net_key_extractor=spec.net_key_extractor,
                request_id_extractor=spec.request_id_extractor,
            )
        if installed:
            hooked.append(spec.stage)
        else:
            skipped.append(spec.stage)
    return InstallReport(
        plugin_version=PLUGIN_VERSION,
        plugin_sha256=writer.plugin_sha256,
        hooked_stages=tuple(hooked),
        skipped_stages=tuple(skipped),
    )


def verify_plugin_baseline(
    *,
    expected_sha256: str,
    observed_sha256: str | None,
    vllm_plugins_env: str | None,
    required_plugin: str = "byul_audit",
) -> dict[str, Any]:
    """Compare observed audit plugin identity & VLLM_PLUGINS allowlist against baseline."""
    reasons: list[str] = []
    if vllm_plugins_env is None:
        reasons.append("vllm_plugins_not_allowlisted")
    else:
        configured = [item.strip() for item in vllm_plugins_env.split(",") if item.strip()]
        if required_plugin not in configured:
            reasons.append("audit_plugin_not_in_allowlist")
    if not observed_sha256:
        reasons.append("audit_plugin_sha256_missing")
    elif observed_sha256 != expected_sha256:
        reasons.append("audit_plugin_sha256_mismatch")
    return {
        "ok": not reasons,
        "drift_detected": bool(reasons),
        "reasons": reasons,
        "expected_sha256": expected_sha256,
        "observed_sha256": observed_sha256,
    }


_REGISTERED_LOCK = threading.Lock()
_REGISTERED_WRITER: AuditSpanWriter | None = None

def _resolve_vllm_hook_specs(fail_closed_startup: bool) -> list[HookSpec]:
    from serving_runtime.audit_plugin.vllm_hooks import resolve_vllm_stage_hook_specs

    return resolve_vllm_stage_hook_specs(HookSpec, fail_closed_startup=fail_closed_startup)


def reset_registered_plugin() -> None:
    """Close and clear the process-global writer registered by register() (for tests)."""
    from serving_runtime.audit_plugin.sys_audit import uninstall_sys_audit_hook

    uninstall_sys_audit_hook()
    global _REGISTERED_WRITER
    with _REGISTERED_LOCK:
        writer = _REGISTERED_WRITER
        _REGISTERED_WRITER = None
    if writer is not None:
        writer.close()


def register(
    environ: Mapping[str, str] | None = None,
    *,
    specs: list[HookSpec] | tuple[HookSpec, ...] | None = None,
) -> dict[str, Any]:
    """vLLM general_plugins entry point discovered via VLLM_PLUGINS=byul_audit.

    Reads BYUL_AUDIT_* environment variables, initializes AuditSpanWriter, and
    installs audit hooks. Fails closed at startup if required configuration or
    hook targets are missing.
    """
    global _REGISTERED_WRITER
    env = os.environ if environ is None else environ
    log_path_raw = (env.get("BYUL_AUDIT_LOG_PATH") or "").strip()
    if not log_path_raw:
        raise RuntimeError("BYUL_AUDIT_LOG_PATH is required for byul_audit plugin")
    process_log_path = resolve_process_log_path(log_path_raw, role=env.get("BYUL_AUDIT_PROCESS_ROLE"))
    fail_closed_startup = _env_bool(env, "BYUL_AUDIT_FAIL_CLOSED_STARTUP", True)
    runtime_fail_closed = _env_bool(env, "BYUL_AUDIT_RUNTIME_FAIL_CLOSED", False)
    async_write = _env_bool(env, "BYUL_AUDIT_ASYNC_WRITE", True)
    engine = (env.get("BYUL_AUDIT_ENGINE") or "vllm").strip() or "vllm"
    max_bytes, backup_count = rotation_settings(env)

    hook_specs = list(specs) if specs is not None else _resolve_vllm_hook_specs(fail_closed_startup)
    if fail_closed_startup and not hook_specs:
        raise RuntimeError("no audit hook targets resolved for byul_audit plugin")

    with _REGISTERED_LOCK:
        writer = _REGISTERED_WRITER
        if writer is not None:
            if writer.path != Path(process_log_path):
                raise RuntimeError("audit writer path changed; restart the engine process")
            if (writer.runtime_fail_closed, writer.async_write, writer.engine, writer.max_bytes, writer.backup_count) != (
                runtime_fail_closed, async_write, engine, max_bytes, backup_count,
            ):
                raise RuntimeError("audit writer configuration changed; restart the engine process")
        if writer is None:
            writer = AuditSpanWriter(
                process_log_path,
                max_bytes=max_bytes,
                backup_count=backup_count,
                options=WriterOptions(
                    engine=engine,
                    pod_uid=env.get("BYUL_AUDIT_POD_UID") or env.get("POD_UID"),
                    runtime_fail_closed=runtime_fail_closed,
                    async_write=async_write,
                ),
            )
            _REGISTERED_WRITER = writer
            atexit.register(reset_registered_plugin)
    try:
        slot_table = _install_aux_collectors(env, writer, log_path_raw, engine)
        report = install_audit_hooks(
            hook_specs,
            writer,
            fail_closed_startup=fail_closed_startup,
            slot_table=slot_table,
        )
        if writer.dependency_monitor is None:
            start_dependency_monitor(writer, env, role=infer_process_role(env.get("BYUL_AUDIT_PROCESS_ROLE")))
        writer.start_heartbeat()
    except Exception:
        reset_registered_plugin()
        raise
    return {
        "plugin": "byul_audit",
        "plugin_version": report.plugin_version,
        "plugin_sha256": report.plugin_sha256,
        "status": "registered",
        "log_path": str(process_log_path),
        "hooked_stages": list(report.hooked_stages),
        "skipped_stages": list(report.skipped_stages),
    }

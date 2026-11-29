"""Engine-side audit plugin prototype for request-to-event attribution.

Uses only the Python standard library so it can run inside minimal vLLM
containers without extra dependencies. Records only stage metadata, thread/PID,
monotonic & wall-clock bounds, outcome/exception class, and input length/SHA-256
(never prompt text, tool arguments, URL queries, or media bytes).
"""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
from datetime import datetime, timezone
import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterator


AUDIT_SCHEMA_VERSION = "engine-audit-span/1.0"
PLUGIN_VERSION = "0.1.0"
_CURRENT_REQUEST_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "byul_audit_request_id", default=None
)


def compute_file_sha256(path: str | Path) -> str:
    """Return the lowercase SHA-256 hex digest of a file."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def current_request_id() -> str | None:
    return _CURRENT_REQUEST_ID.get()


def _gateway_request_id(request_id: str | None) -> str | None:
    if not request_id:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if request_id.startswith(prefix):
            return request_id[len(prefix) :]
    return request_id


@contextmanager
def request_context(request_id: str | None) -> Iterator[None]:
    """Bind a request_id into the current async/thread execution context."""
    token = _CURRENT_REQUEST_ID.set(request_id)
    try:
        yield
    finally:
        _CURRENT_REQUEST_ID.reset(token)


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


class AuditSpanWriter:
    """Thread-safe rotating JSONL writer for engine audit spans."""

    def __init__(
        self,
        path: str | Path,
        *,
        engine: str = "vllm",
        max_bytes: int = 32 * 1024 * 1024,
        backup_count: int = 3,
        plugin_sha256: str | None = None,
        runtime_fail_closed: bool = False,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if backup_count < 0:
            raise ValueError("backup_count must be non-negative")
        self.path = Path(path)
        self.engine = engine
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.plugin_sha256 = plugin_sha256 or compute_file_sha256(__file__)
        self.runtime_fail_closed = runtime_fail_closed
        self._lock = threading.Lock()
        self.dropped_spans = 0
        self.written_spans = 0
        # Fail-closed at startup: verify output directory and file can be opened.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8"):
            pass

    def _rotate_locked(self) -> None:
        if not self.path.exists():
            return
        if self.path.stat().st_size < self.max_bytes:
            return
        if self.backup_count == 0:
            self.path.unlink(missing_ok=True)
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = Path(f"{self.path}.{idx}")
            dst = Path(f"{self.path}.{idx + 1}")
            if src.exists():
                src.replace(dst)
        self.path.replace(Path(f"{self.path}.1"))

    def write_span(
        self,
        *,
        stage: str,
        request_id: str | None,
        start_mono_ns: int,
        end_mono_ns: int,
        start_wall: str,
        end_wall: str,
        outcome: str,
        error_type: str | None = None,
        input_bytes: int = 0,
        input_sha256: str | None = None,
        net_key: dict[str, Any] | None = None,
    ) -> bool:
        record: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "engine": self.engine,
            "plugin_version": PLUGIN_VERSION,
            "plugin_sha256": self.plugin_sha256,
            "request_id": request_id,
            "gateway_request_id": _gateway_request_id(request_id),
            "stage": stage,
            "pid": os.getpid(),
            "tid": threading.get_native_id(),
            "start_mono_ns": start_mono_ns,
            "end_mono_ns": end_mono_ns,
            "start_wall": start_wall,
            "end_wall": end_wall,
            "outcome": outcome,
            "error_type": error_type,
            "input_bytes": input_bytes,
            "input_sha256": input_sha256,
            "net_key": dict(net_key) if net_key is not None else None,
        }
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            with self._lock:
                self._rotate_locked()
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                self.written_spans += 1
            return True
        except OSError:
            with self._lock:
                self.dropped_spans += 1
            if self.runtime_fail_closed:
                raise
            return False


@dataclass(frozen=True)
class HookSpec:
    target: Any
    attr_name: str
    stage: str
    input_extractor: Callable[..., object] | None = None
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None


@dataclass(frozen=True)
class InstallReport:
    plugin_version: str
    plugin_sha256: str
    hooked_stages: tuple[str, ...]
    skipped_stages: tuple[str, ...]


def wrap_sync_stage(
    target: Any,
    attr_name: str,
    stage: str,
    writer: AuditSpanWriter,
    *,
    input_extractor: Callable[..., object] | None = None,
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None,
) -> bool:
    """Idempotently wrap a synchronous function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id = current_request_id()
        raw_input = input_extractor(*args, **kwargs) if input_extractor is not None else None
        in_bytes, in_hash = _digest_input(raw_input)
        net_key = net_key_extractor(*args, **kwargs) if net_key_extractor is not None else None
        start_wall = _utc_iso_now()
        start_mono = time.monotonic_ns()
        outcome = "ok"
        error_type: str | None = None
        try:
            return original(*args, **kwargs)
        except BaseException as exc:
            outcome = "error"
            error_type = type(exc).__name__
            raise
        finally:
            end_mono = time.monotonic_ns()
            end_wall = _utc_iso_now()
            writer.write_span(
                stage=stage,
                request_id=req_id,
                start_mono_ns=start_mono,
                end_mono_ns=end_mono,
                start_wall=start_wall,
                end_wall=end_wall,
                outcome=outcome,
                error_type=error_type,
                input_bytes=in_bytes,
                input_sha256=in_hash,
                net_key=net_key,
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
) -> bool:
    """Idempotently wrap an async coroutine function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id = current_request_id()
        raw_input = input_extractor(*args, **kwargs) if input_extractor is not None else None
        in_bytes, in_hash = _digest_input(raw_input)
        net_key = net_key_extractor(*args, **kwargs) if net_key_extractor is not None else None
        start_wall = _utc_iso_now()
        start_mono = time.monotonic_ns()
        outcome = "ok"
        error_type: str | None = None
        try:
            return await original(*args, **kwargs)
        except BaseException as exc:
            outcome = "error"
            error_type = type(exc).__name__
            raise
        finally:
            end_mono = time.monotonic_ns()
            end_wall = _utc_iso_now()
            writer.write_span(
                stage=stage,
                request_id=req_id,
                start_mono_ns=start_mono,
                end_mono_ns=end_mono,
                start_wall=start_wall,
                end_wall=end_wall,
                outcome=outcome,
                error_type=error_type,
                input_bytes=in_bytes,
                input_sha256=in_hash,
                net_key=net_key,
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
) -> InstallReport:
    """Install sync/async audit hooks across target engine classes or modules."""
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
            )
        else:
            installed = wrap_sync_stage(
                spec.target,
                spec.attr_name,
                spec.stage,
                writer,
                input_extractor=spec.input_extractor,
                net_key_extractor=spec.net_key_extractor,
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

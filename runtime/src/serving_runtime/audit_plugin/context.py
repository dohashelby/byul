"""Shared request-ID context and version constants for the engine audit plugin."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
import re
import threading
from typing import Iterator


AUDIT_SCHEMA_VERSION = "engine-audit-span/1.0"
PLUGIN_VERSION = "0.1.0"
_INTERNAL_CORE_SUFFIX_RE = re.compile(r"^((?:chatcmpl|cmpl)-.+)-[0-9a-fA-F]{8}$")
_CURRENT_REQUEST_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "byul_audit_request_id", default=None
)


@dataclass(frozen=True)
class WriterOptions:
    engine: str = "vllm"
    plugin_sha256: str | None = None
    runtime_fail_closed: bool = False
    async_write: bool = True
    batch_size: int = 64
    pod_uid: str | None = None


class StageCpuAccumulator:
    """Thread-safe worker-thread CPU accumulator bound to one async stage invocation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_ns = 0
        self.samples = 0

    def add(self, delta_ns: int) -> None:
        if delta_ns < 0:
            delta_ns = 0
        with self._lock:
            self.total_ns += delta_ns
            self.samples += 1


_CURRENT_STAGE_CPU_ACC: contextvars.ContextVar[StageCpuAccumulator | None] = contextvars.ContextVar(
    "byul_audit_stage_cpu_acc", default=None
)


@contextmanager
def stage_cpu_accumulator() -> Iterator[StageCpuAccumulator]:
    """Bind a fresh worker-thread CPU accumulator to the current async stage."""
    acc = StageCpuAccumulator()
    token = _CURRENT_STAGE_CPU_ACC.set(acc)
    try:
        yield acc
    finally:
        _CURRENT_STAGE_CPU_ACC.reset(token)


def record_worker_cpu_ns(delta_ns: int) -> None:
    """Record worker-thread CPU time into the active async stage accumulator, if any."""
    acc = _CURRENT_STAGE_CPU_ACC.get()
    if acc is not None:
        acc.add(delta_ns)


def current_request_id() -> str | None:
    return _CURRENT_REQUEST_ID.get()


def external_request_id(
    request_id: str | None,
    *,
    explicit_external_id: str | None = None,
) -> str | None:
    """Derive vLLM external request ID (e.g. chatcmpl-<X-Request-Id>) from an engine core ID."""
    if isinstance(explicit_external_id, str) and explicit_external_id.strip():
        return explicit_external_id.strip()
    if not isinstance(request_id, str) or not request_id:
        return None
    match = _INTERNAL_CORE_SUFFIX_RE.match(request_id)
    if match:
        return match.group(1)
    if request_id.startswith(("chatcmpl-", "cmpl-")):
        return request_id
    return None


def gateway_request_id(
    request_id: str | None,
    *,
    explicit_external_id: str | None = None,
) -> str | None:
    target = (
        explicit_external_id.strip()
        if isinstance(explicit_external_id, str) and explicit_external_id.strip()
        else request_id
    )
    if not target:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if target.startswith(prefix):
            return target[len(prefix) :]
    return target


@contextmanager
def request_context(request_id: str | None) -> Iterator[None]:
    """Bind a request_id into the current async/thread execution context."""
    token = _CURRENT_REQUEST_ID.set(request_id)
    try:
        yield
    finally:
        _CURRENT_REQUEST_ID.reset(token)

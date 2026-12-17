"""Non-blocking Python sys.addaudithook collector for engine threat attribution."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import os
import stat
from pathlib import Path
import sys
import threading
import time
from typing import Any, Iterable, Iterator

from serving_runtime.audit_plugin.context import (
    PLUGIN_VERSION,
    ScopeLifetime, current_frame,
    current_request_id,
    gateway_request_id,
    request_context,
)
from serving_runtime.common.request_ids import tagged_vllm_batch_id
from serving_runtime.audit_plugin.batch_history import event_fields, current_window


AUDIT_EVENT_SCHEMA_VERSION = "engine-audit-event/1.0"

DEFAULT_ALLOWED_IMPORT_ROOTS: frozenset[str] = frozenset(sys.stdlib_module_names) | frozenset(
    {
        "vllm",
        "torch",
        "transformers",
        "tokenizers",
        "numpy",
        "pydantic",
        "fastapi",
        "starlette",
        "uvicorn",
        "aiohttp",
        "httpx",
        "serving_runtime",
        "xgrammar",
        "outlines",
        "llguidance",
        "triton",
        "flash_attn",
        "safetensors",
        "huggingface_hub",
        "msgspec",
        "zmq",
        "ray",
        "prometheus_client",
        "yaml",
        "PIL",
        "regex",
        "jinja2",
        "markupsafe",
        "openai",
        "tiktoken",
        "sentencepiece",
        "protobuf",
        "google",
        "grpc",
        "scipy",
        "psutil",
        "einops",
        "packaging",
        "typing_extensions",
        "filelock",
        "requests",
        "urllib3",
        "certifi",
        "charset_normalizer",
        "idna",
        "anyio",
        "sniffio",
        "h11",
        "httpcore",
        "websockets",
        "click",
        "tqdm",
        "setuptools",
    }
)

DEFAULT_SENSITIVE_PATH_PREFIXES: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/proc/self/environ",
    "/var/run/secrets/",
    "/root/",
    "/.aws/",
    "/.ssh/",
)

_SCOPED_BATCH_IDS: ContextVar[tuple[ScopeLifetime, tuple[str, ...]] | None] = ContextVar(
    "audit_scoped_batch_ids", default=None
)

_HOOK_LOCK = threading.Lock()
_DISPATCHER_INSTALLED = False
_ACTIVE_COLLECTOR: "SysAuditCollector | None" = None


def _strip_request_prefix(request_id: str | None) -> str | None:
    if not request_id:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if request_id.startswith(prefix):
            return request_id[len(prefix) :]
    return request_id


def _normalized_batch_ids(request_ids: Iterable[str]) -> tuple[str, ...]:
    normalized = (tagged_vllm_batch_id(raw) or _strip_request_prefix(raw) for raw in map(str, request_ids))
    return tuple(sorted({rid for rid in normalized if rid}))


def set_active_batch_request_ids(request_ids: Iterable[str]) -> None:
    previous = _SCOPED_BATCH_IDS.get()
    if previous and previous[0].valid():
        previous[0].active = False
    _SCOPED_BATCH_IDS.set((ScopeLifetime(), _normalized_batch_ids(request_ids)))


def get_active_batch_request_ids() -> tuple[str, ...]:
    scoped = _SCOPED_BATCH_IDS.get()
    return scoped[1] if scoped and scoped[0].valid() else ()


@contextmanager
def active_batch_context(request_ids: Iterable[str]) -> Iterator[None]:
    """Bind the engine-core/worker active batch request IDs for sys.audit attribution."""
    lifetime = ScopeLifetime()
    token = _SCOPED_BATCH_IDS.set((lifetime, _normalized_batch_ids(request_ids)))
    try:
        # A batch may be entered from a request task. Its inherited request
        # does not identify all scheduled work. A nested explicit request
        # context may still bind a genuinely per-request operation.
        with request_context(None):
            yield
    finally:
        lifetime.active = False
        _SCOPED_BATCH_IDS.reset(token)


def _sanitize_open_path(raw_path: object, prefixes: tuple[str, ...]) -> str | None:
    if isinstance(raw_path, (str, bytes, os.PathLike)):
        path_str = os.fsdecode(raw_path)
    else:
        return None
    for prefix in prefixes:
        if path_str.startswith(prefix) or (prefix.startswith("/.") and prefix in path_str):
            return hashlib.sha256(os.fsencode(path_str)).hexdigest()
    return None


_FILE_TOKEN = object()


def _file_start(path: Path) -> tuple[str, str]:
    if not path.is_absolute() or ".." in path.parts or path.anchor != "/":
        raise ValueError("absolute file target required")
    return hashlib.sha256(str(path).encode("utf-8")).hexdigest(), datetime.now(timezone.utc).isoformat()


def _read_verified_bytes(path: Path, expected_sha256: str) -> bytes:
    """Pin each directory and reject links, special files, changes and wrong bytes."""
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb", buffering=0) as source:
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_mode & 0o022
                    or before.st_uid not in {0, os.geteuid()} or not 0 < before.st_size <= 8192):
                raise PermissionError("verified audit read requires a safe small regular file")
            data = os.read(fd, before.st_size)
            after = os.fstat(source.fileno())
            current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            signature = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if (signature(before) != signature(after) or signature(after) != signature(current)
                    or len(data) != before.st_size or hashlib.sha256(data).hexdigest() != expected_sha256):
                raise ValueError("verified audit read changed or differs from approved bytes")
            return data
    finally:
        os.close(directory)


def audited_read_bytes(path: Path, *, expected_sha256: str | None = None) -> bytes:
    """Optionally require verified bytes and a synchronous fail-closed request audit."""
    target, start = _file_start(path)
    collector = _ACTIVE_COLLECTOR
    if expected_sha256 is not None:
        if (collector is None or not _DISPATCHER_INSTALLED or not collector._pod_uid
                or collector._resolve_scope()[0] != "request"
                or not collector._writer.runtime_fail_closed or collector._writer.async_write):
            raise RuntimeError("verified file read requires fail-closed synchronous request auditing")
        collector._writer.ensure_healthy()
        data = _read_verified_bytes(path, expected_sha256)
    else:
        data = path.read_bytes()
    if data:
        sys.audit("byul.file.read", _FILE_TOKEN, target, start)
    if expected_sha256 is not None:
        if collector is not _ACTIVE_COLLECTOR:
            raise RuntimeError("audit collector changed during verified file read")
        collector._writer.sync()
    return data


def audited_create_bytes(path: Path, data: bytes) -> int:
    """Write a new file exclusively, reporting only a completed nonempty write."""
    target, start = _file_start(path)
    with path.open("xb") as stream:
        count = stream.write(data)
    if count and count == len(data):
        sys.audit("byul.file.write", _FILE_TOKEN, target, start)
    return count


def _sanitize_event_detail(
    event: str,
    args: tuple[Any, ...],
    allowed_import_roots: frozenset[str],
    sensitive_path_prefixes: tuple[str, ...],
) -> dict[str, Any] | None:
    if event == "pickle.find_class":
        mod = str(args[0])[:128] if len(args) > 0 else ""
        name = str(args[1])[:128] if len(args) > 1 else ""
        return {"module": mod, "name": name}
    if event == "import":
        mod = str(args[0]) if len(args) > 0 and args[0] is not None else ""
        root = mod.split(".", 1)[0]
        if not root or root in allowed_import_roots:
            return None
        return {"module": mod[:128], "root": root[:64]}
    if event == "exec":
        code_obj = args[0] if len(args) > 0 else None
        filename = getattr(code_obj, "co_filename", None)
        return {"filename": Path(str(filename)).name[:128] if filename else "<unknown>"}
    if event == "compile":
        filename = args[1] if len(args) > 1 else None
        fname_str = os.fsdecode(filename) if isinstance(filename, (str, bytes, os.PathLike)) else str(filename or "")
        if fname_str not in ("<string>", "<unknown>", ""):
            return None
        return {"filename": fname_str[:64] or "<unknown>"}
    if event == "subprocess.Popen":
        exe = args[0] if len(args) > 0 else ""
        exe_name = Path(os.fsdecode(exe)).name[:128] if isinstance(exe, (str, bytes, os.PathLike)) else ""
        return {"executable": exe_name}
    if event == "os.system":
        return {"invoked": True}
    if event == "os.exec" or event.startswith("os.exec") or event == "os.posix_spawn":
        exe = args[0] if len(args) > 0 else ""
        exe_name = Path(os.fsdecode(exe)).name[:128] if isinstance(exe, (str, bytes, os.PathLike)) else ""
        return {"executable": exe_name}
    if event == "socket.connect":
        addr = args[1] if len(args) > 1 else None
        if isinstance(addr, tuple) and len(addr) >= 2:
            return {"host": str(addr[0])[:128], "port": addr[1] if isinstance(addr[1], int) else None}
        return {"addr_type": type(addr).__name__}
    if event == "open":
        raw_path = args[0] if len(args) > 0 else None
        matched = _sanitize_open_path(raw_path, sensitive_path_prefixes)
        if matched is None:
            return None
        mode = str(args[1])[:16] if len(args) > 1 and args[1] is not None else None
        return {"target_sha256": matched, "mode": mode}
    if event in ("byul.file.read", "byul.file.write") and len(args) == 3 and args[0] is _FILE_TOKEN:
        return {"target_sha256": args[1], "access": event.rsplit(".", 1)[1], "started_at": args[2]}
    return None


_WATCHED_EXACT: frozenset[str] = frozenset(
    {
        "pickle.find_class",
        "import",
        "exec",
        "compile",
        "subprocess.Popen",
        "os.system",
        "os.posix_spawn",
        "socket.connect",
        "open",
        "byul.file.read",
        "byul.file.write",
    }
)


def _serialize_sys_audit_payload(payload: tuple[Any, ...]) -> str:
    (
        engine,
        plugin_sha256,
        event,
        detail,
        scope,
        req_id,
        gw_req_id,
        batch_ids,
        pod_uid,
        pid,
        tid,
        mono_ns,
        wall_ns,
        context_fields,
    ) = payload
    record = {
        "schema_version": AUDIT_EVENT_SCHEMA_VERSION,
        "record_kind": "sys_audit",
        **context_fields,
        "engine": engine,
        "plugin_version": PLUGIN_VERSION,
        "plugin_sha256": plugin_sha256,
        "audit_event": event,
        "detail": detail,
        "scope": scope,
        "request_id": req_id,
        "gateway_request_id": gw_req_id,
        "batch_request_ids": batch_ids,
        "pod_uid": pod_uid,
        "pid": pid,
        "tid": tid,
        "mono_ns": mono_ns,
        "wall": datetime.fromtimestamp(wall_ns / 1_000_000_000, tz=timezone.utc).isoformat(),
    }
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"


class SysAuditCollector:
    """Observe-only collector for Python sys.audit security events (never blocks execution)."""

    _WATCHED_PREFIXES = ("os.exec",)
    _WATCHED_EXACT = _WATCHED_EXACT

    def __init__(
        self,
        writer: Any,
        *,
        allowed_import_roots: frozenset[str] = DEFAULT_ALLOWED_IMPORT_ROOTS,
        sensitive_path_prefixes: tuple[str, ...] = DEFAULT_SENSITIVE_PATH_PREFIXES,
        pod_uid: str | None = None,
    ) -> None:
        self._writer = writer
        self._engine = getattr(writer, "engine", "vllm")
        self._plugin_sha256 = getattr(writer, "plugin_sha256", None)
        self._allowed_import_roots = allowed_import_roots
        self._sensitive_path_prefixes = sensitive_path_prefixes
        self._pod_uid = pod_uid or os.environ.get("BYUL_AUDIT_POD_UID") or os.environ.get("POD_UID")
        self._startup_complete = False
        self._local = threading.local()
        self.hook_errors = 0
        self.last_hook_error: str | None = None

    def mark_startup_complete(self) -> None:
        self._startup_complete = True

    def _resolve_scope(self) -> tuple[str, str | None, str | None, list[str] | None]:
        req_id = current_request_id()
        if req_id:
            if not self._startup_complete:
                self._startup_complete = True
            # SGLang's UUID is engine-local; only the verified response RID
            # links it to a Gateway request. Do not label it as a Gateway ID.
            gw_req_id = None if self._engine == "sglang" else _strip_request_prefix(req_id)
            return "request", req_id, gw_req_id, None
        batch_ids = get_active_batch_request_ids()
        if batch_ids or current_window():
            self._startup_complete = True
            return "batch", None, None, list(batch_ids)
        if not self._startup_complete:
            return "startup", None, None, None
        return "background", None, None, None

    def handle(self, event: str, args: tuple[Any, ...]) -> None:
        if event not in _WATCHED_EXACT and not event.startswith("os.exec"):
            return
        if getattr(self._local, "in_hook", False):
            return
        self._local.in_hook = True
        try:
            if event == "import" and args:
                monitor = getattr(self._writer, "dependency_monitor", None)
                if monitor is not None:
                    monitor.track(args[0])
            detail = _sanitize_event_detail(
                event, args, self._allowed_import_roots, self._sensitive_path_prefixes
            )
            if detail is None:
                return
            scope, req_id, gw_req_id, batch_ids = self._resolve_scope()
            context_fields = event_fields()
            frame = current_frame()
            if frame and frame.stage_id is not None:
                context_fields.update(stage_id=frame.stage_id, active_stage=frame.stage)
            payload = (
                self._engine,
                self._plugin_sha256,
                event,
                detail,
                scope,
                req_id,
                gw_req_id,
                batch_ids,
                self._pod_uid,
                os.getpid(),
                threading.get_native_id(),
                time.monotonic_ns(),
                time.time_ns(),
                context_fields,
            )
            self._writer.write_event_deferred(_serialize_sys_audit_payload, payload)
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self.hook_errors += 1
            self.last_hook_error = type(exc).__name__
            if getattr(self._writer, "runtime_fail_closed", False):
                raise
        finally:
            self._local.in_hook = False


def _global_audit_dispatcher(event: str, args: tuple[Any, ...]) -> None:
    if event not in _WATCHED_EXACT and not event.startswith("os.exec"):
        return
    collector = _ACTIVE_COLLECTOR
    if collector is not None:
        collector.handle(event, args)


def install_sys_audit_hook(collector: SysAuditCollector) -> None:
    """Install (once per process) and activate the non-blocking sys.addaudithook collector."""
    global _DISPATCHER_INSTALLED, _ACTIVE_COLLECTOR
    with _HOOK_LOCK:
        _ACTIVE_COLLECTOR = collector
        if not _DISPATCHER_INSTALLED:
            sys.addaudithook(_global_audit_dispatcher)
            _DISPATCHER_INSTALLED = True


def uninstall_sys_audit_hook() -> None:
    """Deactivate the active sys.addaudithook collector without leaking references."""
    global _ACTIVE_COLLECTOR
    with _HOOK_LOCK:
        _ACTIVE_COLLECTOR = None

"""Optional stdlib shared-memory lifecycle evidence from engine plugin startup.

This observes Python SharedMemory only. It never reads payloads or unlinks an
engine-owned segment on a timer; the engine remains responsible for ownership.
Native IPC, CUDA buffers, and shared data outside this API need their own hooks.
"""

from datetime import datetime, timezone
import hashlib
from multiprocessing import shared_memory
import os
import threading
import time

from serving_runtime.audit_plugin.context import current_request_id, gateway_request_id
from serving_runtime.audit_plugin.sys_audit import get_active_batch_request_ids
from serving_runtime.common.request_ids import vllm_gateway_id

_LOCK = threading.Lock()
_ACTIVE = None
_ORIGINALS = None
_WRAPPERS = None


class SharedMemoryObserver:
    def __init__(self, writer, pod_uid):
        if not isinstance(pod_uid, str) or not pod_uid.strip():
            raise ValueError("shared-memory observation requires a Pod UID")
        self.writer, self.pod_uid, self.pid = writer, pod_uid, os.getpid()
        self.errors = 0

    def emit(self, operation, obj, *, outcome="ok", error=None):
        rid = current_request_id()
        batch = get_active_batch_request_ids() if not rid else ()
        gateway_id = (vllm_gateway_id(gateway_request_id(rid))
                      if getattr(self.writer, "engine", None) == "vllm" else None)
        name = getattr(obj, "name", None)
        record = {
            "schema_version": "engine-shared-memory/1.0",
            "record_kind": "shared_memory", "operation": operation,
            "outcome": outcome, "exception_type": type(error).__name__ if error else None,
            "engine": self.writer.engine, "plugin_sha256": self.writer.plugin_sha256,
            "pod_uid": self.pod_uid, "pid": self.pid, "tid": threading.get_native_id(),
            "mono_ns": time.monotonic_ns(), "wall": datetime.now(timezone.utc).isoformat(),
            "resource_sha256": hashlib.sha256((self.pod_uid + "\0" + name).encode()).hexdigest() if name else None,
            "size_bytes": getattr(obj, "size", None),
            "created_here": (getattr(obj, "_byul_shm_owned", False)
                             and getattr(obj, "_byul_shm_creator_pid", None) == self.pid),
            "creator_pid": getattr(obj, "_byul_shm_creator_pid", None),
            "scope": "request" if rid else "batch" if batch else "background",
            "request_id": rid, "gateway_request_id": gateway_id,
            "batch_request_ids": list(batch) if batch else None,
        }
        try:
            if self.writer.write_event(record) is False:
                raise OSError("shared-memory audit queue rejected event")
        except Exception:
            self.errors += 1
            if self.writer.runtime_fail_closed:
                raise


def _collector():
    return _ACTIVE if _ACTIVE is not None and _ACTIVE.pid == os.getpid() else None


def install_shared_memory_observer(writer, *, pod_uid):
    """Install once per process; inherited parent writers never receive child events."""
    global _ACTIVE, _ORIGINALS, _WRAPPERS
    with _LOCK:
        if _ACTIVE is not None and _ACTIVE.pid == os.getpid():
            if _ACTIVE.writer is writer and _ACTIVE.pod_uid == pod_uid:
                return _ACTIVE
            raise RuntimeError("shared-memory observer already belongs to another writer")
        observer = SharedMemoryObserver(writer, pod_uid)
        cls = shared_memory.SharedMemory
        if _ORIGINALS is not None:
            if any(getattr(cls, k) is not v for k, v in _WRAPPERS.items()):
                raise RuntimeError("shared-memory hooks changed outside this observer")
            _ACTIVE = observer
            return observer
        originals = {k: getattr(cls, k) for k in ("__init__", "close", "unlink")}

        def init(obj, name=None, create=False, size=0, **kwargs):
            originals["__init__"](obj, name=name, create=create, size=size, **kwargs)
            active = _collector()
            if active is None:
                return
            obj._byul_shm_owned, obj._byul_shm_closed = bool(create), False
            obj._byul_shm_creator_pid = os.getpid() if create else None
            try:
                active.emit("create" if create else "attach", obj)
            except Exception:
                # Constructor failure must not orphan the newly owned segment.
                # An attached segment is owned elsewhere: close its handle only.
                try:
                    originals["close"](obj)
                finally:
                    obj._byul_shm_closed = True
                    if create:
                        originals["unlink"](obj)
                raise

        def operation(obj, name):
            active = _collector()
            tracked = active is not None and hasattr(obj, "_byul_shm_owned")
            already_closed = name == "close" and getattr(obj, "_byul_shm_closed", False)
            try:
                result = originals[name](obj)
            except Exception as error:
                if tracked and not already_closed:
                    active.emit(name, obj, outcome="error", error=error)
                raise
            if name == "close":
                obj._byul_shm_closed = True
            if tracked and not already_closed:
                active.emit(name, obj)
            return result

        def close(obj):
            return operation(obj, "close")

        def unlink(obj):
            return operation(obj, "unlink")

        _ORIGINALS, _WRAPPERS, _ACTIVE = originals, {"__init__": init, "close": close, "unlink": unlink}, observer
        for name, wrapper in _WRAPPERS.items():
            setattr(cls, name, wrapper)
        return observer


def uninstall_shared_memory_observer(observer):
    """Detach this process's writer without closing or reclaiming engine buffers."""
    global _ACTIVE, _ORIGINALS, _WRAPPERS
    with _LOCK:
        if _ACTIVE is not observer:
            raise RuntimeError("shared-memory observer ownership mismatch")
        cls = shared_memory.SharedMemory
        if any(getattr(cls, k) is not v for k, v in _WRAPPERS.items()):
            raise RuntimeError("shared-memory hooks changed outside this observer")
        for name, original in _ORIGINALS.items():
            setattr(cls, name, original)
        # Explicit teardown may precede writer.close(). A stale reference
        # must never detach a later observer or interrupt the audit flush.
        if getattr(observer.writer, "shared_memory_observer", None) is observer:
            observer.writer.shared_memory_observer = None
        _ACTIVE = _ORIGINALS = _WRAPPERS = None

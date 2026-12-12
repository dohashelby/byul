"""Per-request resource usage hooks on vLLM v1 engine core finish path + periodic process RSS sampling."""

from __future__ import annotations

from datetime import datetime, timezone
import functools
import importlib
import importlib.util
import os
from pathlib import Path
import resource
import sys
import threading
import time
from typing import Any

from serving_runtime.audit_plugin.context import (
    PLUGIN_VERSION,
    external_request_id as _external_request_id,
    gateway_request_id as _gateway_request_id,
)
from serving_runtime.common.request_ids import vllm_gateway_id


RESOURCE_SCHEMA_VERSION = "engine-audit-resource/1.0"
MEMORY_SCHEMA_VERSION = "engine-audit-memory/1.0"
_MAX_TRACKED_PEAKS = 16384


def _module_available(module_name: str) -> bool:
    if module_name in sys.modules:
        return True
    parts = module_name.split(".")
    for idx in range(1, len(parts)):
        parent = sys.modules.get(".".join(parts[:idx]))
        if parent is not None and not hasattr(parent, "__path__"):
            return False
    return importlib.util.find_spec(module_name) is not None


def _count_kv_blocks(blocks_obj: Any) -> int:
    if blocks_obj is None:
        return 0
    get_ids = getattr(blocks_obj, "get_block_ids", None)
    if callable(get_ids):
        ids = get_ids()
        if isinstance(ids, (list, tuple)):
            return sum(len(group) for group in ids if isinstance(group, (list, tuple, set)))
    raw_blocks = getattr(blocks_obj, "blocks", None)
    if isinstance(raw_blocks, (list, tuple)):
        return sum(len(group) for group in raw_blocks if isinstance(group, (list, tuple, set)))
    if isinstance(blocks_obj, (list, tuple, set)):
        return len(blocks_obj)
    return 0


def _count_held_blocks(blocks_obj: Any) -> int:
    groups = getattr(blocks_obj, "blocks", None)
    if groups is None:
        return _count_kv_blocks(blocks_obj)
    return sum(not block.is_null for group in groups for block in group)


def _estimate_bytes(obj: Any, depth: int = 0) -> int:
    if obj is None or depth > 4:
        return 0
    nbytes = getattr(obj, "nbytes", None)
    if isinstance(nbytes, int) and not isinstance(nbytes, bool) and nbytes >= 0:
        return nbytes
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return len(obj)
    if isinstance(obj, dict):
        return sum(_estimate_bytes(v, depth + 1) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return sum(_estimate_bytes(item, depth + 1) for item in obj)
    data = getattr(obj, "data", None)
    if data is not None and data is not obj:
        return _estimate_bytes(data, depth + 1)
    return 0


def _extract_media_stats(request: Any) -> tuple[int, int]:
    for attr in ("mm_features", "mm_inputs", "mm_positions"):
        items = getattr(request, attr, None)
        if isinstance(items, (list, tuple)):
            return len(items), sum(_estimate_bytes(item) for item in items)
        if isinstance(items, dict):
            count = sum(len(v) if isinstance(v, (list, tuple)) else 1 for v in items.values())
            return count, _estimate_bytes(items)
    return 0, 0


def _extract_token_counts(request: Any) -> tuple[int, int]:
    in_tok = getattr(request, "num_prompt_tokens", None)
    if not isinstance(in_tok, int) or isinstance(in_tok, bool):
        prompt_ids = getattr(request, "prompt_token_ids", None)
        in_tok = len(prompt_ids) if isinstance(prompt_ids, (list, tuple)) else 0
    out_tok = getattr(request, "num_output_tokens", None)
    if not isinstance(out_tok, int) or isinstance(out_tok, bool):
        output_ids = getattr(request, "output_token_ids", None)
        out_tok = len(output_ids) if isinstance(output_ids, (list, tuple)) else 0
    return in_tok, out_tok


def _read_process_memory_bytes() -> tuple[int, int | None]:
    """Read process RSS (and VMS when available) from /proc/self/status or resource.getrusage."""
    proc_status = Path("/proc/self/status")
    if proc_status.is_file():
        rss_bytes: int | None = None
        vms_bytes: int | None = None
        try:
            for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_bytes = int(parts[1]) * 1024
                elif line.startswith("VmSize:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        vms_bytes = int(parts[1]) * 1024
        except OSError:
            rss_bytes = None
        if rss_bytes is not None:
            return rss_bytes, vms_bytes
    maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports kilobytes.
    rss = int(maxrss) if sys.platform == "darwin" else int(maxrss) * 1024
    return rss, None


class ProcessMemorySampler:
    """Daemon thread emitting periodic process RSS/VMS samples to AuditSpanWriter."""

    def __init__(
        self,
        writer: Any,
        *,
        interval_s: float = 5.0,
        pod_uid: str | None = None,
    ) -> None:
        self._writer = writer
        self._interval_s = max(0.01, float(interval_s))
        self._pod_uid = pod_uid or os.environ.get("BYUL_AUDIT_POD_UID") or os.environ.get("POD_UID")
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def sample_once(self) -> dict[str, Any]:
        rss_bytes, vms_bytes = _read_process_memory_bytes()
        record = {
            "schema_version": MEMORY_SCHEMA_VERSION,
            "record_kind": "process_memory",
            "engine": getattr(self._writer, "engine", "vllm"),
            "plugin_version": PLUGIN_VERSION,
            "plugin_sha256": getattr(self._writer, "plugin_sha256", None),
            "pod_uid": self._pod_uid,
            "pid": os.getpid(),
            "rss_bytes": rss_bytes,
            "vms_bytes": vms_bytes,
            "mono_ns": time.monotonic_ns(),
            "wall": datetime.now(timezone.utc).isoformat(),
        }
        self._writer.write_event(record)
        return record

    def _run(self) -> None:
        while not self._stop.wait(self._interval_s):
            self.sample_once()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="byul-audit-mem-sampler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _wrap_kv_allocate(
    peak_blocks: dict[str, int], peak_lock: threading.Lock, *,
    kv_resource_audit: bool = False, writer: Any = None, pressure: Any = None,
) -> bool:
    if not _module_available("vllm.v1.core.kv_cache_manager"):
        return False
    kv_mod = importlib.import_module("vllm.v1.core.kv_cache_manager")
    kv_cls = getattr(kv_mod, "KVCacheManager", None)
    orig_alloc = getattr(kv_cls, "allocate_slots", None) if kv_cls is not None else None
    if not callable(orig_alloc) or getattr(orig_alloc, "_byul_res_wrapped", False):
        return False

    @functools.wraps(orig_alloc)
    def wrapped_alloc(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        result = orig_alloc(self, request, *args, **kwargs)
        if kv_resource_audit:
            from serving_runtime.audit_plugin.kv_prefix import _audit_safely

            def track_held() -> None:
                req_id = request.request_id
                count = _count_held_blocks(self.get_blocks(req_id))
                with peak_lock:
                    if req_id in peak_blocks or len(peak_blocks) < _MAX_TRACKED_PEAKS:
                        peak_blocks[req_id] = max(peak_blocks.get(req_id, 0), count)
                    else:
                        writer.kv_resource_omitted = getattr(writer, "kv_resource_omitted", 0) + 1

            if pressure is not None:
                _audit_safely(writer, lambda: pressure.note_allocation(self, request, result))
            if result is not None:
                _audit_safely(writer, track_held)
            return result
        req_id = getattr(request, "request_id", None)
        if isinstance(req_id, str) and req_id:
            count = _count_kv_blocks(result)
            if count == 0 and hasattr(self, "get_blocks"):
                count = _count_kv_blocks(self.get_blocks(req_id))
            with peak_lock:
                if len(peak_blocks) < _MAX_TRACKED_PEAKS or req_id in peak_blocks:
                    peak_blocks[req_id] = max(peak_blocks.get(req_id, 0), count)
        return result

    wrapped_alloc._byul_res_wrapped = True  # type: ignore[attr-defined]
    setattr(kv_cls, "allocate_slots", wrapped_alloc)
    return True


def _wrap_scheduler_free(
    writer: Any,
    peak_blocks: dict[str, int],
    peak_lock: threading.Lock,
    resolved_pod_uid: str | None,
    kv_resource_audit: bool = False,
) -> bool:
    if not _module_available("vllm.v1.core.sched.scheduler"):
        return False
    sched_mod = importlib.import_module("vllm.v1.core.sched.scheduler")
    sched_cls = getattr(sched_mod, "Scheduler", None)
    orig_free = getattr(sched_cls, "_free_request", None) if sched_cls is not None else None
    if not callable(orig_free) or getattr(orig_free, "_byul_res_wrapped", False):
        return False

    def record(self: Any, request: Any) -> None:
        req_id = getattr(request, "request_id", None)
        if isinstance(req_id, str) and req_id:
            explicit_ext = getattr(request, "external_req_id", None)
            ext_id = _external_request_id(
                req_id,
                explicit_external_id=explicit_ext if isinstance(explicit_ext, str) else None,
            )
            gw_id = _gateway_request_id(req_id, explicit_external_id=ext_id)
            if kv_resource_audit:
                gw_id = vllm_gateway_id(gw_id)
            in_tok, out_tok = _extract_token_counts(request)
            media_count, media_bytes = _extract_media_stats(request)
            kv_mgr = getattr(self, "kv_cache_manager", None)
            count_blocks = _count_held_blocks if kv_resource_audit else _count_kv_blocks
            live_blocks = (
                count_blocks(kv_mgr.get_blocks(req_id))
                if kv_mgr is not None and hasattr(kv_mgr, "get_blocks")
                else 0
            )
            with peak_lock:
                tracked_peak = peak_blocks.pop(req_id, 0)
            status_obj = getattr(request, "status", None)
            writer.write_event(
                {
                    "schema_version": RESOURCE_SCHEMA_VERSION,
                    "record_kind": "request_resource",
                    "engine": getattr(writer, "engine", "vllm"),
                    "plugin_version": PLUGIN_VERSION,
                    "plugin_sha256": getattr(writer, "plugin_sha256", None),
                    "pod_uid": resolved_pod_uid,
                    "request_id": req_id,
                    "external_request_id": ext_id,
                    "gateway_request_id": gw_id,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    # KV audit on: peak held blocks. Legacy: peak allocation
                    # delta with live-count fallbacks, not a peak held count.
                    "max_kv_blocks": max(tracked_peak, live_blocks),
                    **({"num_preemptions": request.num_preemptions} if kv_resource_audit else {}),
                    "media_count": media_count,
                    "media_bytes": media_bytes,
                    "status": str(status_obj) if status_obj is not None else None,
                    "pid": os.getpid(),
                    "tid": threading.get_native_id(),
                    "mono_ns": time.monotonic_ns(),
                    "wall": datetime.now(timezone.utc).isoformat(),
                }
            )
    @functools.wraps(orig_free)
    def wrapped_free(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        if kv_resource_audit:
            from serving_runtime.audit_plugin.kv_prefix import _audit_safely

            _audit_safely(writer, record, self, request)
            return orig_free(self, request, *args, **kwargs)
        try:
            record(self, request)
        finally:
            result = orig_free(self, request, *args, **kwargs)
        return result

    wrapped_free._byul_res_wrapped = True  # type: ignore[attr-defined]
    setattr(sched_cls, "_free_request", wrapped_free)
    return True


def install_resource_usage_hooks(
    writer: Any, *, pod_uid: str | None = None, kv_resource_audit: bool = False,
    kv_pressure_roles: bool = True,
) -> list[str]:
    """Hook vLLM v1 KVCacheManager.allocate_slots and Scheduler._free_request for per-request resource usage."""
    installed: list[str] = []
    peak_blocks: dict[str, int] = {}
    peak_lock = threading.Lock()
    resolved_pod_uid = pod_uid or os.environ.get("BYUL_AUDIT_POD_UID") or os.environ.get("POD_UID")
    pressure = None
    if kv_resource_audit and kv_pressure_roles and _module_available("vllm.v1.core.sched.scheduler"):
        from serving_runtime.audit_plugin.kv_pressure import KVPressureAudit

        scheduler = importlib.import_module("vllm.v1.core.sched.scheduler").Scheduler
        if hasattr(scheduler, "_preempt_request"):
            pressure = KVPressureAudit(writer, _count_held_blocks)
            pressure.install(scheduler)
    if _wrap_kv_allocate(
        peak_blocks, peak_lock, kv_resource_audit=kv_resource_audit, writer=writer, pressure=pressure
    ):
        installed.append("KVCacheManager.allocate_slots")
    if _wrap_scheduler_free(writer, peak_blocks, peak_lock, resolved_pod_uid, kv_resource_audit):
        installed.append("Scheduler._free_request")
    return installed

"""Synchronous mmap-backed stage entry slot table (survives SIGKILL/OOM without fsync)."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
import json
import mmap
import multiprocessing
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from serving_runtime.audit_plugin.batch_history import stage_scope_fields
from serving_runtime.audit_plugin.context import (
    current_frame,
    PLUGIN_VERSION,
    external_request_id as _external_request_id,
    gateway_request_id as _gateway_request_id,
)


SLOT_SCHEMA_VERSION = "engine-audit-slot/1.0"
MAX_SLOTS = 64
SLOT_SIZE = 1024
TOTAL_SLOT_BYTES = MAX_SLOTS * SLOT_SIZE
_EMPTY_SLOT = (b" " * (SLOT_SIZE - 1)) + b"\n"
_STREAMING_ONCE_STAGES = frozenset({"tool_parser_streaming"})
_MAX_SEEN_STREAMING = 4096


def _infer_role(explicit: str | None = None) -> str:
    raw = (explicit or "").strip()
    if not raw:
        proc_name = multiprocessing.current_process().name.strip().lower()
        if "core" in proc_name:
            raw = "core"
        elif "worker" in proc_name:
            raw = "worker"
        elif proc_name == "mainprocess":
            raw = "api"
        else:
            raw = proc_name
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_-").lower()
    return (cleaned[:24] or "proc")


def resolve_process_slot_path(
    base_log_path: str | Path,
    *,
    role: str | None = None,
    pid: int | None = None,
) -> Path:
    """Return a flat per-process `.slots` path compatible with G6 node_agent_reader allowlist."""
    path = Path(base_log_path)
    proc_role = _infer_role(role)
    proc_pid = os.getpid() if pid is None else pid
    if path.suffix in (".jsonl", ".slots"):
        parent = path.parent
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", path.stem).strip("._-") or "engine_audit"
    else:
        parent = path
        stem = "engine_audit"
    stem = stem[:64]
    return parent / f"{stem}.{proc_role}.pid{proc_pid}.slots"


class SyncStageSlotTable:
    """Fixed-size mmap slot table recording current in-flight stage per (tid, request)."""

    def __init__(
        self,
        path: str | Path,
        *,
        engine: str = "vllm",
        plugin_sha256: str | None = None,
        pod_uid: str | None = None,
        writer: Any = None,
        container_name: str | None = None,
    ) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._engine = engine
        self._plugin_sha256 = plugin_sha256
        self._pod_uid = pod_uid or os.environ.get("BYUL_AUDIT_POD_UID") or os.environ.get("POD_UID")
        self._writer = writer
        self._container_name = container_name or os.environ.get("BYUL_AUDIT_CONTAINER_NAME")
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._seq = 0
        self._active: list[bool] = [False] * MAX_SLOTS
        self._next_idx = 0
        self._closed = False
        self.overflow_count = 0
        self._seen_streaming: OrderedDict[tuple[str, str], None] = OrderedDict()

        if self._path.is_file() and any(
            row.get("state") == "entered" for row in read_sync_slots(self._path)
        ):
            # The container can restart with the same PID and reuse this path.
            # Move the old fixed-size table before the initialization pwrite.
            while True:
                suffix = f".prev-{time.time_ns()}.slots"
                # The node reader accepts file names up to 128 bytes. Keep the
                # role/PID tail when a long configured log stem uses that space.
                stem = self._path.stem[-(128 - len(suffix)) :]
                previous = self._path.with_name(f"{stem}{suffix}")
                if not previous.exists():
                    break
            self._path.rename(previous)

        fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o640)
        try:
            os.fchmod(fd, 0o640)
            os.ftruncate(fd, TOTAL_SLOT_BYTES)
            os.pwrite(fd, _EMPTY_SLOT * MAX_SLOTS, 0)
            self._mm = mmap.mmap(fd, TOTAL_SLOT_BYTES, access=mmap.ACCESS_WRITE)
        finally:
            os.close(fd)

    @property
    def path(self) -> Path:
        return self._path

    def _allocate_slot_locked(self) -> int | None:
        for offset in range(MAX_SLOTS):
            idx = (self._next_idx + offset) % MAX_SLOTS
            if not self._active[idx]:
                self._active[idx] = True
                self._next_idx = (idx + 1) % MAX_SLOTS
                return idx
        self.overflow_count += 1
        return None

    def _encode_slot(self, record: dict[str, Any]) -> bytes:
        frame = current_frame()
        if frame and frame.stage_id is not None and frame.stage == record.get("stage"):
            record.update(stage_id=frame.stage_id, parent_stage_id=frame.parent_stage_id)
        record.update(stage_scope_fields())
        raw = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(raw) >= SLOT_SIZE:
            slim = {
                "schema_version": SLOT_SCHEMA_VERSION,
                "record_kind": "sync_stage_slot",
                "state": record.get("state"),
                "scope": "truncated",
                "batch_tick": record.get("batch_tick"),
                "stage_id": record.get("stage_id"),
                "seq": record.get("seq"),
                "pod_uid": record.get("pod_uid"),
                "container_name": record.get("container_name"),
                "pid": record.get("pid"),
                "tid": record.get("tid"),
                "stage": str(record.get("stage") or "")[:48],
                "request_id": str(record.get("request_id") or "")[:96] or None,
                "external_request_id": str(record.get("external_request_id") or "")[:80] or None,
                "gateway_request_id": str(record.get("gateway_request_id") or "")[:64] or None,
                "wall": record.get("wall"),
            }
            raw = json.dumps(slim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")[: SLOT_SIZE - 1]
        pad_len = SLOT_SIZE - 1 - len(raw)
        return raw + (b" " * pad_len) + b"\n"

    def enter(
        self,
        stage: str,
        request_id: str | None,
        external_request_id: str | None = None,
    ) -> int | None:
        """Synchronously record stage entry into an mmap slot (no fsync)."""
        if stage in _STREAMING_ONCE_STAGES and isinstance(request_id, str) and request_id:
            stream_key = (stage, request_id)
            with self._lock:
                if stream_key in self._seen_streaming:
                    return None
                self._seen_streaming[stream_key] = None
                if len(self._seen_streaming) > _MAX_SEEN_STREAMING:
                    self._seen_streaming.popitem(last=False)
        ext_id = external_request_id or _external_request_id(request_id)
        gw_id = None if self._engine == "sglang" else _gateway_request_id(request_id, explicit_external_id=ext_id)
        tid = threading.get_native_id()
        now_wall = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic_ns()
        overflow_record: dict[str, Any] | None = None
        with self._lock:
            if self._closed:
                return None
            idx = self._allocate_slot_locked()
            if idx is None:
                overflow_record = {
                    "schema_version": SLOT_SCHEMA_VERSION,
                    "record_kind": "slot_overflow",
                    "engine": self._engine,
                    "plugin_version": PLUGIN_VERSION,
                    "plugin_sha256": self._plugin_sha256,
                    "pod_uid": self._pod_uid,
                    "container_name": self._container_name,
                    "pid": self._pid,
                    "tid": tid,
                    "stage": stage,
                    "request_id": request_id,
                    "external_request_id": ext_id,
                    "gateway_request_id": gw_id,
                    "overflow_count": self.overflow_count,
                    "mono_ns": now_mono,
                    "wall": now_wall,
                }
            else:
                self._seq += 1
                payload = self._encode_slot(
                    {
                        "schema_version": SLOT_SCHEMA_VERSION,
                        "record_kind": "sync_stage_slot",
                        "engine": self._engine,
                        "plugin_version": PLUGIN_VERSION,
                        "plugin_sha256": self._plugin_sha256,
                        "state": "entered",
                        "seq": self._seq,
                        "pod_uid": self._pod_uid,
                        "container_name": self._container_name,
                        "pid": self._pid,
                        "tid": tid,
                        "stage": stage,
                        "request_id": request_id,
                        "external_request_id": ext_id,
                        "gateway_request_id": gw_id,
                        "mono_ns": now_mono,
                        "wall": now_wall,
                    }
                )
                start = idx * SLOT_SIZE
                self._mm[start : start + SLOT_SIZE] = payload
                return idx
        if overflow_record is not None and self._writer is not None:
            self._writer.write_event(overflow_record)
        return None

    def exit(
        self,
        slot_idx: int | None,
        stage: str,
        request_id: str | None,
        external_request_id: str | None = None,
        *,
        outcome: str = "ok",
    ) -> None:
        """Synchronously mark a slot exited so it can be recycled without losing last metadata."""
        if slot_idx is None or not (0 <= slot_idx < MAX_SLOTS):
            return
        ext_id = external_request_id or _external_request_id(request_id)
        gw_id = None if self._engine == "sglang" else _gateway_request_id(request_id, explicit_external_id=ext_id)
        tid = threading.get_native_id()
        now_wall = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic_ns()
        with self._lock:
            if self._closed:
                return
            self._seq += 1
            payload = self._encode_slot(
                {
                    "schema_version": SLOT_SCHEMA_VERSION,
                    "record_kind": "sync_stage_slot",
                    "engine": self._engine,
                    "plugin_version": PLUGIN_VERSION,
                    "plugin_sha256": self._plugin_sha256,
                    "state": "exited",
                    "outcome": outcome,
                    "seq": self._seq,
                    "pod_uid": self._pod_uid,
                    "container_name": self._container_name,
                    "pid": self._pid,
                    "tid": tid,
                    "stage": stage,
                    "request_id": request_id,
                    "external_request_id": ext_id,
                    "gateway_request_id": gw_id,
                    "mono_ns": now_mono,
                    "wall": now_wall,
                }
            )
            start = slot_idx * SLOT_SIZE
            self._mm[start : start + SLOT_SIZE] = payload
            self._active[slot_idx] = False

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._mm.close()


def read_sync_slots(path_or_dir: str | Path) -> list[dict[str, Any]]:
    """Read valid slot records from a `.slots` file or all `*.slots` files in a directory."""
    target = Path(path_or_dir)
    if not target.exists():
        return []
    files = [target] if target.is_file() else sorted(p for p in target.glob("*.slots") if p.is_file())
    records: list[dict[str, Any]] = []
    read_errors = 0
    corrupt_slots = 0
    for file_path in files:
        try:
            raw = file_path.read_bytes()
        except OSError:
            read_errors += 1
            continue
        for pos in range(0, len(raw), SLOT_SIZE):
            chunk = raw[pos : pos + SLOT_SIZE].strip()
            if not chunk:
                continue
            try:
                item = json.loads(chunk.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                corrupt_slots += 1
                continue
            if isinstance(item, dict) and item.get("record_kind") == "sync_stage_slot":
                records.append(item)
    return records

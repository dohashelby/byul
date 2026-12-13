"""Bounded status snapshots for engine audit writers."""

from collections.abc import Iterable
from datetime import datetime, timezone
import hashlib
import json
import re
import os
from pathlib import Path
import stat
from typing import Any

from serving_runtime.common.engine_dependencies import canonical_inventory, inventory_sha256, normalize_modules

AUDIT_HEARTBEAT_SCHEMA = "runtime-audit-writer-heartbeat/1.0"
AUDIT_HEARTBEAT_SUFFIX = ".audit-heartbeat.json"
AUDIT_HEARTBEAT_MAX_BYTES = 256 * 1024
AUDIT_HEARTBEAT_INTERVAL_S = 5.0
AUDIT_HEARTBEAT_STALE_S = 30.0
KV_HEARTBEAT_COUNTERS = (
    "kv_prefix_omitted", "kv_resource_omitted", "kv_hook_errors", "kv_hook_install_errors",
    "kv_prefix_publish_outside_scope", "kv_prefix_publish_nonlocal", "kv_prefix_publish_ineligible",
    "kv_prefix_publish_decode", "kv_prefix_publish_no_full_prompt", "kv_prefix_publish_block_skipped",
    "kv_prefix_confirm_ineligible", "kv_prefix_confirm_block_changed", "kv_prefix_confirm_invalid_id",
)
AUDIT_HEARTBEAT_OPTIONAL_COUNTERS = (
    *KV_HEARTBEAT_COUNTERS, "sglang_hook_errors", "vllm_hook_errors", "rotation_count",
)
AUDIT_SPAN_LOSS_KIND = "audit_span_loss"
AUDIT_SPAN_LOSS_SCHEMA = "runtime-audit-span-loss/1.0"


def parse_audit_heartbeat(data: bytes) -> dict:
    row = json.loads(data)
    if not isinstance(row, dict) or row.get("schema_version") != AUDIT_HEARTBEAT_SCHEMA:
        raise ValueError("invalid audit writer heartbeat schema")
    pid, dropped, written = (row.get(name) for name in ("pid", "dropped_spans", "written_spans"))
    if any(type(n) is not int or n < 0 for n in (pid, dropped, written)) or pid == 0:
        raise ValueError("invalid audit writer counters")
    stamp = row.get("updated_at")
    if not isinstance(stamp, str) or not datetime.fromisoformat(stamp).tzinfo:
        raise ValueError("audit writer heartbeat timestamp needs a timezone")
    if type(row.get("healthy")) is not bool:
        raise ValueError("audit writer health must be a boolean")
    pod_uid = row.get("pod_uid")
    if pod_uid is not None and (not isinstance(pod_uid, str) or len(pod_uid) > 128):
        raise ValueError("invalid audit writer Pod UID")
    dependencies = _parse_dependencies(row.get("dependencies"))
    generation = row.get("rotation_generation")
    return {
        **({"rotation_generation": generation}
           if isinstance(generation, str) and re.fullmatch(r"[a-f0-9]{32}", generation) else {}),
        **({"dependencies": dependencies} if dependencies is not None else {}),
        **{key: row[key] for key in AUDIT_HEARTBEAT_OPTIONAL_COUNTERS
           if type(row.get(key)) is int and row[key] >= 0},
        **{key: row[key] for key in ("rotation_max_bytes", "rotation_backup_count")
           if type(row.get(key)) is int and row[key] >= 0},
        "updated_at": stamp, "pid": pid, "pod_uid": pod_uid,
        "dropped_spans": dropped, "written_spans": written,
        "state": "ok" if row["healthy"] and dropped == 0 else "degraded",
    }


def _parse_dependencies(value):
    if not isinstance(value, dict):
        return None
    try:
        inventory = canonical_inventory(value["inventory"])
        digest = inventory_sha256(inventory)
        role, at = value["role"], value["registered_at"]
        modules = normalize_modules(value["runtime_modules"])
        truncated = value["imports_truncated"]
        if (value["sha256"] != digest or not isinstance(role, str) or len(role) > 24
                or not datetime.fromisoformat(at).tzinfo or type(truncated) is not bool):
            return None
    except (TypeError, ValueError, KeyError):
        # Inventory failure does not invalidate audit-loss information in the same heartbeat.
        return None
    return {
        "inventory": inventory, "sha256": digest, "role": role, "registered_at": at,
        "runtime_modules": modules, "imports_truncated": truncated,
    }


def _storage_bytes(directory):
    total = 0
    try:
        for path in directory.iterdir():
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    except OSError:
        return None
    return total


def collect_audit_writer_health(directory: str | Path, *, now: datetime | None = None) -> dict:
    now = now if now is not None else datetime.now(timezone.utc)
    writers = []
    stale = invalid = 0
    for path in sorted(Path(directory).glob(f"*{AUDIT_HEARTBEAT_SUFFIX}")):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                    raise ValueError("unsafe audit writer heartbeat")
                data = stream.read(AUDIT_HEARTBEAT_MAX_BYTES + 1)
            if len(data) > AUDIT_HEARTBEAT_MAX_BYTES:
                raise ValueError("audit writer heartbeat exceeds size limit")
            row = parse_audit_heartbeat(data)
        except (OSError, ValueError):
            invalid += 1
            continue
        age = (now - datetime.fromisoformat(row["updated_at"])).total_seconds()
        if not -5 <= age <= AUDIT_HEARTBEAT_STALE_S:
            stale += 1
            continue
        writers.append(row)
    rotations = sorted({(row["rotation_max_bytes"], row["rotation_backup_count"]) for row in writers
                        if row.get("rotation_max_bytes", 0) > 0 and "rotation_backup_count" in row})
    state = "unavailable"
    if writers:
        state = "degraded" if any(row["state"] == "degraded" for row in writers) else "ok"
    rotation_writers = [row for row in writers if "rotation_count" in row]
    generations = sorted({row["rotation_generation"] for row in rotation_writers if "rotation_generation" in row})
    complete_generations = bool(writers) and len(generations) == len(writers)
    return {
        "state": state, "writers": writers,
        "audit_storage_bytes": _storage_bytes(Path(directory)),
        "rotation_profiles": [{"max_bytes": size, "backup_count": backups} for size, backups in rotations],
        **{key: sum(row[key] for row in writers if key in row)
           for key in AUDIT_HEARTBEAT_OPTIONAL_COUNTERS
           if key != "rotation_count" and any(key in row for row in writers)},
        "rotation_count": sum(row["rotation_count"] for row in rotation_writers)
        if writers and len(rotation_writers) == len(writers) else None,
        "rotation_generation_sha256": hashlib.sha256("".join(generations).encode("ascii")).hexdigest()
        if complete_generations else None,
        "rotation_reporting_writers": len(rotation_writers),
        "fresh_writers": len(writers),
        "dropped_spans": sum(row["dropped_spans"] for row in writers) if writers else None,
        "stale_writers": stale, "invalid_heartbeats": invalid,
    }


def audit_drop_coverage(rows: Iterable[dict[str, Any]], start_dt: datetime, end_dt: datetime) -> dict[str, Any]:
    hit = 0
    for row in rows:
        if row.get("record_kind") != AUDIT_SPAN_LOSS_KIND:
            continue
        try:
            first = datetime.fromisoformat(row["start_wall"])
            last = datetime.fromisoformat(row["end_wall"])
            count = row["dropped_spans"]
            if (row.get("schema_version") != AUDIT_SPAN_LOSS_SCHEMA or type(count) is not int
                    or count <= 0 or not first.tzinfo or not last.tzinfo or first > last):
                raise ValueError("invalid drop report")
        except (KeyError, ValueError, TypeError):
            # An invalid loss report cannot establish complete coverage.
            hit += 1
            continue
        hit += first <= end_dt and start_dt <= last
    return {"state": "degraded", "dropped_span_reports": hit} if hit else {}

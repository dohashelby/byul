"""Bounded status snapshots for engine audit writers."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat

AUDIT_HEARTBEAT_SCHEMA = "runtime-audit-writer-heartbeat/1.0"
AUDIT_HEARTBEAT_SUFFIX = ".audit-heartbeat.json"
AUDIT_HEARTBEAT_MAX_BYTES = 4096
AUDIT_HEARTBEAT_INTERVAL_S = 5.0
AUDIT_HEARTBEAT_STALE_S = 30.0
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
    return {
        "updated_at": stamp, "pid": pid, "pod_uid": pod_uid,
        "dropped_spans": dropped, "written_spans": written,
        "state": "ok" if row["healthy"] and dropped == 0 else "degraded",
    }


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
    state = "unavailable"
    if writers:
        state = "degraded" if any(row["state"] == "degraded" for row in writers) else "ok"
    return {
        "state": state, "writers": writers,
        "dropped_spans": sum(row["dropped_spans"] for row in writers) if writers else None,
        "stale_writers": stale, "invalid_heartbeats": invalid,
    }

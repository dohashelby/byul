"""Single-pass KV consumer/producer identity lookup in retained Gateway rows."""

import json
import os

from serving_runtime.observation.window_reader import DEFAULT_MAX_AUDIT_ROWS, DEFAULT_MAX_READ_BYTES


def read_kv_request_records(gateway, request_ids):
    """Bound bytes, rows and selected records. A changing snapshot stays unknown."""
    try:
        return _read_snapshot(gateway, request_ids)
    except (OSError, ValueError, OverflowError, RecursionError):
        return None


def _read_snapshot(gateway, request_ids):
    grouped = {}
    with gateway.read_snapshot() as (source, before):
        if before.st_size > DEFAULT_MAX_READ_BYTES:
            return None
        consumed = 0
        rows = 0
        while consumed < before.st_size:
            raw = source.readline(min(8 * 1024 * 1024 + 1, before.st_size - consumed))
            if not raw or not raw.endswith(b"\n") or len(raw) > 8 * 1024 * 1024:
                return None
            consumed += len(raw)
            rows += 1
            if rows > DEFAULT_MAX_AUDIT_ROWS:
                return None
            try:
                row = json.loads(raw)
            except (ValueError, RecursionError):
                return None
            if not isinstance(row, dict):
                return None
            rid = row.get("request_id")
            if not isinstance(rid, str) or rid not in request_ids or row.get("phase") not in ("started", "final"):
                continue
            selected = grouped.setdefault(rid, [])
            # Keep duplicate evidence without unbounded allocation.
            if len(selected) >= 4:
                return None
            selected.append(row)
        after = os.fstat(source.fileno())
        current = gateway.path.stat()
        signature = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if signature(before) != signature(after) or signature(after) != signature(current):
            return None
    return grouped

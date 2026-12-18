"""Single-pass KV consumer/producer identity lookup in retained Gateway rows."""

from io import BytesIO
import json
import os

from serving_runtime.observation.window_reader import DEFAULT_MAX_AUDIT_ROWS, DEFAULT_MAX_READ_BYTES


_DASHBOARD_BYTES = 48 * 1024 * 1024


def read_kv_request_records(gateway, request_ids):
    """Bound bytes, rows and selected records. A changing snapshot stays unknown."""
    try:
        return _read_snapshot(gateway, request_ids)
    except (SnapshotLimitExceeded, OSError, ValueError, OverflowError, RecursionError):
        return None


class SnapshotLimitExceeded(Exception):
    """The retained journal exceeds the bulk read budget."""


def _read_snapshot(gateway, request_ids, *, bulk=False):
    if bulk and gateway.path.stat().st_size <= _DASHBOARD_BYTES:
        # Capture bytes under the same lock as the dashboard. Parse after the
        # writer resumes, so unrelated appends cannot invalidate this prefix.
        gateway._check_uncertain_marker()
        captured = gateway._stable_tail(min(DEFAULT_MAX_READ_BYTES, _DASHBOARD_BYTES))
        gateway._check_uncertain_marker()
        if captured is None:
            return None
        raw, offset, size = captured
        if offset:
            raise SnapshotLimitExceeded
        return _group_snapshot(BytesIO(raw), size, request_ids, bulk=True)
    # Stream larger snapshots without holding the writer lock. Reject a
    # concurrent change rather than accepting an incomplete identity join.
    with gateway.read_snapshot() as (source, before):
        if bulk:
            with gateway._open(os.O_RDONLY) as checked:
                current = os.fstat(checked.fileno())
                if (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino):
                    return None
        if before.st_size > DEFAULT_MAX_READ_BYTES:
            raise SnapshotLimitExceeded
        grouped = _group_snapshot(source, before.st_size, request_ids, bulk=bulk)
        after = os.fstat(source.fileno())
        current = gateway.path.stat()
        signature = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if signature(before) != signature(after) or signature(after) != signature(current):
            return None
    return grouped


def _group_snapshot(source, size, request_ids, *, bulk):
    grouped = {}
    consumed = 0
    rows = 0
    while consumed < size:
        raw = source.readline(min(8 * 1024 * 1024 + 1, size - consumed))
        if not raw or not raw.endswith(b"\n") or len(raw) > 8 * 1024 * 1024:
            return None
        consumed += len(raw)
        rows += 1
        if rows > DEFAULT_MAX_AUDIT_ROWS:
            raise SnapshotLimitExceeded
        try:
            row = json.loads(raw)
        except (ValueError, RecursionError):
            return None
        if not isinstance(row, dict):
            return None
        rid = row.get("request_id")
        if not isinstance(rid, str) or (not bulk and rid not in request_ids) or row.get("phase") not in ("started", "final"):
            continue
        if bulk:
            if len(grouped) >= 20000 and rid not in grouped:
                raise SnapshotLimitExceeded
            # Keep only fields used to verify the consumer/producer join.
            row = {key: row.get(key) for key in (
                "phase", "recorded_at", "request_id", "upstream_request_id", "backend_kind",
                "environment", "run_id", "observation_session_id", "decision", "auth", "delivery", "request",
            )}
            for field, keys in (("auth", ("state", "principal_id", "group_id")),
                                ("decision", ("result",)), ("request", ("cache_isolation",)),
                                ("delivery", ("attempted", "backend_pod"))):
                if isinstance(row[field], dict):
                    row[field] = {name: row[field].get(name) for name in keys}
        selected = grouped.setdefault(rid, [])
        # Keep duplicate evidence without unbounded allocation.
        if len(selected) >= 4:
            return None
        selected.append(row)
    return grouped

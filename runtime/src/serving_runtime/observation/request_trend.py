"""One bounded, read-only journal snapshot for the overview chart and totals."""

from datetime import datetime
import json
import re
import threading

from .store import JsonlStore


_MAX_BYTES = 48 * 1024 * 1024
_MAX_ROWS = 16384
_MAX_REQUESTS = 4096
_MAX_LINE = 256 * 1024
_READER = threading.BoundedSemaphore(1)
# Leave room for a concurrent list/trend poll within the Platform's 5 s read timeout.
_READER_WAIT_S = 3.0


def _point(row, result):
    stamp = row.get("recorded_at")
    if not isinstance(stamp, str) or len(stamp) > 40 or datetime.fromisoformat(stamp).tzinfo is None:
        raise ValueError("invalid timestamp")
    reason = row.get("decision", {}).get("reason_code") if result != "INCOMPLETE" else None
    if not isinstance(reason, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", reason):
        reason = None
    return {"recorded_at": stamp, "result": result, "reason_code": reason}


def _project(raw, offset, results, project=None):
    # Read newest first. Keep the newest final even when a started row was appended later.
    points = {}
    incomplete = set()
    responses = {}
    corrupt = 0
    capped = False
    end = len(raw)
    if end and raw[-1:] != b"\n":
        end = raw.rfind(b"\n") + 1
        corrupt += 1
    for _ in range(_MAX_ROWS):
        if not end:
            break
        start = raw.rfind(b"\n", 0, end - 1) + 1
        if start == 0 and offset:
            break
        stop, end = end - 1, start
        if stop - start > _MAX_LINE:
            corrupt += 1
            continue
        try:
            row = json.loads(raw[start:stop].decode("utf-8"))
            if not isinstance(row, dict):
                raise ValueError
            rid, phase = row.get("request_id"), row.get("phase")
            if not isinstance(rid, str) or not rid or len(rid) > 128:
                raise ValueError
            if rid in points and (phase != "final" or rid not in incomplete):
                continue
            if phase == "response_started":
                _point(row, "INCOMPLETE")
                if len(responses) < _MAX_REQUESTS:
                    responses.setdefault(rid, row)
                elif rid not in responses:
                    capped = True
                continue
            if phase == "started":
                result = "INCOMPLETE"
            elif phase == "final" and isinstance(row.get("decision"), dict):
                result = row["decision"].get("result")
                if result not in results:
                    raise ValueError
            else:
                raise ValueError
            if rid not in points and len(points) >= _MAX_REQUESTS:
                capped = True
                continue
            response = responses.get(rid) if phase == "started" else None
            point = _point(response if response is not None else row, result)
            points[rid] = point if project is None else project(row, response)
            responses.pop(rid, None)
            if phase == "started":
                incomplete.add(rid)
            else:
                incomplete.discard(rid)
        except (ValueError, RecursionError, UnicodeError, OverflowError):
            corrupt += 1
    return list(points.values()), corrupt, bool(end or offset or corrupt or capped or responses)


def dashboard_summary(store: JsonlStore, results, *, project=None):
    # Permit one larger read per process. Parse outside the writer lock.
    if not _READER.acquire(timeout=_READER_WAIT_S):
        raise OSError("overview read in progress")
    try:
        raw, offset, _ = store._stable_tail(_MAX_BYTES) or (b"", 0, 0)
        points, corrupt, cut = _project(raw, offset, results, project)
    finally:
        _READER.release()
    counts = dict.fromkeys((*results, "INCOMPLETE"), 0)
    for point in points:
        counts[point["result"]] += 1
    incomplete = counts.pop("INCOMPLETE")
    return {
        "counts": counts,
        "incomplete": incomplete,
        "total": len(points),
        "trend": points,
        "corrupt_lines": {"gateway": corrupt},
        "window": {"truncated": cut, "counts_lower_bound": cut, "total_lower_bound": len(points),
                   "max_bytes": _MAX_BYTES, "max_records": _MAX_ROWS, "max_requests": _MAX_REQUESTS},
    }

"""Bounded retained-journal search with selection before result limits."""
import json
import os

from serving_runtime.observation.observation_time_index import database_path, indexed_window

SCAN_BYTES = 64 * 1024 * 1024
SCAN_RECORDS = 65536
RESULT_BYTES = 4 * 1024 * 1024
RESULT_RECORDS = 4096


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_uid, info.st_gid, info.st_mode)


def read_scoped(store, matches, event_key=None, *, start=None, end=None):
    """Search newest first through a checked stable file; never prove omitted absence.

    Read at most64MiB/65536lines and retain at most4MiB/4096matching rows.
    An explicitly selected key gets a reserved result slot within those limits.
    Timestamps may be unordered, so never stop on an out-of-window timestamp.
    """
    # Reuse the producer-maintained, identity/fingerprint-bound time index.
    # This is read-only: a missing/stale index is never rebuilt by a query.
    if start is not None and end is not None and database_path(store.path).exists():
        indexed, coverage = indexed_window(store.path, start, end, RESULT_BYTES)
        if coverage["index_state"] == "ready" and not coverage["truncated"]:
            selected = [item for item in indexed if matches(item)]
            pinned = next((item for item in selected if event_key and item.get("event_key") == event_key), None)
            limited = len(selected) > RESULT_RECORDS
            selected = selected[-RESULT_RECORDS:]
            if pinned is not None and not any(item is pinned for item in selected):
                selected[0] = pinned
            return selected, [], limited
    rows, corrupt = [], []
    scanned = selected_bytes = 0
    limited = False
    pinned = None

    def accept(raw):
        nonlocal scanned, selected_bytes, limited, pinned
        scanned += 1
        try:
            item = json.loads(raw.decode('utf-8'))
            if not isinstance(item, dict):
                raise ValueError('not an object')
        except (UnicodeError, ValueError, RecursionError):
            limited = True
            if len(corrupt) < 20:
                corrupt.append({'line': None, 'reason': 'invalid record in scoped journal search'})
            return
        if not matches(item):
            return
        if event_key and item.get('event_key') == event_key and pinned is None:
            pinned = (item, len(raw))
        if len(rows) >= RESULT_RECORDS or selected_bytes + len(raw) > RESULT_BYTES:
            limited = True
        else:
            rows.append((item, len(raw)))
            selected_bytes += len(raw)

    with store._lock:
        opened = False
        try:
            with store._open(os.O_RDONLY) as stream:
                opened = True
                before = os.fstat(stream.fileno())
                cursor = before.st_size
                earliest = max(0, cursor - SCAN_BYTES)
                limited = earliest > 0
                buffer = b''
                eof = True
                stopped = False
                while cursor > earliest and not stopped:
                    length = min(65536, cursor - earliest)
                    cursor -= length
                    stream.seek(cursor)
                    block = stream.read(length)
                    if len(block) != length:
                        raise OSError('short scoped journal read')
                    parts = (block + buffer).split(b'\n')
                    buffer = parts[0]
                    for raw in reversed(parts[1:]):
                        if eof:
                            eof = False
                            if raw:
                                limited = True
                                corrupt.append({'line': None, 'reason': 'incomplete trailing JSONL record'})
                            continue
                        if len(raw) > RESULT_BYTES:
                            limited = True
                            if len(corrupt) < 20:
                                corrupt.append({'line': None, 'reason': 'oversized scoped journal record'})
                        else:
                            accept(raw)
                        if scanned >= SCAN_RECORDS:
                            stopped = limited = True
                            break
                    if len(buffer) > RESULT_BYTES:
                        stopped = limited = True
                if not stopped and earliest == 0:
                    if eof and buffer:
                        limited = True
                        corrupt.append({'line': None, 'reason': 'incomplete trailing JSONL record'})
                    elif not eof and buffer:
                        accept(buffer)
                after = os.fstat(stream.fileno())
                current = os.stat(store.path, follow_symlinks=False)
                if _identity(before) != _identity(after) or _identity(after) != _identity(current):
                    raise OSError('record journal changed during scoped read')
        except FileNotFoundError:
            if opened:
                raise OSError('record journal disappeared during scoped read') from None
            return [], [], False
    if pinned is not None and not any(item is pinned[0] for item, _ in rows):
        while rows and (len(rows) >= RESULT_RECORDS or selected_bytes + pinned[1] > RESULT_BYTES):
            _, size = rows.pop()
            selected_bytes -= size
        rows.append(pinned)
    rows.reverse()
    return [item for item, _ in rows], corrupt, limited

"""Time lookup for the Gateway observation journal's validated SQLite snapshot."""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat

from serving_runtime.observation.store import JsonlStore

TIME_FIELDS = ("observed_at", "recorded_at", "time")
FINGERPRINT_BYTES = 4096


def database_path(path: Path) -> Path:
    name = "observation_event_keys.sqlite3" if path.name == "observations.jsonl" else path.name + ".keys.sqlite3"
    return path.with_name(name)


def journal_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def journal_fingerprint(source, size):
    """Bind the retained tail without rescanning an append-only journal.

    This detects repairs in the last block even when stat timestamps collide.
    Earlier same-size edits outside this block still require atomic replacement.
    """
    offset = max(0, size - FINGERPRINT_BYTES)
    length = size - offset
    source.seek(offset)
    data = source.read(length)
    if len(data) != length:
        raise OSError("observation journal fingerprint read was incomplete")
    return offset, length, hashlib.sha256(data).hexdigest()


def fingerprint_matches(db, source, size):
    saved = db.execute(
        "SELECT offset, length, sha256 FROM observation_journal_fingerprint WHERE id=1"
    ).fetchone()
    return saved is not None and saved == journal_fingerprint(source, size)


def record_times(record):
    stamps = set()
    for field in TIME_FIELDS:
        try:
            at = datetime.fromisoformat(record[field])
            if at.tzinfo is not None:
                stamps.add(at.timestamp())
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
    return stamps


def indexed_window(path, start, end, max_read_bytes):
    """Read only indexed rows and report whether they cover the current file."""
    store = JsonlStore(path)
    database = database_path(path)
    rows = []
    lower, upper = start.timestamp(), end.timestamp()
    coverage = dict(
        bytes_read=0, max_read_bytes=max_read_bytes, byte_limit_hit=False, truncated=False,
        read_errors=0, corrupt_lines=0, relay_gap_overlap=False, files_read=0, index_state="ready",
        stop_at_lower_bound=False, record_count=0, oldest_record_wall=None,
    )
    with store.locked():
        try:
            info = database.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError("observation time index ownership or permissions")
            with store._open(os.O_RDONLY) as source:
                journal = os.fstat(source.fileno())
                db = sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True)
                try:
                    db.execute("BEGIN")
                    binding = db.execute(
                        "SELECT device, inode, size, modified, invalid FROM observation_time_state WHERE id=1"
                    ).fetchone()
                    integrity = db.execute("SELECT dirty FROM observation_index_integrity WHERE id=1").fetchone()
                    if (binding is None or binding[:4] != journal_identity(journal) or integrity != (0,)
                            or not fingerprint_matches(db, source, journal.st_size)):
                        coverage.update(truncated=True, index_state="stale")
                        return rows, coverage
                    if type(binding[4]) is not int or binding[4] < 0:
                        raise ValueError("invalid observation index coverage")
                    coverage.update(files_read=1, corrupt_lines=binding[4], truncated=bool(binding[4]))
                    for offset, size in db.execute(
                        "SELECT DISTINCT offset, length FROM observation_times WHERE stamp BETWEEN ? AND ?",
                        (lower, upper),
                    ):
                        if type(offset) is not int or type(size) is not int or not 0 <= offset < offset + size <= journal.st_size:
                            raise ValueError("observation index range outside journal")
                        if coverage["bytes_read"] + size > max_read_bytes:
                            coverage.update(truncated=True, byte_limit_hit=True)
                            break
                        source.seek(offset)
                        data = source.read(size)
                        coverage["bytes_read"] += len(data)
                        record = json.loads(data)
                        if (len(data) != size or not data.endswith(b"\n") or not isinstance(record, dict)
                                or not any(lower <= value <= upper for value in record_times(record))):
                            raise ValueError("observation index range does not match journal")
                        rows.append((offset, record))
                    if (journal_identity(os.fstat(source.fileno())) != journal_identity(journal)
                            or not fingerprint_matches(db, source, journal.st_size)):
                        raise ValueError("observation journal changed during read")
                finally:
                    db.close()
        except FileNotFoundError:
            coverage.update(truncated=True, index_state="missing")
        except (OSError, sqlite3.Error, ValueError, RecursionError):
            coverage.update(truncated=True, index_state="unreadable", read_errors=1)
            rows.clear()
    coverage["record_count"] = len(rows)
    return [record for _, record in sorted(rows, key=lambda item: item[0])], coverage

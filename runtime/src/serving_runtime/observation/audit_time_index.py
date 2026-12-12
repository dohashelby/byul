"""A local index of complete audit byte ranges, including ranges with reversed clocks."""

from datetime import datetime
import json
import os
import stat
from pathlib import Path

from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic


AUDIT_TIME_FIELDS = ("start_wall", "end_wall", "wall")
INDEX_LIMIT = 2 * 1024 * 1024
PAGE_BYTES = 512 * 1024
MAX_PAGES = 16384


def index_path(path):
    return path.with_name(path.name + ".time-index.json")


def _signature(info):
    return [info.st_ino, info.st_size, info.st_mtime_ns]


def _range(data, offset):
    earliest, latest = None, None
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            stamps = [datetime.fromisoformat(row[key]) for key in AUDIT_TIME_FIELDS if key in row]
            if not stamps or any(stamp.tzinfo is None for stamp in stamps):
                return [offset, offset + len(data), None, None]
            lower, upper = min(stamps).timestamp(), max(stamps).timestamp()
        except (ValueError, TypeError, RecursionError):
            return [offset, offset + len(data), None, None]
        earliest = lower if earliest is None else min(earliest, lower)
        latest = upper if latest is None else max(latest, upper)
    return [offset, offset + len(data), earliest, latest]


def _load(path, info):
    try:
        fd = os.open(index_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            index_info = os.fstat(fd)
            if (not stat.S_ISREG(index_info.st_mode) or index_info.st_uid != info.st_uid
                    or index_info.st_mode & 0o022):
                return None
            data = source.read(INDEX_LIMIT + 1)
        if len(data) > INDEX_LIMIT:
            return None
        index = json.loads(data)
        if index["file"] != _signature(info):
            return None
        ranges = index["ranges"]
        if not isinstance(ranges, list) or len(ranges) > MAX_PAGES:
            return None
        cursor = 0
        for start, end, lower, upper in ranges:
            if type(start) is not int or type(end) is not int or start != cursor or not start < end <= info.st_size:
                return None
            if (lower is not None or upper is not None) and (
                type(lower) not in (int, float) or type(upper) not in (int, float) or not lower <= upper
            ):
                return None
            cursor = end
        return ranges if cursor == info.st_size else None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def _build(path, limit):
    ranges = []
    with path.open("rb") as stream:
        while (offset := stream.tell()) < limit:
            data = stream.read(min(PAGE_BYTES, limit - offset))
            if stream.tell() < limit and not data.endswith(b"\n"):
                data += stream.readline(min(PAGE_BYTES, limit - stream.tell()))
            if not data.endswith(b"\n") or len(ranges) >= MAX_PAGES:
                return None
            ranges.append(_range(data, offset))
    return ranges


def index_append(path: Path, previous: os.stat_result | None, content: bytes):
    """Extend the index after an append, rebuilding a legacy prefix once."""
    current = path.stat()
    size = previous.st_size if previous is not None else 0
    if current.st_size != size + len(content) or not content.endswith(b"\n"):
        return
    if previous is not None and current.st_ino != previous.st_ino:
        return
    ranges = _load(path, previous) if previous is not None else []
    if ranges is None:
        ranges = _build(path, size)
    if ranges is None or len(ranges) >= MAX_PAGES or _signature(path.stat()) != _signature(current):
        return
    ranges.append(_range(content, size))
    destination = index_path(path)
    document = json.dumps({"file": _signature(current), "ranges": ranges}, separators=(",", ":")).encode()
    if len(document) < INDEX_LIMIT:
        write_atomic(destination, document, options=AtomicWriteOptions(mkstemp=True, final_mode=0o640))


def overlap_ranges(path, info, start, end):
    """Return newest-first file ranges or None when coverage requires a full scan."""
    ranges = _load(path, info)
    if ranges is None:
        return None
    lower, upper = start.timestamp(), end.timestamp()
    return [(offset, stop) for offset, stop, first, last in reversed(ranges)
            if first is None or last >= lower and first <= upper]

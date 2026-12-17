"""Durable JSON Lines storage for MVP observations."""

import fcntl
import json
import os
import stat
from collections import deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
import threading
from typing import Any, Callable, Collection
from uuid import uuid4

from .collection_privacy import CollectionPrivacy
from .request_signals import RequestSignals


_PATH_LOCKS: dict[str, threading.RLock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def unique_event_keys(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Keep the first retained row per event key within one bounded query."""
    seen: set[str] = set()
    unique = []
    duplicates = 0
    for record in records:
        key = record.get("event_key")
        if isinstance(key, str) and key:
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
        unique.append(record)
    return unique, duplicates


def _lock_for(path: Path) -> threading.RLock:
    # Several modules open their own JsonlStore on the same file. One lock per
    # path keeps a retention rewrite from racing their appends in this process.
    key = os.path.abspath(path)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = _PATH_LOCKS[key] = threading.RLock()
        return lock


class RewriteCommittedError(OSError):
    """A rewrite replaced the target, but its directory sync did not finish."""

    def __init__(self, *, kept: int, removed: int, cause: OSError) -> None:
        super().__init__("rewrite committed but directory durability is uncertain")
        self.kept = kept
        self.removed = removed
        self.cause_type = type(cause).__name__


class AppendRollbackError(OSError):
    """An interrupted append could not be rolled back durably."""


@dataclass(eq=False)
class _PendingAppend:
    record: dict[str, Any]
    done: bool = False
    failure: BaseException | None = None


class _AppendGroup:
    """Let concurrent producers share a durable write with no batching timer."""

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._pending: list[_PendingAppend] = []
        self._writing = False
        self.max_pending = 16

    def append(self, record: dict[str, Any], commit: Callable[[list[dict[str, Any]]], None]) -> None:
        item = _PendingAppend(record)
        with self._condition:
            self._condition.wait_for(lambda: len(self._pending) < self.max_pending)
            self._pending.append(item)
            self._condition.wait_for(
                lambda: item.done or (not self._writing and self._pending[0] is item)
            )
            if item.done:
                if isinstance(item.failure, AppendRollbackError):
                    raise AppendRollbackError(str(item.failure)) from item.failure
                if item.failure is not None:
                    raise OSError(f"durable journal write failed: {item.failure}") from item.failure
                return
            batch, self._pending = self._pending, []
            self._writing = True
            if len(batch) == self.max_pending:
                # Only producers blocked by a full queue can advance here.
                # Followers still wait for the durable result.
                self._condition.notify_all()
        failure = None
        try:
            commit([entry.record for entry in batch])
        except BaseException as error:
            failure = error
            raise
        finally:
            with self._condition:
                for entry in batch:
                    entry.failure = failure
                    entry.done = True
                self._writing = False
                self._condition.notify_all()


class JsonlStore:
    """Append dictionaries as durable UTF-8 JSON Lines records."""

    def __init__(
        self, path: str | Path, *, allowed_reader_gids: Collection[int] = (),
        rollback_appends: bool = False, coalesce_appends: bool = False,
    ) -> None:
        self.path = Path(path)
        self._rollback_appends = rollback_appends or coalesce_appends
        self._append_group = _AppendGroup() if coalesce_appends else None
        # Only the request writer opts in. Retention rewrites and reads must
        # never change the counters, even when they access the same file.
        self.request_signals: RequestSignals | None = None
        self.collection_privacy: CollectionPrivacy | None = None
        self._append_uncertain = False
        self._lock = _lock_for(self.path)
        if any(type(gid) is not int or gid < 0 for gid in allowed_reader_gids):
            raise ValueError("reader groups must be non-negative integer GIDs")
        self._allowed_reader_gids = frozenset(allowed_reader_gids)

    @contextmanager
    def _open(self, flags: int, *, create: bool = False, buffering: int = -1):
        """Pin the containing directory and reject unsafe existing files.

        Existing directories and files are never chmod'ed. Shared read access
        requires an explicit reader GID; write access belongs to the writer UID.
        """
        parent_path = self.path.parent
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            try:
                directory = os.open(parent_path, directory_flags)
            except FileNotFoundError:
                if not create:
                    raise
                parent_path.mkdir(mode=0o700, parents=True, exist_ok=True)
                directory = os.open(parent_path, directory_flags)
        except PermissionError:
            raise PermissionError(f"{self.path.name}: record directory access denied") from None
        descriptor = -1
        try:
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o022:
                raise PermissionError(f"{self.path.name}: record directory owner or write permissions are unsafe")
            try:
                descriptor = os.open(
                    self.path.name,
                    flags | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_CREAT if create else 0),
                    0o640 if self._allowed_reader_gids else 0o600,
                    dir_fd=directory,
                )
            except PermissionError:
                raise PermissionError(f"{self.path.name}: record file access denied") from None
            info = os.fstat(descriptor)
            mode = stat.S_IMODE(info.st_mode)
            if not stat.S_ISREG(info.st_mode):
                raise PermissionError(f"{self.path.name}: record file is not a regular file")
            if info.st_uid != os.geteuid():
                raise PermissionError(f"{self.path.name}: record file owner differs from writer UID")
            if mode & 0o137 or (mode & 0o040 and info.st_gid not in self._allowed_reader_gids):
                raise PermissionError(f"{self.path.name}: record file reader permissions are unsafe (mode {mode:04o})")
            if create and self._allowed_reader_gids:
                if info.st_gid not in self._allowed_reader_gids:
                    raise PermissionError(f"{self.path.name}: record file group differs from reader group")
                if mode != 0o640:
                    os.fchmod(descriptor, 0o640)
            try:
                current = os.stat(self.path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                raise OSError("record file disappeared after opening") from None
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise PermissionError(f"{self.path.name}: record file changed while opening")
            with os.fdopen(descriptor, "ab" if flags & os.O_APPEND else "rb", buffering=buffering) as stream:
                descriptor = -1
                yield stream
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            os.close(directory)

    @contextmanager
    def locked(self):
        """Serialize retention with writes. Submit coalesced appends outside this context."""
        with self._lock:
            yield

    @contextmanager
    def read_snapshot(self):
        """Open an inode and capture a stable EOF under the writer's path lock.

        Hold the descriptor until the caller finishes reading. The caller
        must limit reads to the returned size; later appends may roll back.
        """
        with ExitStack() as close:
            with self.locked():
                source = close.enter_context(self.path.open("rb"))
                fd = source.fileno()
                fcntl.flock(fd, fcntl.LOCK_SH)
                try:
                    self._check_uncertain_marker()
                    info = os.fstat(fd)
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            yield source, info

    def check_writable(self) -> None:
        """Use the append boundary even when preflighting an empty journal."""
        with self._lock:
            self._require_append_boundary()
            with self._open(os.O_WRONLY | os.O_APPEND, create=True):
                pass
            if self._rollback_appends:
                with self.read_snapshot() as (source, info):
                    if info.st_size:
                        source.seek(info.st_size - 1)
                        if source.read(1) != b"\n":
                            self._append_uncertain = True
                            raise AppendRollbackError("journal ends at a partial row")

    def _uncertain_marker(self) -> Path:
        return self.path.with_name(self.path.name + ".append-uncertain")

    def _check_uncertain_marker(self) -> None:
        try:
            self._uncertain_marker().lstat()
        except FileNotFoundError:
            return
        raise AppendRollbackError("journal has an unreconciled append boundary")

    def _mark_uncertain_boundary(self) -> None:
        self._append_uncertain = True
        marker = self._uncertain_marker()
        try:
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            directory = os.open(marker.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            # The process remains fail-closed even if the damaged volume cannot persist the marker.
            pass

    def _require_append_boundary(self) -> None:
        if self._append_uncertain:
            raise AppendRollbackError("journal append boundary is uncertain")
        if self._rollback_appends:
            self._check_uncertain_marker()

    def append(self, record: dict[str, Any]) -> None:
        if self._append_group is not None:
            self._append_group.append(record, self.append_batch)
            return
        if self._rollback_appends:
            self.append_batch([record])
            return
        with self._lock, self._open(os.O_WRONLY | os.O_APPEND, create=True) as output:
            output.write((json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
            output.flush()
            os.fsync(output.fileno())

    def enable_request_monitoring(self) -> None:
        """Register the Gateway journal during collector setup, before serving."""
        with self._lock:
            if self.collection_privacy is None:
                self.collection_privacy = CollectionPrivacy()
                self.request_signals = RequestSignals()

    def append_batch(self, records: list[dict[str, Any]]) -> None:
        if not records:
            return
        monitor = self.collection_privacy
        if monitor is not None:
            prepared = [monitor.prepare(record) for record in records]
            records = [row for row, _, _ in prepared]
        data = [(json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8") for record in records]
        with self._lock:
            self._require_append_boundary()
            with self._open(os.O_WRONLY | os.O_APPEND, create=True, buffering=0) as output:
                self._write_batch(output, data)
            if monitor is not None:
                monitor.committed(prepared)
            if self.request_signals is not None:
                self.request_signals.observe(records)

    def _write_batch(self, output, data: list[bytes]) -> None:
        fd = output.fileno()
        if self._rollback_appends:
            fcntl.flock(fd, fcntl.LOCK_EX)
        start = os.fstat(fd).st_size
        if self._append_group is not None and 1 < len(data) <= self._append_group.max_pending:
            # One write for an existing small coalesced batch. Keep the same
            # checked descriptor, partial-write rollback and durability boundary.
            data = [b"".join(data)]
        try:
            for row in data:
                if output.write(row) != len(row):
                    raise OSError("short journal write")
            os.fsync(fd)
        except OSError:
            try:
                os.ftruncate(fd, start)
                os.fsync(fd)
            except OSError as rollback_error:
                if self._rollback_appends:
                    self._mark_uncertain_boundary()
                    raise AppendRollbackError("journal append rollback failed") from rollback_error
                raise
            raise

    def read_all(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        records: list[dict[str, Any]] = []
        corrupt: list[dict[str, Any]] = []
        with self._lock:
            try:
                with self._open(os.O_RDONLY) as source:
                    for line_number, raw_line in enumerate(source, start=1):
                        try:
                            document = json.loads(raw_line.decode("utf-8"))
                            if not isinstance(document, dict):
                                raise ValueError("record is not a JSON object")
                        except (
                            UnicodeDecodeError,
                            json.JSONDecodeError,
                            ValueError,
                            RecursionError,
                        ) as error:
                            corrupt.append({"line": line_number, "reason": str(error)})
                            continue
                        records.append(document)
            except FileNotFoundError:
                return [], []
        return records, corrupt

    def recent_field_values(
        self,
        field: str,
        *,
        max_records: int,
        max_line_bytes: int = 1024 * 1024,
        max_value_chars: int = 256,
    ) -> list[str | None]:
        """Scan a journal with bounded memory, retaining one small field per row.

        This is for restart state such as observation deduplication. A journal
        can grow far beyond the process memory limit; ``read_all`` cannot be
        used to recover a small tail of keys from it.
        """
        if (
            not isinstance(field, str) or not field
            or type(max_records) is not int or max_records <= 0
            or type(max_line_bytes) is not int or max_line_bytes <= 0
            or type(max_value_chars) is not int or max_value_chars <= 0
        ):
            raise ValueError("bounded journal field limits required")
        values: deque[str | None] = deque(maxlen=max_records)
        with self._lock:
            try:
                with self._open(os.O_RDONLY) as source:
                    while raw := source.readline(max_line_bytes + 1):
                        if len(raw) > max_line_bytes:
                            # A malformed oversized row must not become one
                            # unbounded Python allocation. Discard to newline.
                            while raw and not raw.endswith(b"\n"):
                                raw = source.readline(max_line_bytes + 1)
                            continue
                        try:
                            record = json.loads(raw.decode("utf-8"))
                            if not isinstance(record, dict):
                                continue
                        except (UnicodeDecodeError, ValueError, RecursionError):
                            continue
                        value = record.get(field)
                        values.append(
                            value if isinstance(value, str) and 0 < len(value) <= max_value_chars else None
                        )
            except FileNotFoundError:
                return []
        return list(values)

    def read_recent(
        self, *, max_bytes: int = 4 * 1024 * 1024, max_records: int = 4096
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """Read only a protected stable tail; omitted history remains explicit."""
        rows, corrupt, truncated, _ = self.read_recent_with_metadata(max_bytes=max_bytes, max_records=max_records)
        return rows, corrupt, truncated

    def read_recent_with_metadata(
        self, *, max_bytes: int = 4 * 1024 * 1024, max_records: int = 4096
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool, dict[str, Any]]:
        """Describe one stable file read, independently of sensor collection coverage.

        Offsets delimit the raw bytes read before partial lines or rows are
        discarded. A clean read to offset zero describes only the current file.
        """
        if (
            type(max_bytes) is not int
            or not 0 < max_bytes <= 4 * 1024 * 1024
            or type(max_records) is not int
            or not 0 < max_records <= 4096
        ):
            raise ValueError("bounded journal tail limits required")
        snapshot = self._stable_tail(max_bytes)
        if snapshot is None:
            return [], [], False, {
                "file_state": "missing", "file_bytes": None,
                "read_start_offset": None, "read_end_offset": None,
                "byte_limit_hit": False, "record_limit_hit": False,
                "incomplete_final_line": False, "corrupt_record_count": 0,
                "retained_record_count": 0,
            }
        raw, offset, file_bytes = snapshot
        byte_limit_hit = offset > 0
        incomplete_final_line = bool(raw and not raw.endswith(b"\n"))
        corrupt = []
        if offset:
            boundary = raw.find(b"\n")
            raw = raw[boundary + 1 :] if boundary >= 0 else b""
        if incomplete_final_line:
            boundary = raw.rfind(b"\n")
            raw = raw[: boundary + 1] if boundary >= 0 else b""
            corrupt.append({"line": None, "reason": "incomplete trailing JSONL record"})
        # Bound list allocation too: millions of tiny lines must not produce
        # millions of Python objects before the row ceiling is applied.
        parts = raw.rsplit(b"\n", max_records + 1)[:-1]
        record_limit_hit = len(parts) > max_records
        if record_limit_hit:
            parts = parts[-max_records:]
        truncated = byte_limit_hit or record_limit_hit or incomplete_final_line
        lines = [part + b"\n" for part in parts]
        rows = []
        for index, line in enumerate(lines):
            try:
                value = json.loads(line.decode("utf-8"))
                if type(value) is not dict:
                    raise ValueError("record is not a JSON object")
                rows.append(value)
            except (UnicodeDecodeError, ValueError, RecursionError) as error:
                corrupt.append({"line": None if truncated else index + 1, "reason": type(error).__name__})
        return rows, corrupt, truncated, {
            "file_state": "read", "file_bytes": file_bytes,
            "read_start_offset": offset, "read_end_offset": file_bytes,
            "byte_limit_hit": byte_limit_hit, "record_limit_hit": record_limit_hit,
            "incomplete_final_line": incomplete_final_line,
            "corrupt_record_count": len(corrupt) - int(incomplete_final_line),
            "retained_record_count": len(rows),
        }

    def _stable_tail(self, max_bytes: int) -> tuple[bytes, int, int] | None:
        if type(max_bytes) is not int or not 0 < max_bytes <= 48 * 1024 * 1024:
            raise ValueError("bounded journal snapshot required")
        with self._lock:
            opened = False
            try:
                with self._open(os.O_RDONLY) as source:
                    opened = True
                    before = os.fstat(source.fileno())
                    offset = max(0, before.st_size - max_bytes)
                    source.seek(offset)
                    raw = source.read(max_bytes + 1)
                    after = os.fstat(source.fileno())
                    current = os.stat(self.path, follow_symlinks=False)
                    identity = lambda v: (
                        v.st_dev,
                        v.st_ino,
                        v.st_size,
                        v.st_mtime_ns,
                        v.st_ctime_ns,
                        v.st_uid,
                        v.st_gid,
                        v.st_mode,
                    )
                    if (
                        len(raw) > max_bytes
                        or len(raw) != before.st_size - offset
                        or identity(before) != identity(after)
                        or identity(after) != identity(current)
                    ):
                        raise OSError("record journal changed during bounded read")
            except FileNotFoundError:
                if opened:
                    raise OSError("record journal disappeared during bounded read") from None
                return None
        return raw, offset, before.st_size

    def read_matching_request(self, request_id: str):
        """Bounded-memory reverse search of retained original request rows.

        A complete small tail is authoritative. Larger journals are searched
        newest-first within64MiB/65536rows, keeping at most128rows/8MiB for
        this UUID. Omitted/corrupt ranges cannot prove absence.
        """
        recent, corrupt, truncated = self.read_recent()
        if not truncated:
            return [r for r in recent if r.get("request_id") == request_id], corrupt, False
        rows, corrupt = [], []
        selected_bytes = 0
        scanned = 0
        limited = False
        stopped = False
        line_limit = 8 * 1024 * 1024

        def accept(raw):
            nonlocal scanned, selected_bytes, limited, stopped
            scanned += 1
            try:
                value = json.loads(raw.decode("utf-8"))
                if not isinstance(value, dict):
                    raise ValueError("record is not an object")
            except (UnicodeError, ValueError, RecursionError):
                if len(corrupt) < 20:
                    corrupt.append({"line": None, "reason": "invalid record in bounded request search"})
            else:
                if value.get("request_id") == request_id:
                    if len(rows) >= 128 or selected_bytes + len(raw) > line_limit:
                        limited = True
                    else:
                        rows.append(value)
                        selected_bytes += len(raw)
            if scanned >= 65536:
                stopped = True
                limited = True

        with self._lock:
            opened = False
            try:
                with self._open(os.O_RDONLY) as stream:
                    opened = True
                    before = os.fstat(stream.fileno())
                    cursor = before.st_size
                    earliest = max(0, cursor - 64 * 1024 * 1024)
                    limited = earliest > 0
                    buffer = b""
                    end_pending = True
                    while cursor > earliest and not stopped:
                        length = min(65536, cursor - earliest)
                        cursor -= length
                        stream.seek(cursor)
                        block = stream.read(length)
                        if len(block) != length:
                            raise OSError("short request journal read")
                        parts = (block + buffer).split(b"\n")
                        buffer = parts[0]
                        for raw in reversed(parts[1:]):
                            if end_pending:
                                end_pending = False
                                if raw:
                                    limited = True
                                    corrupt.append({"line": None, "reason": "incomplete trailing record"})
                                continue
                            if len(raw) > line_limit:
                                limited = True
                                if len(corrupt) < 20:
                                    corrupt.append({"line": None, "reason": "oversized request record"})
                            else:
                                accept(raw)
                            if stopped:
                                break
                        if len(buffer) > line_limit:
                            limited = True
                            stopped = True
                    if not stopped and earliest == 0:
                        if end_pending and buffer:
                            limited = True
                            corrupt.append({"line": None, "reason": "incomplete trailing record"})
                        elif not end_pending:
                            accept(buffer)
                    after = os.fstat(stream.fileno())
                    current = os.stat(self.path, follow_symlinks=False)
                    identity = lambda v: (
                        v.st_dev,
                        v.st_ino,
                        v.st_size,
                        v.st_mtime_ns,
                        v.st_ctime_ns,
                        v.st_uid,
                        v.st_gid,
                        v.st_mode,
                    )
                    if identity(before) != identity(after) or identity(after) != identity(current):
                        raise OSError("journal changed during request search")
            except FileNotFoundError:
                if opened:
                    raise OSError("record journal disappeared during request search") from None
                return [], [], False
        rows.reverse()
        return rows, corrupt[:20], limited

    def remove_lines(self, line_numbers: Collection[int], *, select=None, ordered=False) -> tuple[int, int]:
        """Rewrite the file without the given 1-based lines; return (kept, removed).

        Lines appended after the caller chose ``line_numbers`` are kept, because
        existing line numbers do not move when new lines are appended.
        """

        with self._lock:
            if ordered:
                selected = iter(select(line_numbers) if select is not None else line_numbers)
                first = next(selected, None)
                if first is None:
                    return -1, 0
                drop = chain((first,), selected)
                pending = next(drop, None)
            else:
                drop = set(line_numbers)
                if select is not None:
                    drop = set(select(drop))
                if not drop:
                    return -1, 0
                pending = None
            temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.{uuid4().hex}.tmp")
            kept = removed = 0
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            replaced = False
            try:
                with os.fdopen(descriptor, "wb") as output, self._open(os.O_RDONLY) as source:
                    descriptor = -1
                    original = os.fstat(source.fileno())
                    if os.fstat(output.fileno()).st_gid != original.st_gid:
                        os.fchown(output.fileno(), -1, original.st_gid)
                    os.fchmod(output.fileno(), stat.S_IMODE(original.st_mode))
                    for line_number, raw_line in enumerate(source, start=1):
                        if ordered:
                            remove = line_number == pending
                            if remove:
                                pending = next(drop, None)
                        else:
                            remove = line_number in drop
                        if remove:
                            removed += 1
                            continue
                        output.write(raw_line)
                        kept += 1
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, self.path)
                replaced = True
                try:
                    directory = os.open(self.path.parent, os.O_RDONLY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
                except OSError as error:
                    # The visible file has already changed. Preserve the actual
                    # counts so callers do not report this as a zero-row delete.
                    raise RewriteCommittedError(kept=kept, removed=removed, cause=error) from error
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
                if not replaced:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
            return kept, removed

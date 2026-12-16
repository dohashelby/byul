"""Disk-backed exact event-key lookup for observation feed replay protection."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import stat

from serving_runtime.observation.observation_time_index import database_path, fingerprint_matches, journal_fingerprint, journal_identity, record_times
from serving_runtime.observation.store import JsonlStore


class EventKeyIndex:
    """Keep all retained keys on disk while the feed keeps only a small RAM tail."""

    def __init__(self, store: JsonlStore) -> None:
        self.store = store
        self.path = database_path(store.path)
        with store.locked():
            self.db = self._connect()
            self.sync()

    def _connect(self, *, rebuild: bool = False) -> sqlite3.Connection:
        path = self.path
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("observation key index owner or permissions are unsafe")
        if rebuild:
            path.unlink()
            return self._connect()
        db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        try:
            with db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("CREATE TABLE IF NOT EXISTS keys (event_key TEXT PRIMARY KEY)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS journal_state (id INTEGER PRIMARY KEY CHECK(id=1), "
                    "device INTEGER, inode INTEGER, size INTEGER)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS observation_times ("
                    "stamp REAL NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL, "
                    "PRIMARY KEY(stamp, offset, length)) WITHOUT ROWID"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS observation_time_state (id INTEGER PRIMARY KEY CHECK(id=1), "
                    "device INTEGER, inode INTEGER, size INTEGER, modified INTEGER, invalid INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS observation_journal_fingerprint ("
                    "id INTEGER PRIMARY KEY CHECK(id=1), offset INTEGER, length INTEGER, sha256 TEXT)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS observation_index_integrity ("
                    "id INTEGER PRIMARY KEY CHECK(id=1), dirty INTEGER NOT NULL CHECK(dirty IN (0,1)))"
                )
                db.execute("INSERT OR IGNORE INTO observation_index_integrity VALUES (1, 1)")
                for operation in ("INSERT", "UPDATE", "DELETE"):
                    db.execute(
                        f"CREATE TRIGGER IF NOT EXISTS observation_times_dirty_{operation.lower()} "
                        f"AFTER {operation} ON observation_times BEGIN "
                        "UPDATE observation_index_integrity SET dirty=1 WHERE id=1 AND dirty=0; END"
                    )
        except sqlite3.Error as error:
            db.close()
            if self._is_corrupt(error):
                return self._connect(rebuild=True)
            raise
        info = path.stat()
        self._database_identity = (info.st_dev, info.st_ino)
        return db

    @staticmethod
    def _is_corrupt(error: sqlite3.Error) -> bool:
        return getattr(error, "sqlite_errorcode", 0) & 0xff in {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}

    def sync(self) -> None:
        """Rebuild after a missing index, external append, or retention rewrite."""
        with self.store.locked():
            try:
                try:
                    info = self.path.stat()
                    identity = (info.st_dev, info.st_ino)
                except FileNotFoundError:
                    identity = None
                if self._database_identity != identity:
                    self.db.close()
                    self.db = self._connect()
                self._sync()
            except sqlite3.Error as error:
                if not self._is_corrupt(error):
                    raise
                self.db.close()
                self.db = self._connect(rebuild=True)
                self._sync()

    def _sync(self, previous_append_identity=None) -> None:
        try:
            current = journal_identity(self.store.path.stat())
        except FileNotFoundError:
            current = (None, None, None, None)
        saved = self._time_state()
        if self.db.execute("SELECT dirty FROM observation_index_integrity WHERE id=1").fetchone() != (0,):
            saved = None
        if (saved is not None and current[0] is not None
                and (saved[0] is None or saved[2] > current[2])):
            saved = None
        if saved is not None and current[0] is not None:
            with self.store._open(os.O_RDONLY) as source:
                if not fingerprint_matches(self.db, source, saved[2]):
                    saved = None
        if saved is not None and saved[:4] == current:
            return
        # Inside this process JsonlStore serializes appends and replaces
        # changed prefixes by rename. A same-inode growing file can reuse its
        # previously indexed prefix. Modified or replaced prefixes are rebuilt.
        appended = (
            saved is not None and saved[:4] == previous_append_identity
            and saved[0] is not None and saved[:2] == current[:2] and saved[2] < current[2]
        )
        with self.db:
            if not appended:
                self.db.execute("DELETE FROM keys")
                self.db.execute("DELETE FROM observation_times")
            invalid = saved[4] if appended else 0
            fingerprint = None
            if current[0] is not None:
                with self.store._open(os.O_RDONLY) as source:
                    if appended and saved[2]:
                        source.seek(saved[2] - 1)
                        if source.read(1) != b"\n":
                            self.db.execute("DELETE FROM keys")
                            self.db.execute("DELETE FROM observation_times")
                            source.seek(0)
                            invalid = 0
                    while True:
                        offset = source.tell()
                        raw = source.readline(1024 * 1024 + 1)
                        if not raw:
                            break
                        if len(raw) > 1024 * 1024:
                            while raw and not raw.endswith(b"\n"):
                                raw = source.readline(1024 * 1024 + 1)
                            invalid += 1
                            continue
                        invalid += self._index_record(raw, offset)
                    fingerprint = journal_fingerprint(source, current[2])
                    if journal_identity(os.fstat(source.fileno())) != current:
                        raise OSError("observation journal changed while indexing")
            self._save_state(current, invalid, fingerprint)

    def _time_state(self):
        return self.db.execute(
            "SELECT device, inode, size, modified, invalid FROM observation_time_state WHERE id=1"
        ).fetchone()

    def _save_state(self, identity, invalid, fingerprint):
        self.db.execute("DELETE FROM observation_journal_fingerprint")
        if fingerprint is not None:
            self.db.execute(
                "INSERT INTO observation_journal_fingerprint VALUES (1, ?, ?, ?)", fingerprint
            )
        self.db.execute(
            "INSERT OR REPLACE INTO observation_time_state VALUES (1, ?, ?, ?, ?, ?)", (*identity, invalid)
        )
        self.db.execute("INSERT OR REPLACE INTO observation_index_integrity VALUES (1, 0)")
        # Keep the old state table readable by the previous product release.
        self.db.execute("INSERT OR REPLACE INTO journal_state VALUES (1, ?, ?, ?)", identity[:3])

    def _index_record(self, raw, offset):
        if not raw.endswith(b"\n"):
            return 1
        try:
            record = json.loads(raw)
        except (UnicodeError, ValueError, RecursionError):
            return 1
        if not isinstance(record, dict):
            return 1
        key = record.get("event_key")
        if isinstance(key, str) and 0 < len(key) <= 256:
            self.db.execute("INSERT OR IGNORE INTO keys VALUES (?)", (key,))
        stamps = record_times(record)
        self.db.executemany(
            "INSERT OR IGNORE INTO observation_times VALUES (?, ?, ?)",
            ((stamp, offset, len(raw)) for stamp in stamps),
        )
        return int(not stamps)

    def contains(self, key: str) -> bool:
        with self.store.locked():
            return self.db.execute("SELECT 1 FROM keys WHERE event_key=?", (key,)).fetchone() is not None

    def append_records(self, records: list[dict]) -> None:
        """Reuse a prefix only for the append performed under this lock."""
        with self.store.locked():
            try:
                with self.store._open(os.O_RDONLY) as source:
                    previous = journal_identity(os.fstat(source.fileno()))
                    prefix_valid = fingerprint_matches(self.db, source, previous[2])
                    if previous[2]:
                        source.seek(-1, os.SEEK_END)
                        if source.read(1) != b"\n":
                            raise OSError("observation journal ends in an incomplete record")
            except FileNotFoundError:
                previous = None
                prefix_valid = False
            if records:
                self.store.append_batch(records)
                self._sync(previous if prefix_valid else None)

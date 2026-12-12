"""Disk-backed exact event-key lookup for observation feed replay protection."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import stat

from serving_runtime.observation.store import JsonlStore


class EventKeyIndex:
    """Keep all retained keys on disk while the feed keeps only a small RAM tail."""

    def __init__(self, store: JsonlStore) -> None:
        self.store = store
        self.path = store.path.with_name("observation_event_keys.sqlite3")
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
        except sqlite3.Error as error:
            db.close()
            if self._is_corrupt(error):
                return self._connect(rebuild=True)
            raise
        return db

    @staticmethod
    def _is_corrupt(error: sqlite3.Error) -> bool:
        return getattr(error, "sqlite_errorcode", 0) & 0xff in {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}

    def sync(self) -> None:
        """Rebuild after a missing index, external append, or retention rewrite."""
        with self.store.locked():
            try:
                self._sync()
            except sqlite3.Error as error:
                if not self._is_corrupt(error):
                    raise
                self.db.close()
                self.db = self._connect(rebuild=True)
                self._sync()

    def _sync(self) -> None:
        current = None
        try:
            current = self.store.path.stat()
            identity = (current.st_dev, current.st_ino, current.st_size)
        except FileNotFoundError:
            identity = (None, None, None)
        saved = self.db.execute("SELECT device, inode, size FROM journal_state WHERE id=1").fetchone()
        if saved == identity:
            return
        with self.db:
            self.db.execute("DELETE FROM keys")
            if current is not None and identity[0] is not None:
                with self.store._open(os.O_RDONLY) as source:
                    while raw := source.readline(1024 * 1024 + 1):
                        if len(raw) > 1024 * 1024:
                            while raw and not raw.endswith(b"\n"):
                                raw = source.readline(1024 * 1024 + 1)
                            continue
                        try:
                            record = json.loads(raw)
                        except (UnicodeError, ValueError, RecursionError):
                            continue
                        key = record.get("event_key") if isinstance(record, dict) else None
                        if isinstance(key, str) and 0 < len(key) <= 256:
                            self.db.execute("INSERT OR IGNORE INTO keys VALUES (?)", (key,))
            self.db.execute(
                "INSERT OR REPLACE INTO journal_state VALUES (1, ?, ?, ?)", identity
            )

    def contains(self, key: str) -> bool:
        with self.store.locked():
            return self.db.execute("SELECT 1 FROM keys WHERE event_key=?", (key,)).fetchone() is not None

    def note_append(self, key: str) -> None:
        with self.store.locked(), self.db:
            current = self.store.path.stat()
            self.db.execute("INSERT OR IGNORE INTO keys VALUES (?)", (key,))
            self.db.execute(
                "INSERT OR REPLACE INTO journal_state VALUES (1, ?, ?, ?)",
                (current.st_dev, current.st_ino, current.st_size),
            )

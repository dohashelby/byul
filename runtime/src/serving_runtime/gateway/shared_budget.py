"""Atomic group budgets, optionally shared across Gateway processes on one host."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import stat
from threading import Lock


MINUTE = 60_000_000_000


class BudgetStore:
    """One writer per transaction. Never retain a write lock while waiting for a Gateway slot."""

    def __init__(self, directory, clock):
        self.shared = directory is not None
        self.clock = clock
        self.lock = Lock()
        self.path = None
        self.connection = None
        self.pid = None
        self.pending = []
        if self.shared:
            root = Path(directory)
            if not root.is_absolute() or root.resolve(strict=True) != root:
                raise ValueError("shared budget directory must be an existing canonical absolute path")
            info = root.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("shared budget directory must be owned by the Gateway and private")
            self.path = root / "admission.sqlite3"
            # Opening then closing an existing SQLite file can release another
            # connection's process-wide POSIX locks. Only create missing files.
            try:
                os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600))
            except FileExistsError:
                pass
            info = self.path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise ValueError("unsafe shared budget database")
            self.identity = (info.st_dev, info.st_ino)

    def _db(self):
        if self.shared:
            root = self.path.parent.lstat()
            info = self.path.lstat()
            if (not stat.S_ISDIR(root.st_mode) or root.st_uid != os.geteuid() or root.st_mode & 0o077
                    or info.st_uid != os.geteuid() or self.identity != (info.st_dev, info.st_ino)
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise OSError("shared budget database replaced")
        if self.connection is None or self.pid != os.getpid():
            target = self.path.as_uri() + "?mode=rw" if self.shared else ":memory:"
            db = sqlite3.connect(target, uri=True, isolation_level=None, timeout=1, check_same_thread=False)
            # Arbitrarily large integer credits are stored as decimal strings, never rounded floats.
            db.execute("CREATE TABLE IF NOT EXISTS credits (id TEXT PRIMARY KEY, ts INTEGER, "
                       "requests TEXT, tokens TEXT, rpm INTEGER, tpm INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS active (id TEXT, pid INTEGER, n INTEGER, PRIMARY KEY(id, pid))")
            self.pid = os.getpid()
            self.connection = db
        return self.connection

    def _scopes(self, principal):
        if self.shared:
            yield "principal", principal.principal_id, principal.rate_limit
        if principal.group_id:
            yield "group", principal.group_id, principal.shared_rate_limit

    def change(self, principal, operation, amount=0):
        """Return a refusal and retry delay. A refusal rolls back every scope."""
        if principal is None or not (self.shared or principal.group_id):
            return None
        if operation == "tokens" and not any(
            limit and limit.tokens_per_minute for _, _, limit in self._scopes(principal)
        ):
            return None
        with self.lock:
            try:
                db = self._db()
                if self.pending:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        for pending in self.pending:
                            self._apply(db, *pending)
                    self.pending.clear()
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    refusal = self._apply(db, tuple(self._scopes(principal)), operation, amount)
                    if refusal:
                        db.rollback()
                        return refusal
            except (OSError, sqlite3.Error, OverflowError, ValueError, TypeError):
                # A transient writer collision must not leak this process's
                # active slots. Drain before accepting any more work here.
                if operation in ("release", "cancel") or amount < 0:
                    self.pending.append((tuple(self._scopes(principal)), operation, amount))
                return "budget_unavailable", 1
        return None

    def _apply(self, db, scopes, operation, amount, *, owner=None):
        now = self.clock()
        for scope, name, limit in scopes:
            key = scope + ":" + hashlib.sha256(name.encode()).hexdigest()
            refusal = self._change(db, key, scope, limit, now, operation, amount, owner or self.pid)
            if refusal:
                return refusal
        return None

    def _active(self, db, key):
        count = 0
        for pid, n in db.execute("SELECT pid,n FROM active WHERE id=?", (key,)).fetchall():
            if isinstance(pid, int) and pid != self.pid:
                try:
                    os.kill(pid, 0)  # Probe only. Shared stores require the same host and PID namespace.
                except ProcessLookupError:
                    db.execute("DELETE FROM active WHERE id=? AND pid=?", (key, pid))
                    continue
            count += n
        return count

    def _change(self, db, key, scope, limit, now, operation, amount, owner):
        if operation in ("release", "cancel"):
            changed = db.execute("UPDATE active SET n=n-1 WHERE id=? AND pid=? AND n>0", (key, owner))
            if not changed.rowcount:
                raise RuntimeError("shared admission counter underflow")
            db.execute("DELETE FROM active WHERE id=? AND pid=? AND n=0", (key, owner))
            if operation == "release":
                return None
        if limit:
            rpm, tpm = limit.requests_per_minute, limit.tokens_per_minute or 0
            burst, tokens = limit.burst * MINUTE, (limit.token_burst or tpm) * MINUTE
            rate, balance = burst, tokens
            refill_rpm, refill_tpm = rpm, tpm
            row = db.execute("SELECT ts,requests,tokens,rpm,tpm FROM credits WHERE id=?", (key,)).fetchone()
            if row:
                elapsed = max(0, now - row[0])
                # Refusals roll back the row, so the next retry still uses this conservative rate.
                refill_rpm = min(row[3], rpm)
                rate = min(burst, int(row[1]) + elapsed * refill_rpm)
                if row[4] and tpm:
                    refill_tpm = min(row[4], tpm)
                    balance = min(tokens, int(row[2]) + elapsed * refill_tpm)
            if operation == "reserve":
                if rate < MINUTE:
                    return scope + "_rate_limit", _retry(MINUTE - rate, refill_rpm)
                if tpm and balance < MINUTE:
                    return scope + "_token_budget", _retry(MINUTE - balance, refill_tpm)
                if limit.max_concurrent and self._active(db, key) >= limit.max_concurrent:
                    return scope + "_max_concurrent", 1
                rate -= MINUTE
            elif operation == "cancel":
                rate = min(burst, rate + MINUTE)
            elif operation == "tokens" and tpm:
                delta = amount * MINUTE
                # Group reservations must fit before generation. Personal limits retain
                # the established debt-and-refill semantics for individual requests.
                if scope == "group" and delta > 0 and delta > balance:
                    return "group_token_budget", _retry(delta - balance, refill_tpm)
                balance = min(tokens, balance - delta)
            db.execute("INSERT OR REPLACE INTO credits VALUES(?,?,?,?,?,?)",
                       (key, now, str(rate), str(balance), rpm, tpm))
        if operation == "reserve":
            db.execute("INSERT INTO active VALUES(?,?,1) ON CONFLICT(id,pid) DO UPDATE SET n=n+1",
                       (key, owner))
        return None

    def lease(self, principal, *, owner, ticket, version, operation, amount, lifetime):
        """Platform only. One lease per authenticated Gateway request, timed by this host."""
        key = "lease:" + ticket
        refused = ("budget_unavailable", 1)
        with self.lock:
            db = self._db()
            with db:
                db.execute("BEGIN IMMEDIATE")
                now = self.clock()
                db.execute("CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, owner TEXT, "
                           "principal TEXT, version TEXT, expires INTEGER, charge INTEGER, refund INTEGER, closed TEXT)")
                db.execute("CREATE INDEX IF NOT EXISTS expiry ON leases(expires)")
                db.execute("CREATE INDEX IF NOT EXISTS active_owner ON active(pid)")
                db.execute("CREATE INDEX IF NOT EXISTS open_expiry ON leases(expires) WHERE closed IS NULL")
                # Mark expired tickets once. Keep tombstones to reject late retries.
                db.execute("DELETE FROM active WHERE pid IN (SELECT id FROM leases WHERE closed IS NULL "
                           "AND expires <= ?)", (now,))
                db.execute("UPDATE leases SET closed='expired' WHERE closed IS NULL AND expires <= ?", (now,))
                db.execute("DELETE FROM leases WHERE expires <= ?", (now - 60 * MINUTE,))
                row = db.execute("SELECT owner,principal,version,expires,charge,refund,closed FROM leases WHERE id=?",
                                 (key,)).fetchone()
                if row:
                    if row[:3] != (owner, principal.principal_id, version) or row[3] <= now:
                        return refused
                    charge, refund, closed = row[4:]
                    if closed:
                        return None if closed == operation else refused
                    if operation == "reserve":
                        return None
                    if operation == "tokens" and charge is not None:
                        return None if charge == amount else refused
                    if operation == "refund":
                        if charge is None or amount > charge:
                            return refused
                        if refund is not None:
                            return None if refund == amount else refused
                    if operation == "cancel" and charge is not None:
                        return refused
                elif operation != "reserve":
                    return refused
                if operation == "release":
                    db.execute("DELETE FROM active WHERE pid=?", (key,))
                else:
                    action = "tokens" if operation == "refund" else operation
                    refusal = self._apply(db, self._scopes(principal), action,
                                          -amount if operation == "refund" else amount, owner=key)
                    if refusal:
                        db.rollback()
                        return refusal
                if operation == "reserve":
                    db.execute("INSERT INTO leases VALUES(?,?,?,?,?,NULL,NULL,NULL)",
                               (key, owner, principal.principal_id, version, now + lifetime * 1_000_000_000))
                elif operation == "tokens":
                    db.execute("UPDATE leases SET charge=? WHERE id=?", (amount, key))
                elif operation == "refund":
                    db.execute("UPDATE leases SET refund=? WHERE id=?", (amount, key))
                else:
                    db.execute("UPDATE leases SET closed=? WHERE id=?", (operation, key))
        return None


def _retry(deficit, rate):
    per_second = 1_000_000_000 * rate
    return max(1, (deficit + per_second - 1) // per_second)

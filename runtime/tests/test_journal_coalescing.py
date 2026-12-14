import os
from concurrent.futures import ThreadPoolExecutor
from threading import Event, get_ident
import time

import pytest

from serving_runtime.observation.store import JsonlStore


@pytest.mark.parametrize("fail_second_batch", [False, True])
def test_concurrent_append_waits_for_its_own_durable_group(tmp_path, monkeypatch, fail_second_batch):
    path = tmp_path / "requests.jsonl"
    store = JsonlStore(path, coalesce_appends=True)
    group = store._append_group

    def pending():
        with group._condition:
            return len(group._pending)
    store.check_writable()
    first_sync = Event()
    finish_first = Event()
    next_sync = Event()
    finish_next = Event()
    real_fsync = os.fsync
    calls = []

    def sync(fd):
        calls.append(fd)
        if len(calls) == 1:
            first_sync.set()
            assert finish_first.wait(3)
        elif len(calls) == 2:
            next_sync.set()
            assert finish_next.wait(3)
            if fail_second_batch:
                raise OSError("injected storage failure")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    with ThreadPoolExecutor(4) as pool:
        try:
            first = pool.submit(store.append, {"request_id": "first"})
            assert first_sync.wait(3)
            followers = [pool.submit(store.append, {"request_id": str(index)}) for index in range(3)]
            deadline = time.monotonic() + 3
            while pending() < 3 and time.monotonic() < deadline:
                time.sleep(0.001)
            assert pending() == 3
            with group._condition:
                expected_order = [entry.record["request_id"] for entry in group._pending]
            finish_first.set()
            first.result(timeout=3)
            assert next_sync.wait(3)
            assert all(not future.done() for future in followers)
            finish_next.set()
            for future in followers:
                if fail_second_batch:
                    with pytest.raises(OSError, match="injected storage failure"):
                        future.result(timeout=3)
                else:
                    future.result(timeout=3)
        finally:
            finish_first.set()
            finish_next.set()
    rows, invalid = store.read_all()
    assert invalid == []
    assert [row["request_id"] for row in rows] == (
        ["first"] if fail_second_batch else ["first", *expected_order]
    )
    assert len(calls) == (3 if fail_second_batch else 2)
    store.append({"request_id": "recovered"})
    assert store.read_all()[0][-1]["request_id"] == "recovered"


def test_retention_preserves_held_row_written_after_an_uncommitted_group(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from datetime import datetime, timezone
    import json

    from serving_runtime.observation.retention import HOLD_SCHEMA, RecordRetention

    store = JsonlStore(tmp_path / "gateway_records.jsonl", coalesce_appends=True)
    store.check_writable()
    hold = tmp_path / "hold.json"
    hold.write_text(json.dumps({"schema": HOLD_SCHEMA, "request_ids": ["keep"]}))
    retention = RecordRetention(tmp_path, enforce=True, hold_path=hold)
    record = {"request_id": "drop", "recorded_at": "2025-01-01T00:00:00+00:00", "phase": "final"}
    syncing, allow_rollback, scan_reached_disk, allow_plan = (Event() for _ in range(4))
    real_fsync = os.fsync
    scan_file = retention._scan_file
    store_locked = JsonlStore.locked

    def fail_first_sync(fd):
        if not syncing.is_set():
            syncing.set()
            assert allow_rollback.wait(3)
            raise OSError("injected fsync failure")
        return real_fsync(fd)

    @contextmanager
    def observe_snapshot_lock(instance):
        if instance.path == store.path:
            scan_reached_disk.set()
        with store_locked(instance):
            yield

    def pause_after_scan(managed, *args, **kwargs):
        result = scan_file(managed, *args, **kwargs)
        if managed.name == store.path.name:
            scan_reached_disk.set()
            assert allow_plan.wait(3)
        return result

    monkeypatch.setattr(os, "fsync", fail_first_sync)
    monkeypatch.setattr(JsonlStore, "locked", observe_snapshot_lock)
    monkeypatch.setattr(retention, "_scan_file", pause_after_scan)
    with ThreadPoolExecutor(2) as pool:
        try:
            rejected = pool.submit(store.append, record)
            assert syncing.wait(3)
            retaining = pool.submit(retention.run, now=datetime(2026, 12, 13, tzinfo=timezone.utc))
            assert scan_reached_disk.wait(3)
            allow_rollback.set()
            with pytest.raises(OSError, match="injected fsync failure"):
                rejected.result(timeout=3)
            durable = {**record, "request_id": "keep"}
            store.append(durable)
            assert store.read_all() == ([durable], [])
            allow_plan.set()
            retaining.result(timeout=3)
            assert store.read_all() == ([durable], [])
        finally:
            allow_rollback.set()
            allow_plan.set()


@pytest.mark.parametrize("candidates", [False, True])
def test_gateway_window_never_reads_records_that_can_still_roll_back(tmp_path, monkeypatch, candidates):
    from contextlib import contextmanager
    from datetime import datetime, timezone

    from serving_runtime.observation.window_reader import read_gateway_candidates_window, read_gateway_window

    journal = JsonlStore(tmp_path / "gateway_records.jsonl", coalesce_appends=True)
    record = {"request_id": "observed", "phase": "started", "recorded_at": "2026-12-13T10:00:00+00:00"}
    journal.append(record)
    started = datetime.fromisoformat(record["recorded_at"])
    now = datetime(2026, 12, 13, 10, 1, tzinfo=timezone.utc)
    syncing, allow_rollback, reading = (Event() for _ in range(3))
    real_fsync = os.fsync
    real_locked = JsonlStore.locked
    reader = read_gateway_candidates_window if candidates else read_gateway_window

    def fail_first_sync(fd):
        if not syncing.is_set():
            syncing.set()
            assert allow_rollback.wait(3)
            raise OSError("injected fsync failure")
        return real_fsync(fd)

    @contextmanager
    def observe_snapshot_lock(instance):
        if instance.path == journal.path:
            reading.set()
        with real_locked(instance):
            yield

    def read():
        rows, coverage = reader(journal.path, start_dt=started, end_dt=now)
        reading.set()
        return rows, coverage

    monkeypatch.setattr(os, "fsync", fail_first_sync)
    monkeypatch.setattr(JsonlStore, "locked", observe_snapshot_lock)
    with ThreadPoolExecutor(2) as pool:
        try:
            failed = pool.submit(journal.append, {**record, "phase": "final", "recorded_at": now.isoformat()})
            assert syncing.wait(3)
            query = pool.submit(read)
            assert reading.wait(3)
            allow_rollback.set()
            with pytest.raises(OSError, match="injected fsync failure"):
                failed.result(timeout=3)
            rows, coverage = query.result(timeout=3)
        finally:
            allow_rollback.set()
    assert coverage["read_errors"] == 0
    if candidates:
        assert len(rows) == 1 and rows[0]["request_id"] == record["request_id"]
        assert rows[0]["ended_at"] is None
    else:
        assert rows == [record]


def test_group_fsync_excludes_an_independent_file_reader(tmp_path, monkeypatch):
    import fcntl

    journal = JsonlStore(tmp_path / "gateway_records.jsonl", coalesce_appends=True)
    journal.check_writable()
    syncing, release = Event(), Event()
    real_fsync = os.fsync

    def pause_fsync(fd):
        syncing.set()
        assert release.wait(3)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", pause_fsync)
    with ThreadPoolExecutor(1) as pool:
        try:
            write = pool.submit(journal.append, {"request_id": "checked"})
            assert syncing.wait(3)
            with journal.path.open("rb") as independently_opened:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(independently_opened, fcntl.LOCK_SH | fcntl.LOCK_NB)
        finally:
            release.set()
            write.result(timeout=3)
    with journal.path.open("rb") as independently_opened:
        fcntl.flock(independently_opened, fcntl.LOCK_SH | fcntl.LOCK_NB)


def test_rollback_failure_quarantines_journal_across_reopen(tmp_path, monkeypatch):
    from serving_runtime.observation.store import AppendRollbackError

    path = tmp_path / "gateway_records.jsonl"
    journal = JsonlStore(path, coalesce_appends=True)
    journal.append({"request_id": "durable"})
    original_fsync = os.fsync
    identity = path.stat()

    def fail_journal_sync(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
            raise OSError("journal sync failed")
        return original_fsync(fd)

    with monkeypatch.context() as fault:
        fault.setattr(os, "fsync", fail_journal_sync)
        with pytest.raises(AppendRollbackError, match="rollback failed"):
            journal.append({"request_id": "uncertain"})
    assert path.with_name("gateway_records.jsonl.append-uncertain").is_file()
    reopened = JsonlStore(path, coalesce_appends=True)
    with pytest.raises(AppendRollbackError, match="unreconciled"):
        reopened.check_writable()
    with pytest.raises(AppendRollbackError, match="unreconciled"):
        reopened.append({"request_id": "cannot_write"})
    with pytest.raises(AppendRollbackError, match="unreconciled"):
        with JsonlStore(path).read_snapshot():
            pytest.fail("unreconciled journal unexpectedly exposed a committed prefix")


def test_coalesced_short_single_write_rolls_back_all_rows(tmp_path, monkeypatch):
    from contextlib import contextmanager

    path = tmp_path / "audit.jsonl"
    store = JsonlStore(path, coalesce_appends=True)
    store.append({"request_id": "durable-prefix"})
    prefix = path.read_bytes()
    original = store._open
    attempts = []

    class ShortWrite:
        def __init__(self, file):
            self.file = file

        def fileno(self):
            return self.file.fileno()

        def write(self, data):
            attempts.append(data)
            return self.file.write(data[:len(data) // 2])

    @contextmanager
    def failing_open(*args, **kwargs):
        with original(*args, **kwargs) as file:
            yield ShortWrite(file)

    with monkeypatch.context() as fixture:
        fixture.setattr(store, "_open", failing_open)
        with pytest.raises(OSError, match="short journal write"):
            store.append_batch([{"request_id": "first"}, {"request_id": "second"}])
    assert len(attempts) == 1 and attempts[0].count(b"\n") == 2
    assert path.read_bytes() == prefix
    store.append_batch([{"request_id": "after-rollback"}])
    assert [record["request_id"] for record in store.read_all()[0]] == ["durable-prefix", "after-rollback"]


def test_coalesced_append_creates_missing_parent_without_recreating_existing_parent(tmp_path, monkeypatch):
    parent = tmp_path / "new"
    journal = JsonlStore(parent / "audit.jsonl", coalesce_appends=True)
    journal.append({"request_id": "first"})

    def unexpected_mkdir(*args, **kwargs):
        pytest.fail("append called mkdir for the checked existing parent")

    with monkeypatch.context() as fixture:
        fixture.setattr(type(parent), "mkdir", unexpected_mkdir)
        journal.append({"request_id": "second"})
        journal.check_writable()
    assert journal.read_all() == ([{"request_id": "first"}, {"request_id": "second"}], [])
    assert parent.stat().st_mode & 0o077 == 0


def test_coalesced_append_rechecks_changed_parent_permissions(tmp_path):
    parent = tmp_path / "checked"
    journal = JsonlStore(parent / "audit.jsonl", coalesce_appends=True)
    journal.append({"request_id": "first"})
    parent.chmod(0o722)
    try:
        with pytest.raises(PermissionError, match="directory owner or write permissions"):
            journal.append({"request_id": "rejected"})
    finally:
        parent.chmod(0o700)
    assert journal.read_all() == ([{"request_id": "first"}], [])


def test_full_coalescing_queue_releases_producers_before_the_new_sync(tmp_path, monkeypatch):
    store = JsonlStore(tmp_path / "audit.jsonl", coalesce_appends=True)
    store.check_writable()
    group = store._append_group
    group.max_pending = 2
    first_sync, second_sync, release_first, release_second = (Event() for _ in range(4))
    real_fsync = os.fsync
    calls = []
    overflow_waiting = Event()
    overflow_worker = []
    real_wait_for = group._condition.wait_for

    def fsync(fd):
        calls.append(fd)
        if len(calls) == 1:
            first_sync.set()
            assert release_first.wait(3)
        elif len(calls) == 2:
            second_sync.set()
            assert release_second.wait(3)
        real_fsync(fd)

    def wait_for_capacity(predicate, timeout=None):
        if overflow_worker == [get_ident()] and not predicate():
            overflow_waiting.set()
        return real_wait_for(predicate, timeout)

    def append_overflow():
        overflow_worker.append(get_ident())
        store.append({"request_id": "after"})

    def wait_for_pending(count):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            with group._condition:
                if len(group._pending) == count:
                    return
            time.sleep(0.001)
        pytest.fail(f"expected {count} queued producers")

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(group._condition, "wait_for", wait_for_capacity)
    with ThreadPoolExecutor(4) as pool:
        try:
            leader = pool.submit(store.append, {"request_id": "first"})
            assert first_sync.wait(3)
            batch = [pool.submit(store.append, {"request_id": str(i)}) for i in range(2)]
            wait_for_pending(2)
            overflow = pool.submit(append_overflow)
            assert overflow_waiting.wait(3)
            release_first.set()
            assert second_sync.wait(3)
            wait_for_pending(1)
            assert all(not job.done() for job in (*batch, overflow))
        finally:
            release_first.set()
            release_second.set()
        for job in (leader, *batch, overflow):
            job.result(timeout=3)
    records, corrupt = store.read_all()
    assert not corrupt
    assert len(calls) == 3
    assert records[0]["request_id"] == "first" and records[-1]["request_id"] == "after"

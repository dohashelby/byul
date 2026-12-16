from datetime import datetime, timezone
import os

from serving_runtime.observation.event_key_index import EventKeyIndex
from serving_runtime.observation.store import JsonlStore
from serving_runtime.observation.window_reader import read_observation_window


def at(second):
    return datetime(2026, 12, 11, 0, 0, second, tzinfo=timezone.utc)


def repaired(tmp_path):
    path = tmp_path / "observations.jsonl"
    store = JsonlStore(path)
    store.append({"observed_at": at(6).isoformat(), "event_key": "modified"})
    index = EventKeyIndex(store)
    before = path.stat()
    with path.open("r+b") as source:
        data = source.read()
        source.seek(0)
        source.write(data.replace(at(6).isoformat().encode(), at(5).isoformat().encode()))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert path.stat().st_mtime_ns == before.st_mtime_ns
    return path, index


def test_restored_mtime_repair_then_append_rebuilds(tmp_path):
    path, index = repaired(tmp_path)
    index.append_records([{"observed_at": at(10).isoformat(), "event_key": "new"}])
    rows, coverage = read_observation_window(path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert [row["event_key"] for row in rows] == ["modified"]
    assert not coverage["truncated"]
    index.db.close()


def test_restored_mtime_repair_read_is_incomplete_until_sync(tmp_path):
    path, index = repaired(tmp_path)
    rows, coverage = read_observation_window(path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert rows == [] and coverage["truncated"]
    index.sync()
    rows, coverage = read_observation_window(path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert [row["event_key"] for row in rows] == ["modified"]
    assert not coverage["truncated"]
    index.db.close()


def test_missing_fingerprint_is_incomplete_then_rebuilt(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append({"observed_at": at(5).isoformat(), "event_key": "old"})
    index = EventKeyIndex(store)
    with index.db:
        index.db.execute("DELETE FROM observation_journal_fingerprint")
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert not rows and coverage["truncated"]
    index.sync()
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert [row["event_key"] for row in rows] == ["old"] and not coverage["truncated"]
    index.db.close()


def test_long_journal_append_only_indexes_new_record(tmp_path, monkeypatch):
    from serving_runtime.observation.observation_time_index import FINGERPRINT_BYTES
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append_batch([{"observed_at": at(5).isoformat(), "event_key": str(i), "value": "x" * 512} for i in range(200)])
    index = EventKeyIndex(store)
    assert store.path.stat().st_size > FINGERPRINT_BYTES * 20
    calls = []
    original = index._index_record
    def record(raw, offset):
        calls.append(offset)
        return original(raw, offset)
    monkeypatch.setattr(index, "_index_record", record)
    index.append_records([{"observed_at": at(10).isoformat(), "event_key": "new"}])
    assert len(calls) == 1
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(10), margin_s=0, require_index=True)
    assert len(rows) == 201 and not coverage["truncated"]
    index.db.close()


def test_long_tail_repair_is_detected_before_append(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append_batch([{"observed_at": at(6).isoformat(), "event_key": str(i), "value": "x" * 512} for i in range(200)])
    index = EventKeyIndex(store)
    before = store.path.stat()
    with store.path.open("r+b") as source:
        source.seek(-1024, os.SEEK_END)
        offset = source.tell()
        data = source.read()
        source.seek(offset)
        source.write(data.replace(at(6).isoformat().encode(), at(5).isoformat().encode()))
    os.utime(store.path, ns=(before.st_atime_ns, before.st_mtime_ns))
    index.append_records([{"observed_at": at(10).isoformat(), "event_key": "new"}])
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert rows and not coverage["truncated"]
    index.db.close()


def test_truncation_rebuilds_instead_of_reusing_tail(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append_batch([{"observed_at": at(5).isoformat(), "event_key": str(i)} for i in range(3)])
    index = EventKeyIndex(store)
    store.path.write_bytes(store.path.read_bytes().splitlines(keepends=True)[0])
    index.sync()
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert len(rows) == 1 and not coverage["truncated"]
    assert index.contains("0") and not index.contains("1")
    index.db.close()


def test_first_append_after_index_of_missing_journal(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    index = EventKeyIndex(store)
    index.append_records([{"observed_at": at(5).isoformat(), "event_key": "first"}])
    assert index.contains("first")
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert len(rows) == 1 and not coverage["truncated"]
    index.db.close()


def test_external_first_create_then_sync(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    index = EventKeyIndex(store)
    store.append({"observed_at": at(5).isoformat(), "event_key": "first"})
    index.sync()
    assert index.contains("first")
    index.db.close()


def test_delete_sync_and_recreate_then_sync(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    index = EventKeyIndex(store)
    index.append_records([{"observed_at": at(5).isoformat(), "event_key": "old"}])
    store.path.unlink()
    index.sync()
    assert not index.contains("old")
    store.append({"observed_at": at(5).isoformat(), "event_key": "recreated"})
    index.sync()
    assert index.contains("recreated") and not index.contains("old")
    index.db.close()


def test_existing_empty_file_then_append(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.path.touch(mode=0o600)
    index = EventKeyIndex(store)
    index.append_records([{"observed_at": at(5).isoformat(), "event_key": "first"}])
    assert index.contains("first")
    index.db.close()

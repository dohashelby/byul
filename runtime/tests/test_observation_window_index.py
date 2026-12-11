from datetime import datetime, timedelta, timezone

import pytest

from serving_runtime.observation.event_key_index import EventKeyIndex
from serving_runtime.observation.incident_clock import resolve_incident_clock_window
from serving_runtime.observation.observation_time_index import database_path
from serving_runtime.observation.store import JsonlStore
from serving_runtime.observation.window_reader import read_observation_window


BASE = datetime(2026, 12, 11, tzinfo=timezone.utc)


def at(seconds):
    return BASE + timedelta(seconds=seconds)


@pytest.mark.parametrize("damage", ["missing", "corrupt", "stale"])
def test_uncertain_observation_index_marks_window_incomplete(tmp_path, damage):
    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append({"observed_at": at(5).isoformat()})
    index = EventKeyIndex(store)
    index.db.close()
    sidecar = database_path(store.path)
    if damage == "missing":
        sidecar.unlink()
    elif damage == "corrupt":
        sidecar.write_bytes(b"invalid")
    else:
        store.append({"observed_at": at(5).isoformat()})
    rows, coverage = read_observation_window(store.path, start_dt=at(4), end_dt=at(6), require_index=True)
    assert rows == [] and coverage["truncated"]


def test_index_reads_late_rows_and_rotated_files_without_scanning_unrelated_bytes(tmp_path):
    base = JsonlStore(tmp_path / "observations.jsonl")
    rotated = JsonlStore(tmp_path / "observations.jsonl.1")
    rotated.append({"observed_at": at(5).isoformat(), "value": "rotated"})
    base.append({"observed_at": at(10_000).isoformat(), "value": "x" * 8192})
    index = EventKeyIndex(base)
    base.append({"observed_at": at(5).isoformat(), "value": "late"})
    index.sync()
    index.db.close()
    EventKeyIndex(rotated).db.close()
    rows, coverage = read_observation_window(
        base.path, start_dt=at(4), end_dt=at(6), margin_s=0, max_read_bytes=512, require_index=True,
    )
    assert {row["value"] for row in rows} == {"rotated", "late"}
    assert not coverage["truncated"] and coverage["bytes_read"] < 512


def test_clock_window_rejects_two_disconnected_engine_intervals_for_one_gateway_window():
    session = "a" * 32

    def sample(start, end, offset):
        return {
            "schema_version": "runtime-node-clock-sample/1.0", "node": "engine", "evidence_sha256": "1" * 64,
            "gateway_observation_session_id": session, "valid_from": at(start).isoformat(),
            "sampled_at": at(start).isoformat(), "valid_until": at(end).isoformat(),
            "offset_lower_ms": offset, "offset_upper_ms": offset,
        }

    index = {"clock_samples": [sample(0, 10, 0), sample(12, 20, -5000)]}
    assert resolve_incident_clock_window(index, at(8), at(9), ("engine", session)) is None


def test_clock_window_rejects_conflicting_overlap_inside_an_outer_sample():
    session = "a" * 32

    def sample(start, end, offset):
        return {
            "schema_version": "runtime-node-clock-sample/1.0", "node": "engine", "evidence_sha256": "1" * 64,
            "gateway_observation_session_id": session, "valid_from": at(start).isoformat(),
            "sampled_at": at(start).isoformat(), "valid_until": at(end).isoformat(),
            "offset_lower_ms": offset, "offset_upper_ms": offset,
        }

    index = {"clock_samples": [sample(0, 10, 0), sample(4, 6, 1000)]}
    assert resolve_incident_clock_window(index, at(4.5), at(5.5), ("engine", session)) is None


def test_same_inode_repair_then_growth_rebuilds_time_index(tmp_path):
    path = tmp_path / "observations.jsonl"
    store = JsonlStore(path)
    old = {"observed_at": at(6).isoformat(), "event_key": "modified"}
    store.append(old)
    index = EventKeyIndex(store)
    with path.open("r+b") as source:
        data = source.read()
        source.seek(0)
        source.write(data.replace(at(6).isoformat().encode(), at(5).isoformat().encode()))
    index.append_records([{"observed_at": at(10).isoformat(), "event_key": "new"}])
    rows, coverage = read_observation_window(path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert [row["event_key"] for row in rows] == ["modified"]
    assert not coverage["truncated"]


def test_failed_journal_fsync_restores_the_pre_batch_boundary(tmp_path, monkeypatch):
    import os

    path = tmp_path / "observations.jsonl"
    store = JsonlStore(path)
    before = {"observed_at": at(5).isoformat(), "event_key": "previous"}
    new = {"observed_at": at(6).isoformat(), "event_key": "next"}
    store.append(before)
    original = os.fsync
    failed = False

    def fail_once(fd):
        nonlocal failed
        if not failed:
            failed = True
            raise OSError("journal sync failed")
        original(fd)

    monkeypatch.setattr(os, "fsync", fail_once)
    with pytest.raises(OSError, match="journal sync failed"):
        store.append_batch([new])
    assert store.read_all() == ([before], [])
    store.append_batch([new])
    assert store.read_all() == ([before, new], [])


def test_index_rows_deleted_without_rebinding_fail_closed(tmp_path):
    from sqlite3 import connect

    store = JsonlStore(tmp_path / "observations.jsonl")
    store.append({"observed_at": at(5).isoformat(), "event_key": "row"})
    index = EventKeyIndex(store)
    with connect(database_path(store.path)) as modified:
        modified.execute("DELETE FROM observation_times")
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert not rows and coverage["truncated"]
    index.sync()
    rows, coverage = read_observation_window(store.path, start_dt=at(5), end_dt=at(5), margin_s=0, require_index=True)
    assert len(rows) == 1 and not coverage["truncated"]


def test_torn_tail_is_not_deduplicated_or_extended_on_restart(tmp_path):
    store = JsonlStore(tmp_path / "observations.jsonl")
    row = {"observed_at": at(5).isoformat(), "event_key": "retry"}
    store.append(row)
    store.path.write_bytes(store.path.read_bytes().rstrip(b"\n"))
    index = EventKeyIndex(store)
    assert not index.contains("retry")
    before = store.path.read_bytes()
    with pytest.raises(OSError, match="incomplete record"):
        index.append_records([row])
    assert store.path.read_bytes() == before

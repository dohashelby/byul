import pytest
from serving_runtime.observation.store import JsonlStore


def test_bounded_tail_drops_partial_boundary_and_limits_rows(tmp_path):
    store = JsonlStore(tmp_path / "events.jsonl")
    for n in range(20):
        store.append(dict(n=n, padding="x" * 100))
    before = store.path.read_bytes()
    rows, corrupt, truncated = store.read_recent(max_bytes=500, max_records=2)
    assert truncated and not corrupt and [r["n"] for r in rows] == [18, 19]
    assert store.path.read_bytes() == before
    store.path.write_bytes(before + b'{"n":')
    rows, corrupt, truncated = store.read_recent(max_bytes=500, max_records=2)
    assert truncated and corrupt and rows[-1]["n"] == 19


def test_bounded_tail_reuses_owner_mode_symlink_checks(tmp_path):
    store = JsonlStore(tmp_path / "events.jsonl")
    store.append(dict(ok=True))
    store.path.chmod(0o666)
    with pytest.raises(PermissionError):
        store.read_recent()
    store.path.chmod(0o600)
    actual = tmp_path / "actual"
    store.path.rename(actual)
    store.path.symlink_to(actual)
    with pytest.raises(OSError):
        store.read_recent()
    for value in (0, 4 * 1024 * 1024 + 1, True):
        with pytest.raises(ValueError):
            store.read_recent(max_bytes=value)


def test_tiny_line_history_still_returns_only_bounded_row_window(tmp_path):
    store = JsonlStore(tmp_path / "events.jsonl")
    store.check_writable()
    store.path.write_bytes(b"{}\n" * 100_000)
    rows, corrupt, truncated = store.read_recent(max_records=3)
    assert len(rows) == 3 and not corrupt and truncated


def test_corrupt_tail_does_not_claim_relative_position_is_original_line(tmp_path):
    store = JsonlStore(tmp_path / "events.jsonl")
    store.check_writable()
    store.path.write_bytes(b"{}\n" + b"bad-json\n" + b"{}\n")
    _, corrupt, truncated = store.read_recent()
    assert not truncated and corrupt[0]["line"] == 2
    store.path.write_bytes(b"{}\n" * 100 + b"bad-json\n" + b"{}\n")
    _, corrupt, truncated = store.read_recent(max_bytes=25)
    assert truncated and corrupt[0]["line"] is None


def test_bounded_read_metadata_distinguishes_omission_from_damage(tmp_path):
    store = JsonlStore(tmp_path / "events.jsonl")
    assert store.read_recent_with_metadata()[3]["file_state"] == "missing"
    store.append({"n": 1})
    store.append({"n": 2})
    valid = store.path.read_bytes()
    rows, corrupt, truncated, window = store.read_recent_with_metadata(max_records=1)
    assert (rows, corrupt, truncated) == ([{"n": 2}], [], True)
    assert window == {
        "file_state": "read", "file_bytes": len(valid),
        "read_start_offset": 0, "read_end_offset": len(valid),
        "byte_limit_hit": False, "record_limit_hit": True,
        "incomplete_final_line": False, "corrupt_record_count": 0,
        "retained_record_count": 1,
    }
    store.path.write_bytes(valid + b'broken\n{"n":')
    rows, corrupt, truncated, window = store.read_recent_with_metadata(max_bytes=19)
    assert (rows, corrupt, truncated) == store.read_recent(max_bytes=19)
    assert window["byte_limit_hit"] and window["incomplete_final_line"]
    assert not window["record_limit_hit"] and window["corrupt_record_count"] == 1
    assert window["read_end_offset"] - window["read_start_offset"] == 19

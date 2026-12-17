"""Restarting a feed must not retain the accumulated observation journal."""

import json
from unittest.mock import patch

from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.observation.store import JsonlStore


def test_restart_recovers_recent_keys_without_read_all(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    journal = data / "observations.jsonl"
    with journal.open("w", encoding="utf-8") as output:
        for number in range(10_002):
            output.write(json.dumps({"event_key": f"key-{number}", "payload": "x" * 500}) + "\n")
    journal.chmod(0o600)
    with patch.object(JsonlStore, "read_all", side_effect=AssertionError("unbounded startup read")):
        feed = ObservationFeed(
            kind="tetragon", path=tmp_path / "source.jsonl", data_dir=data,
            data_origin="real", environment="lab", run_id="run-a",
        )
    assert "key-1" not in feed._seen_set
    assert "key-2" in feed._seen_set
    assert "key-10001" in feed._seen_set
    assert len(feed._seen_set) == feed._SEEN_LIMIT


def test_recent_key_scan_discards_oversized_and_corrupt_rows(tmp_path):
    journal = tmp_path / "observations.jsonl"
    journal.write_bytes(
        b'{"event_key":"old"}\n'
        + b'{"event_key":"' + b'x' * 200 + b'"}\n'
        + b'{invalid}\n'
        + b'{"event_key":"new"}\n'
    )
    journal.chmod(0o600)
    assert JsonlStore(journal).recent_field_values("event_key", max_records=2, max_line_bytes=64) == ["old", "new"]

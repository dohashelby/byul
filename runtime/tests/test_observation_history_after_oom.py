"""A bounded startup key cache must not change historical incident results."""

import json
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from serving_runtime.observation.request_attribution import attribute_incident_window
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.enforcement.events import ObservationQuery


def test_fresh_feed_creates_no_binary_index_before_first_observation(tmp_path):
    feed = ObservationFeed(
        kind="hubble", path=tmp_path / "source.jsonl", data_dir=tmp_path / "data",
        data_origin="real", environment="lab", run_id="test",
    )
    assert feed._key_index is None
    assert not (tmp_path / "data/observation_event_keys.sqlite3").exists()


def test_replayed_old_source_event_is_not_appended_again(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    journal = data / "observations.jsonl"
    raw = (Path(__file__).parent / "fixtures/enforcement/hubble_flows.synthetic.jsonl").read_bytes().splitlines()[0]
    old_key = hashlib.sha256(b"hubble\0real\0lab\0test\0" + raw).hexdigest()
    with journal.open("w", encoding="utf-8") as output:
        output.write(json.dumps({"event_key": old_key}) + "\n")
        for number in range(10_001):
            output.write(json.dumps({"event_key": f"{number + 1:064x}"}) + "\n")
    journal.chmod(0o600)
    source = tmp_path / "source.jsonl"
    source.write_bytes(raw + b"\n")
    feed = ObservationFeed(
        kind="hubble", path=source, data_dir=data,
        data_origin="real", environment="lab", run_id="test",
    )
    assert old_key not in feed._seen_set
    before = journal.stat().st_size
    with ThreadPoolExecutor(max_workers=1) as worker:
        result, _ = worker.submit(feed.collect).result()
    assert result["duplicates"] == 1
    assert result["accepted"] == 0
    assert journal.stat().st_size == before
    (data / "observation_event_keys.sqlite3").unlink()
    restarted = ObservationFeed(
        kind="hubble", path=source, data_dir=data,
        data_origin="real", environment="lab", run_id="test",
    )
    assert restarted._key_index.contains(old_key)


def test_old_incident_is_read_from_disk_once_after_more_than_ten_thousand_events(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    journal = data / "observations.jsonl"
    gateway = data / "gateway_records.jsonl"
    gateway.write_text("", encoding="utf-8")
    gateway.chmod(0o600)
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    old = {
        "event_key": "a" * 64,
        "source": "tetragon",
        "data_origin": "real",
        "kind": "process_exec",
        "observed_at": base.isoformat(),
    }
    with journal.open("w", encoding="utf-8") as output:
        output.write(json.dumps(old) + "\n")
        output.write(json.dumps(old) + "\n")  # replayed historical source line
        for number in range(10_001):
            newer = {
                **old,
                "event_key": f"{number + 1:064x}",
                "observed_at": (base + timedelta(seconds=number + 2)).isoformat(),
            }
            output.write(json.dumps(newer) + "\n")
    journal.chmod(0o600)
    feed = ObservationFeed(
        kind="tetragon", path=tmp_path / "source.jsonl", data_dir=data,
        data_origin="real", environment="lab", run_id="test",
    )
    assert len(feed._seen_set) == 10_000
    assert old["event_key"] not in feed._seen_set
    assert journal.read_text(encoding="utf-8").count(old["event_key"]) == 2

    result = attribute_incident_window(
        gateway_records_path=gateway,
        engine_audit_path=None,
        observation_records_path=journal,
        start_at=(base - timedelta(seconds=1)).isoformat(),
        end_at=(base + timedelta(seconds=1)).isoformat(),
    )
    assert result["observation_coverage"]["truncated"] is False
    assert result["observation_coverage"]["duplicate_event_keys"] == 1
    assert [event["event_key"] for event in result["events"]] == [old["event_key"]]


def test_recent_gateway_observation_query_deduplicates_persisted_event_key(tmp_path):
    journal = tmp_path / "observations.jsonl"
    record = {"event_key": "b" * 64, "source": "tetragon", "kind": "process_exec"}
    journal.write_text((json.dumps(record) + "\n") * 2, encoding="utf-8")
    journal.chmod(0o600)
    result = ObservationQuery(journal).query()
    assert result["counts"]["total"] == 1
    assert result["duplicate_event_keys"] == 1

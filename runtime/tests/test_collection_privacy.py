"""Local journal and listener coverage. No external engine or cluster."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.observation.store import JsonlStore
from serving_runtime.policy.policy import load_policy


def journal(tmp_path):
    store = JsonlStore(tmp_path / "gateway_records.jsonl", coalesce_appends=True)
    store.enable_request_monitoring()
    return store


def test_screen_before_persistence_and_count_committed_records_only(tmp_path):
    store = journal(tmp_path)
    monitor = store.collection_privacy
    assert monitor.status()["state"] == "unknown"
    row = {"request_id": "first", "future": "private", "request": {
        "model": "example", "future": "private", "messages": [{"content": "private"}],
        "context": {"Authorization": "private", "nested": ["Bearer private"]}},
        "decision": {"message": "api_key=private"}}
    store.append_batch([row, {"request_id": "second", "extra": "private"}])
    saved, invalid = store.read_all()
    assert not invalid and "private" not in store.path.read_text()
    assert row["request"]["context"]["Authorization"] == "private"
    assert saved[0]["request"] == {"model": "example", "context": {"nested": ["[redacted]"]}}
    state = monitor.status()
    assert "Bearer private" not in json.dumps(state) and "api_key=private" not in json.dumps(state)
    assert (state["checked_records"], state["filtered_records"], state["sensitive_records"]) == (2, 2, 1)
    assert state["state"] == "alert" and state["last_checked_at"]
    restart = journal(tmp_path).collection_privacy.status()
    assert restart["checked_records"] == 0 and restart["last_checked_at"] is None
    assert state["started_at"] <= state["last_checked_at"] <= restart["started_at"]


def test_error_never_commits_or_counts_an_unchecked_record(tmp_path, monkeypatch):
    store = journal(tmp_path)
    value = []
    value.append(value)
    with pytest.raises(OSError, match="screening"):
        store.append({"target": value})
    assert store.collection_privacy.status()["scan_errors"] == 1
    assert store.collection_privacy.status()["state"] == "alert"
    def io_failure(*args):
        raise OSError("disk")
    monkeypatch.setattr(store, "_write_batch", io_failure)
    with pytest.raises(OSError, match="disk"):
        store.append({"request_id": "unsaved"})
    assert store.collection_privacy.status()["checked_records"] == 0


def test_parallel_gateway_writes_do_not_change_other_journals(tmp_path):
    store = journal(tmp_path)
    with ThreadPoolExecutor(5) as pool:
        list(pool.map(store.append, [{"request_id": str(i), "body": "private"} for i in range(45)]))
    state = store.collection_privacy.status()
    assert state["checked_records"] == state["filtered_records"] == state["sensitive_records"] == 45
    assert len(store.read_all()[0]) == 45
    other = JsonlStore(tmp_path / "observations.jsonl", coalesce_appends=True)
    other.append({"non_request_event": "retained"})
    assert other.read_all()[0] == [{"non_request_event": "retained"}]


def test_gateway_status_and_journal_after_allowed_and_refused_http_requests(tmp_path):
    policy = Path(__file__).resolve().parents[1] / "examples/mvp/policy.json"
    engine = MockEngine(port=0, receipts_path=tmp_path / "engine.jsonl").start()
    gateway = None
    try:
        config = MVPConfig(gateway_port=0, engine_port=0, policy_path=str(policy), data_dir=str(tmp_path))
        gateway = GatewayApp(config, load_policy(policy), engine.address).start()
        base = "http://%s:%s" % gateway.address
        def status():
            with urlopen(base + "/api/status", timeout=5) as response:
                return json.load(response)["collection_privacy"]
        assert status()["state"] == "unknown"
        def post(**extra):
            doc = dict(model="test-model", messages=[{"role": "user", "content": "private-prompt"}],
                       max_tokens=8, **extra)
            request = Request(base + "/v1/chat/completions", data=json.dumps(doc).encode(),
                              headers={"Content-Type": "application/json"})
            with urlopen(request, timeout=5) as response:
                assert response.read()
        post()
        before = status()
        assert before["state"] == "observed" and before["checked_records"] > 0
        assert "request.model" in before["allowed_fields"] and "engine_logs" in before["excluded_sources"]
        marker = "sk-ExampleNotARealSecret000000"
        with pytest.raises(HTTPError) as error:
            post(**{marker: 1})
        assert error.value.code == 400
        after = status()
        rows, invalid = journal(tmp_path).read_all()
        assert not invalid and len(rows) == after["checked_records"] > before["checked_records"]
        assert after["state"] == "alert" and after["filtered_records"] == after["sensitive_records"] == 1
        for text in ("private-prompt", marker):
            assert text not in json.dumps([rows, after])
    finally:
        if gateway:
            gateway.stop()
        engine.stop()

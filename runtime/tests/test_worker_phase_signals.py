"""Real file writer and redacted timeline read, synthetic kubectl output."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from serving_runtime.enforcement.execpolicy import parse_timeline
from serving_runtime.observation.phase_timeline import read_phase_timeline
from test_engine_phase_feed import Runner, writer


def test_worker_and_parent_signals_are_scoped_and_redacted(tmp_path):
    path = tmp_path / "phase.json"
    runner = Runner()
    start = datetime.now(timezone.utc) - timedelta(seconds=4)
    at = [(start + timedelta(seconds=i)).isoformat() for i in range(4)]
    runner.log = (
        f"{at[0]} Received request prompt: WorkerProc failed to start.\n"
        f"{at[1]} (Worker_TP0 pid=12) ERROR 01-01 00:00:00 [multiproc_executor.py:948] WorkerProc failed to start.\n"
        f"{at[2]} Exception: WorkerProc initialization failed due to an exception in a "
        "background process. See stack trace for root cause.\n"
        f"{at[3]} prompt: SECRET-CANARY WorkerProc failed to start.\n"
    ).encode()
    source = writer(path, runner)
    document = source.collect_once()
    parse_timeline(document)
    result = read_phase_timeline(str(path))
    assert result["extraction"]["startup_failures"] == {"worker": at[1], "parent": at[2]}
    assert result["collector"]["last_log_at"] == at[3]
    assert result["scope_ref"] and result["entries"] == []
    for text in (path.read_text(), json.dumps(result)):
        assert "SECRET-CANARY" not in text and "WorkerProc" not in text
    for invalid in ({"worker": "2026-01-01"}, {"message": at[2]}, [], None):
        document["extraction"]["startup_failures"] = invalid
        with pytest.raises(ValueError):
            parse_timeline(document)
    runner.container_id = "containerd://" + "b" * 64
    runner.log = f"{at[3]} Received request prompt: WorkerProc failed to start.\n".encode()
    next_doc = source.collect_once()
    assert "startup_failures" not in next_doc["extraction"]
    assert read_phase_timeline(str(path))["scope_ref"] != result["scope_ref"]



def test_start_is_from_selected_running_container_not_pod_start_time():
    from serving_runtime.target.registration import summarize_pods
    from tools.k8s_observation_feed import _reduce_pod
    from test_target_pod_snapshot import raw_pod

    item = raw_pod("pod-1", "containerd://" + "b" * 64)
    item["status"]["startTime"] = "2020-01-01T00:00:00Z"
    running = item["status"]["containerStatuses"][0]["state"]["running"]
    for value, expected in (("2026-01-01T09:00:00+09:00", "2026-01-01T00:00:00+00:00"),
                            ("2026-01-01T09:00:00", None), (None, None), ("PRIVATE", None)):
        running["startedAt"] = value
        reduced = _reduce_pod(item, "engine")
        assert "PRIVATE" not in json.dumps(reduced)
        for observed in (item, reduced):
            current = summarize_pods({"items": [observed]}, "engine")["instance"]
            assert current.get("started_at") == expected

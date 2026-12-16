"""Local HTTP checks for the five BYUL runtime failure classes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import errno
import json
import os
import signal
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.observation.observation_feed import HEARTBEAT_SCHEMA
from serving_runtime.observation.retention import HOLD_SCHEMA
from serving_runtime.observation.store import JsonlStore
from serving_runtime.policy.policy import load_policy
from test_mvp_gateway import EXAMPLE_POLICY, request_body


@pytest.fixture
def lab(tmp_path):
    data = tmp_path / "state"
    engine = MockEngine(port=0, receipts_path=data / "engine_receipts.jsonl").start()
    apps = []

    def start(policy_path=EXAMPLE_POLICY, **config_options):
        config = MVPConfig(
            gateway_port=0,
            policy_path=str(policy_path),
            data_dir=str(data),
            **config_options,
        )
        app = GatewayApp(config, load_policy(policy_path), engine.address).start()
        apps.append(app)
        return "http://{}:{}".format(*app.address)

    try:
        yield engine, data, start, apps
    finally:
        for app in reversed(apps):
            app.stop()
        engine.stop()


def http(base, path, *, post=False):
    request = Request(
        base + path,
        data=request_body() if post else None,
        headers={"Content-Type": "application/json"} if post else {},
    )
    try:
        response = urlopen(request, timeout=2)
    except HTTPError as error:
        response = error
    with closing(response):
        return response.code, response.headers, json.loads(response.read())


def infer(base):
    return http(base, "/v1/chat/completions", post=True)


def wait_for(predicate):
    deadline = time.monotonic() + 2
    while not (value := predicate()):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    return value


def collector(base, source, state):
    def observe():
        code, _, payload = http(base, "/api/collectors")
        assert code == 200
        row = next(item for item in payload["collectors"] if item["source"] == source)
        return row if row["state"] == state else None

    return wait_for(observe)


def test_gateway_exposes_audit_writer_drops_without_blocking_inference(lab):
    from serving_runtime.audit_plugin.health import AUDIT_HEARTBEAT_SCHEMA

    _, data, start, _ = lab
    audit = data / "audit"
    audit.mkdir(parents=True)
    (audit / "worker.audit-heartbeat.json").write_text(json.dumps({
        "schema_version": AUDIT_HEARTBEAT_SCHEMA,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "pid": 1,
        "pod_uid": "test-engine-pod",
        "healthy": True,
        "dropped_spans": 3,
        "written_spans": 5,
    }))
    base = start(engine_audit_dir=str(audit))
    row = collector(base, "engine_audit_health", "degraded")
    assert row["last_value"]["dropped_spans"] == 3
    code, _, status = http(base, "/api/status")
    assert code == 200
    assert status["status"] == "degraded"
    assert status["engine_audit_health"]["dropped_spans"] == 3
    assert infer(base)[0] == 200


def test_gateway_listener_stop_returns_connection_refused_then_recovers(lab):
    engine, _, start, apps = lab
    base = start()
    assert infer(base)[0] == 200
    assert len(engine.receipts) == 1

    apps[-1].stop()
    with pytest.raises(URLError) as error:
        infer(base)
    assert isinstance(error.value.reason, ConnectionRefusedError)
    assert len(engine.receipts) == 1

    assert infer(start())[0] == 200
    assert len(engine.receipts) == 2


def test_hubble_writer_stop_preserves_serving_and_marks_observation_unavailable(lab, tmp_path):
    engine, _, start, _ = lab
    source = tmp_path / "hubble.jsonl"
    source.touch()
    heartbeat = tmp_path / "hubble.heartbeat.json"
    started = datetime.now(timezone.utc).isoformat()

    def publish(state):
        candidate = heartbeat.with_suffix(".next")
        candidate.write_text(
            json.dumps(
                {
                    "schema": HEARTBEAT_SCHEMA,
                    "kind": "hubble",
                    "feed_path": str(source),
                    "started_at": started,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                    "state": state,
                    "processes": [{"name": "hubble", "running": state == "running", "returncode": None}],
                }
            ),
            encoding="utf-8",
        )
        candidate.replace(heartbeat)

    publish("running")
    base = start(
        collector_interval_s=0.05,
        observation_origin="synthetic",
        observation_feeds=(("hubble", str(source)),),
        observation_heartbeats=(("hubble", str(heartbeat)),),
    )
    name = "observation_feed_hubble"
    before = collector(base, name, "ok")
    publish("stopped")
    failed = collector(base, name, "error")
    assert before["last_success_at"] <= failed["last_success_at"] < failed["last_attempt_at"]
    assert failed["last_value"]["mode"] == "unavailable"
    assert failed["last_value"]["writer"]["state"] == "stopped"
    assert "not running" in failed["last_error"]
    assert infer(base)[0] == 200
    assert len(engine.receipts) == 1
    publish("running")
    assert collector(base, name, "ok")["last_success_at"] > failed["last_success_at"]


def test_invalid_startup_policy_keeps_new_requests_from_backend(lab, tmp_path):
    engine, data, start, apps = lab
    policy = tmp_path / "policy.json"
    policy.write_text("{}", encoding="utf-8")
    base = start(policy)
    status, headers, payload = infer(base)
    assert (status, payload["error"]["code"]) == (503, "POLICY_UNAVAILABLE")
    assert not engine.receipts

    def final_record():
        records, corrupt = JsonlStore(data / "gateway_records.jsonl").read_all()
        assert not corrupt
        return next(
            (r for r in records if r["request_id"] == headers["X-Request-ID"] and r["phase"] == "final"), None
        )

    final = wait_for(final_record)
    assert final["decision"]["result"] == "ERROR"
    assert final["delivery"]["attempted"] is False
    assert http(base, "/api/status")[2]["status"] == "degraded"
    apps[-1].stop()
    assert infer(start())[0] == 200


@pytest.mark.parametrize("fault", ["invalid_hold", "rewrite_io_error"])
def test_retention_failure_marks_collector_error_preserves_records_and_serving(lab, tmp_path, monkeypatch, fault):
    engine, data, start, _ = lab
    hold = tmp_path / "hold.json"
    hold.write_text("{}", encoding="utf-8")
    journal = JsonlStore(data / "gateway_records.jsonl")
    old_time = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    journal.append({"phase": "final", "request_id": "old", "recorded_at": old_time})
    real_remove = JsonlStore.remove_lines

    def failed_rewrite(store, *args, **kwargs):
        if store.path == journal.path:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_remove(store, *args, **kwargs)

    with monkeypatch.context() as io:
        if fault == "invalid_hold":
            options = {"retention_hold_path": str(hold)}
        else:
            options = {}
            io.setattr(JsonlStore, "remove_lines", failed_rewrite)
        base = start(retention_enforce=True, retention_interval_s=0.15, **options)
        row = collector(base, "record_retention", "error")
        summary = row["last_value"]
        assert summary["deleted"] is False
        if fault == "invalid_hold":
            assert summary["holds"]["state"] == "error"
            assert summary["blocked_reason"]
        else:
            assert "gateway_records.jsonl" in summary["errors"]
        assert http(base, "/api/status")[2]["collectors"]["record_retention"] == "error"
        assert infer(base)[0] == 200
        assert len(engine.receipts) == 1
        assert any(r["request_id"] == "old" for r in journal.read_all()[0])

    if fault == "invalid_hold":
        candidate = hold.with_suffix(".next")
        candidate.write_text(json.dumps({"schema": HOLD_SCHEMA, "request_ids": ["old"]}), encoding="utf-8")
        candidate.replace(hold)
    assert collector(base, "record_retention", "ok")["last_success_at"]


def test_journal_disk_full_denies_new_request_then_recovers(lab, monkeypatch):
    engine, data, start, apps = lab
    base = start()
    journal = apps[-1]._records.store
    real_open = journal._open

    def disk_full(flags, **options):
        if flags & os.O_APPEND:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return real_open(flags, **options)

    with monkeypatch.context() as disk:
        disk.setattr(journal, "_open", disk_full)
        status, _, payload = infer(base)
        assert (status, payload["error"]["code"]) == (503, "STORE_UNAVAILABLE")
        assert not engine.receipts
        snapshot = http(base, "/api/status")[2]
        assert snapshot["status"] == "degraded"
        assert snapshot["record_store"]["state"] == "error"
        assert str(errno.ENOSPC) in snapshot["record_store"]["last_error"]
        assert JsonlStore(data / "gateway_records.jsonl").read_all() == ([], [])

    assert infer(base)[0] == 200
    assert len(engine.receipts) == 1
    assert http(base, "/api/status")[2]["record_store"]["state"] == "ok"


@pytest.mark.parametrize(("stream", "phase"), [(False, "final"), (True, "response_started"), (True, "final")])
def test_transient_request_journal_write_is_retried_once(lab, monkeypatch, stream, phase):
    _, _, start, apps = lab
    base = start()
    records = apps[-1]._records
    journal = records.store
    write_batch = journal._write_batch
    fsync = os.fsync
    fault_seen = False

    def write_with_fault(output, rows):
        nonlocal fault_seen
        record = json.loads(rows[0])
        if record["phase"] != phase or fault_seen:
            return write_batch(output, rows)
        fault_seen = True
        failed_fd = output.fileno()

        def fail_first_sync(fd):
            nonlocal failed_fd
            if fd == failed_fd:
                failed_fd = None
                raise OSError(errno.EIO, "injected journal sync failure")
            return fsync(fd)

        with monkeypatch.context() as fault:
            fault.setattr(os, "fsync", fail_first_sync)
            write_batch(output, rows)

    monkeypatch.setattr(journal, "_write_batch", write_with_fault)
    status, rid, _ = request_output(base, stream)
    assert status == 200
    wait_for(lambda: records.status()["last_error_at"])
    wait_for(lambda: records.status()["ok"])
    rows, corrupt = journal.read_all()
    assert not corrupt
    assert [row["phase"] for row in rows if row["request_id"] == rid] == (
        ["started", "response_started", "final"] if stream else ["started", "final"]
    )
    assert fault_seen
    assert records.status()["current_session_unresolved_phases"] == {}


def request_output(base, stream):
    request = Request(
        base + "/v1/chat/completions",
        data=request_body(stream=stream),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(request, timeout=3) as response:
        return response.status, response.headers["X-Request-ID"], response.read()


def test_recovered_storage_still_reports_unresolved_completion(lab, monkeypatch):
    _, _, start, apps = lab
    base = start()
    records = apps[-1]._records
    append = records.store.append

    def fail_final(record):
        if record["phase"] == "final":
            raise OSError(errno.ENOSPC, "injected full journal")
        append(record)

    with monkeypatch.context() as fault:
        fault.setattr(records.store, "append", fail_final)
        status, rid, _ = request_output(base, False)
        assert status == 200
        wait_for(lambda: records.status()["current_session_unresolved_phases"] == {"final": 1})

    assert request_output(base, False)[0] == 200
    wait_for(lambda: records.status()["ok"])
    _, _, status = http(base, "/api/status")
    assert status["record_store"]["current_session_unresolved_phases"] == {"final": 1}
    assert status["status"] == "degraded"
    apps[-1].stop()
    final = http(start(), f"/api/requests/{rid}")[2]["final_state"]
    assert final["result"] == "INCOMPLETE"
    assert final["unobserved_audit_phases"] == ["final"]


@pytest.mark.parametrize("stream", [False, True])
def test_stop_drains_response_and_final_audit(lab, stream):
    engine, _, start, apps = lab
    engine.header_delay_s = 1.0
    base = start()
    app = apps[-1]
    with ThreadPoolExecutor(max_workers=1) as executor:
        response = executor.submit(request_output, base, stream)
        wait_for(lambda: any(row["phase"] == "started" for row in app._records.store.read_all()[0]))
        app.stop()
        rows = app._records.store.read_all()[0]
        status, rid, body = response.result(timeout=2)
    assert status == 200 and body
    assert [row["phase"] for row in rows if row["request_id"] == rid] == (
        ["started", "response_started", "final"] if stream else ["started", "final"]
    )


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("stop_signal", [signal.SIGTERM, signal.SIGINT])
def test_cli_signal_drains_in_flight_response(tmp_path, stream, stop_signal):
    worker_code = """
import sys
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import run

original_start = MockEngine.start
def delayed_start(self):
    self.header_delay_s = 1.0
    return original_start(self)
MockEngine.start = delayed_start
run(MVPConfig(gateway_port=0, engine_port=0, policy_path=sys.argv[1], data_dir=sys.argv[2]))
"""
    with subprocess.Popen(
        [sys.executable, "-c", worker_code, str(EXAMPLE_POLICY), str(tmp_path)],
        stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            address = process.stdout.readline()
            assert address.startswith("Gateway: http://127.0.0.1:")
            base = address.strip().removeprefix("Gateway: ")
            journal = JsonlStore(tmp_path / "gateway_records.jsonl")
            with ThreadPoolExecutor(max_workers=1) as executor:
                response = executor.submit(request_output, base, stream)
                wait_for(lambda: any(row["phase"] == "started" for row in journal.read_all()[0]))
                process.send_signal(stop_signal)
                if stop_signal == signal.SIGINT:
                    # A launcher may forward Ctrl+C after the process group receives it.
                    time.sleep(0.1)
                    process.send_signal(stop_signal)
                status, rid, body = response.result(timeout=3)
            assert process.wait(timeout=3) == 0
            assert status == 200 and body
            assert [row["phase"] for row in journal.read_all()[0] if row["request_id"] == rid] == (
                ["started", "response_started", "final"] if stream else ["started", "final"]
            )
        finally:
            if process.poll() is None:
                process.kill()

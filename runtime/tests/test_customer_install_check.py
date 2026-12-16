from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import sys

from test_customer_collector_install import CUSTOMER


def test_customer_check_reports_only_ready_with_current_clock_and_audit():
    script = CUSTOMER / "check_install.py"
    assert script.is_file(), "customer installation has no combined health check"
    spec = importlib.util.spec_from_file_location("customer_health", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)

    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    session = "a" * 32
    collectors = [{"source": key, "state": "ok"} for key in health.OBSERVATION_FEEDS]
    collectors.append({"source": "engine_audit_health", "state": "ok", "last_value": {
        "writers": [{"updated_at": now.isoformat(), "pod_uid": "current-engine", "state": "ok"}],
    }})
    retain = {"source": "record_retention", "state": "ok", "last_value": {"holds": {"state": "ok"}}}
    collectors.append(retain)
    sample = {
        "schema_version": "runtime-node-clock-sample/1.0", "node": "engine",
        "gateway_observation_session_id": session, "valid_from": (now - timedelta(seconds=3)).isoformat(),
        "sampled_at": (now - timedelta(seconds=2)).isoformat(), "valid_until": (now - timedelta(seconds=1)).isoformat(),
        "measurement": {"kube_context": "fixture"}, "offset_lower_ms": 0, "offset_upper_ms": 1,
    }
    sample["evidence_sha256"] = hashlib.sha256(json.dumps(sample, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    receipt = {"status": "observed", "observed_at": now.isoformat(), "collected_at": now.isoformat()}
    clock = {"state": "ok", "context": "fixture", "clock_samples": [sample]}
    status = {"observation_session_id": session}
    relay = {"schema": "node-observation-relay-state/1.0", "node": "engine", "gaps": [],
             "last_successful_cycle_at": now.isoformat()}
    pods = {"current-engine": "engine"}
    assert all(health.evaluate(collectors, receipt, clock, pods, status, relay, True, "fixture", now).values())
    receipt["collected_at"] = (now - timedelta(seconds=61)).isoformat()
    status["observation_session_id"] = "b" * 32
    relay["last_successful_cycle_at"] = None
    retain["last_value"]["holds"]["state"] = "error"
    states = health.evaluate(collectors, receipt, clock, pods, status, relay, True, "fixture", now)
    assert not states["engine_receipts"]
    assert not states["engine_clock"]
    assert not states["relay_active"]
    assert not states["retention_hold"]


def test_customer_check_reports_failed_gateway_endpoint_without_response_content(monkeypatch, tmp_path, capsys):
    script = CUSTOMER / "check_install.py"
    spec = importlib.util.spec_from_file_location("customer_health", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    token_file = tmp_path / "token"
    token_file.write_text("test-only-token")
    monkeypatch.setattr(sys, "argv", [str(script), "--gateway-token-file", str(token_file), "--context", "fixture", "--relay-state", str(tmp_path / "relay.json"),
                                      "--receipt-request-id", "c" * 32])

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, method, endpoint, **kwargs):
            self.status = 200 if endpoint == "/api/status" else 403

        def getresponse(self):
            return self

        def read(self, limit):
            return b'{}' if self.status == 200 else b'do-not-print'

        def close(self):
            pass

    monkeypatch.setattr(health, "HTTPConnection", Connection)
    assert health.main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "gateway_api": False,
        "endpoint": "/api/collectors",
        "code": "GATEWAY_HTTP_ERROR",
        "http_status": 403,
    }


def test_install_wait_keeps_last_readiness_result_at_deadline(monkeypatch, tmp_path, capsys):
    script = CUSTOMER / "check_install.py"
    spec = importlib.util.spec_from_file_location("customer_health", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    token = tmp_path / "token"
    token.write_text("test-only-token")
    monkeypatch.setattr(sys, "argv", [str(script), "--gateway-token-file", str(token),
                                      "--context", "fixture", "--relay-state", str(tmp_path / "relay"),
                                      "--receipt-request-id", "c" * 32, "--wait-seconds", "1"])
    observations = {"engine_audit_fresh": True, "engine_receipts": False}

    def check(*args):
        if current[0] == 0:
            return observations
        raise health.CheckDeadlineReached

    current = [0]
    monkeypatch.setattr(health, "check", check)
    monkeypatch.setattr(health.time, "monotonic", lambda: current[0])
    monkeypatch.setattr(health.time, "sleep", lambda seconds: current.__setitem__(0, current[0] + seconds))
    assert health.main() == 1
    assert json.loads(capsys.readouterr().out) == observations


def test_stale_pod_empty_receipts_and_unqualified_clock_cannot_pass():
    script = CUSTOMER / "check_install.py"
    spec = importlib.util.spec_from_file_location("customer_health", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    session = "a" * 32
    collectors = [{"source": "engine_audit_health", "state": "ok", "last_value": {
        "writers": [{"updated_at": now.isoformat(), "pod_uid": "previous-engine"}],
    }}]
    receipt = {"schema_version": "runtime-engine-receipts/1.0", "state": "ok",
               "collected_at": now.isoformat(), "receipts": []}
    clock = {"state": "ok", "clock_samples": [{
        "node": "engine", "gateway_observation_session_id": session, "valid_until": now.isoformat(),
    }]}
    states = health.evaluate(collectors, receipt, clock, {"current-engine": "engine"},
                             {"observation_session_id": session}, {}, True, "fixture", now)
    for field in ("engine_audit_fresh", "engine_receipts", "engine_clock"):
        assert not states[field], field


def test_fresh_previous_canary_does_not_pass_after_receipt_failure(tmp_path):
    from serving_runtime.observation.engine_receipts import EngineReceipts

    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    request_id = "c" * 32
    path = tmp_path / "receipts.json"
    path.write_text(json.dumps({
        "schema_version": "runtime-engine-receipts/1.0", "context": "fixture", "state": "error",
        "collected_at": now.isoformat(), "receipts": [{"request_id": request_id, "observed_at": now.isoformat()}],
    }))
    receipts = EngineReceipts(path, context="fixture")
    assert receipts.lookup(request_id, None, now=now)["status"] == "observed"
    assert receipts.lookup(request_id, None, now=now, require_healthy=True)["status"] == "unavailable"


def test_gpu_install_check_requires_fresh_gateway_data_from_the_current_engine(tmp_path):
    script = CUSTOMER / "check_install.py"
    spec = importlib.util.spec_from_file_location("customer_gpu_check", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    directory = tmp_path / "gpu-status"
    directory.mkdir()
    snapshot = {
        "schema_version": "runtime-gpu-status/1.0", "collected_at": now.isoformat(),
        "state": "ok", "gpus": [{"index": 0, "name": "GPU fixture", "utilization_percent": 2,
                                  "memory_used_mib": 6, "memory_total_mib": 16}],
    }
    path = directory / "gpu-state.json"
    path.write_text(json.dumps(snapshot))
    gateway = health.read_gpu_state(path, now=now)
    provenance = {
        "schema": "node-observation-relay-gpu-provenance/1.0", "node": "engine",
        "received_at": now.isoformat(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    provenance_path = directory / "gpu-state.relay.json"
    provenance_path.write_text(json.dumps(provenance))
    assert health.gpu_readiness(gateway, tmp_path, {"engine"}, now) == "ok"
    assert health.gpu_readiness(gateway, tmp_path, {"replacement"}, now) == "RELAY_PROVENANCE"
    assert health.gpu_readiness({**gateway, "gpus": []}, tmp_path, {"engine"}, now) == "EMPTY_SNAPSHOT"
    assert health.gpu_readiness({**gateway, "state": "stale", "fresh": False}, tmp_path, {"engine"}, now) == "STALE"
    provenance_path.write_text(json.dumps({**provenance, "sha256": "0" * 64}))
    assert health.gpu_readiness(gateway, tmp_path, {"engine"}, now) == "RELAY_PROVENANCE"


def test_install_wait_rejects_late_success_but_keeps_single_check(monkeypatch, tmp_path, capsys):
    script = CUSTOMER / "check_install.py"
    spec = importlib.util.spec_from_file_location("customer_health", script)
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    token = tmp_path / "token"
    token.write_text("test-only-token")
    current = [0]

    def check(*args):
        current[0] += 1
        return {"engine_receipts": True}

    monkeypatch.setattr(health, "check", check)
    monkeypatch.setattr(health.time, "monotonic", lambda: current[0])
    for wait in (0, 2, 1):
        monkeypatch.setattr(sys, "argv", [str(script), "--gateway-token-file", str(token),
                            "--context", "fixture", "--relay-state", str(tmp_path / "relay"),
                            "--receipt-request-id", "c" * 32, "--wait-seconds", str(wait)])
        assert health.main() == int(wait == 1)
        result = json.loads(capsys.readouterr().out)
        if wait == 1:
            assert result["code"] == "GATEWAY_CHECK_TIMEOUT"
        else:
            assert result == {"engine_receipts": True}

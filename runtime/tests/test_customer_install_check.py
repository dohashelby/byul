from datetime import datetime, timedelta, timezone
import importlib.util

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
        "writers": [{"updated_at": now.isoformat()}],
    }})
    clock_sample = {"node": "engine", "gateway_observation_session_id": session, "valid_until": now.isoformat()}
    receipt = {"schema_version": "runtime-engine-receipts/1.0", "state": "ok", "collected_at": now.isoformat()}
    clock = {"state": "ok", "clock_samples": [clock_sample]}
    status = {"observation_session_id": session}
    assert all(health.evaluate(collectors, receipt, clock, {"engine"}, status, True, now).values())
    receipt["collected_at"] = (now - timedelta(seconds=61)).isoformat()
    clock_sample["gateway_observation_session_id"] = "b" * 32
    states = health.evaluate(collectors, receipt, clock, {"engine"}, status, False, now)
    assert not states["engine_receipts"]
    assert not states["engine_clock"]
    assert not states["relay_active"]

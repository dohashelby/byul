"""Checklist rules survive a busy general Tetragon feed within the bounded tail."""
from datetime import datetime, timedelta, timezone
import json
import os
import threading

import httpx
import pytest

from byul_platform.config import Settings
from byul_platform.state import build_state
from byul_platform.routes.runtime import checks, events
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.runtime import LiveRuntimeSource, RuntimeClient
from serving_runtime.enforcement.events import ObservationQuery


def observation(n, rule="TG-EXEC-01"):
    return {"event_key": f"{n:064x}", "source": "tetragon", "rule_id": rule,
            "kind": "exec" if rule == "TG-EXEC-01" else "file_access",
            "observed_at": (datetime(2026, 11, 11, tzinfo=timezone.utc) + timedelta(seconds=n)).isoformat(),
            "data_origin": "real", "action_mode": "monitor", "phase": ["inferring"],
            "code_load_verdict": "detected", "exec_verdict": "allowed_in_phase"}


def test_events_and_checks_retain_rules_deduplicate_and_sort_busy_journal(tmp_path, monkeypatch):
    query = ObservationQuery(tmp_path / "observations.jsonl")
    query.store.check_writable()
    rows = [observation(0, "TG-CODE-01"), observation(1, "TG-SECRET-01")]
    rows += [observation(n) for n in range(2, 3002)]
    rows += [observation(3002, "TG-CODE-01")]  # returned by both general and rule queries
    with query.store._open(os.O_WRONLY | os.O_APPEND) as stream:
        stream.write("".join(json.dumps(row) + "\n" for row in rows).encode())
    monkeypatch.setattr(query.store, "read_all", lambda: (_ for _ in ()).throw(AssertionError("unbounded read")))
    calls = []
    def transport(request):
        calls.append((request.url.path, dict(request.url.params)))
        if request.url.path == "/api/requests":
            return httpx.Response(200, json={"requests": [], "gateway_records": {}})
        if request.url.path == "/api/collectors":
            assert not request.url.params
            return httpx.Response(200, json={"collectors": []})
        if request.url.path in {"/api/status", "/api/target"}:
            assert not request.url.params
            return httpx.Response(200, json={})  # UPDATE binding remains unconfirmed in this observation-only fixture.
        assert request.url.path == "/api/observations"
        return httpx.Response(200, json=query.query(dict(request.url.params)))
    original = RuntimeClient.__init__
    def init(self, base_url, token, **kw):
        original(self, base_url, token, transport=httpx.MockTransport(transport))
    monkeypatch.setattr(RuntimeClient, "__init__", init)
    state = build_state(Settings(runtime_base_url="http://runtime.test", platform_data_dir=tmp_path / "platform"))
    try:
        from starlette.requests import Request
        body = events(Request({"type": "http"}), state)
        assert body["invalid"] == []
        ids = [row["event_id"] for row in body["items"]]
        assert len(ids) == len(set(ids)) == 52
        assert ids[0] == f"feed:{3002:064x}"
        assert ids[-2:] == [f"feed:{1:064x}", f"feed:{0:064x}"]
        assert body["truncated"] is True
        assert body["source_windows"]["tetragon"] == {
            "total": 3003, "returned": 52, "limit": 100, "truncated": True}
        items = {r["framework_id"]: r for r in checks(state)["items"]}
        assert items["CHK-SUP-008"]["observed_events"] == 2
        assert items["CHK-PLT-004"]["observed_events"] == 1
    finally:
        state.close()
    rules = {r for check in CHECKS for r in check["rules"] if r.startswith("TG-")}
    grouped = [params for _, params in calls if "rule_ids" in params]
    assert set(grouped[0]["rule_ids"].split(",")) == rules
    # The second endpoint reuses the normal short observation TTL.
    assert len(grouped) == 1 and not any("rule_id" in p for _, p in calls)


def test_scoped_events_pin_older_match_only_within_window_and_role(tmp_path):
    from serving_runtime.observation.incident_summary import observations_summary
    query = ObservationQuery(tmp_path / "journal.jsonl")
    for n in range(90):
        query.store.append(observation(n))
    calls = []

    class Client:
        def get(self, path, params):
            calls.append((path, params))
            result = query.query(params)
            return result if path.endswith("/evidence") else observations_summary(result)

    runtime = LiveRuntimeSource(Client(), "http://runtime.test")
    selected = f"feed:{1:064x}"
    scope = {"source": "tetragon", "from": observation(1)["observed_at"],
             "to": observation(85)["observed_at"], "event_id": selected}
    for evidence in (False, True):
        calls.clear()
        batch = runtime.scoped_events(scope, evidence=evidence)
        assert batch.source_windows["tetragon"]["total"] == 85
        assert batch.truncated
        assert all(path.endswith("/evidence") == evidence for path, _ in calls)
        assert all(p["from"] == scope["from"] and p["to"] == scope["to"] for _, p in calls)
        assert all(row["recorded_at"] <= scope["to"] for row in batch.candidates)
        assert len([row for row in batch.candidates if row["event_id"] == selected]) == 1
    later = runtime.scoped_events({**scope, "from": observation(2)["observed_at"]})
    assert not any(row["event_id"] == selected for row in later.candidates)


def test_scoped_query_rejects_invalid_bounds_and_unrelated_verdict(example_client):
    for query in ("source=tetragon&verdict=dropped", "source=hubble&source=tetragon",
                  "source=tetragon&from=2026-12-15T01:00:00Z&to=2026-12-15T00:00:00Z",
                  "source=tetragon&event_id=feed:bad", "source=hubble&from=2026-12-15T10:00:00"):
        assert example_client.get("/api/runtime/events?" + query).status_code in (400, 422)


def test_live_event_route_filters_before_tail_slice_and_redacts_viewer(tmp_path, monkeypatch):
    from byul_platform.main import create_app
    from fastapi.testclient import TestClient

    query = ObservationQuery(tmp_path / "journal.jsonl")
    for n in range(95):
        query.store.append({**observation(n), "environment": "E1", "binary": "/sensitive/file"})
    calls = []

    def transport(request):
        assert request.url.path == "/api/observations"
        params = dict(request.url.params)
        calls.append(params)
        return httpx.Response(200, json=query.query(params))

    original = RuntimeClient.__init__

    def init(self, base_url, token, **kw):
        original(self, base_url, token, transport=httpx.MockTransport(transport))

    monkeypatch.setattr(RuntimeClient, "__init__", init)
    with TestClient(create_app(Settings(runtime_base_url="http://runtime.test", platform_data_dir=tmp_path / "data"))) as client:
        params = {"source": "tetragon", "from": observation(1)["observed_at"],
                  "to": observation(80)["observed_at"], "event_id": f"feed:{1:064x}"}
        response = client.get("/api/runtime/events", params=params)
        assert response.status_code == 200
        assert params in calls
        assert "/sensitive/file" not in response.text
        assert response.json()["items"][-1]["event_id"] == params["event_id"]
        assert response.json()["truncated"] is True


def test_rule_fanout_is_parallel_capped_and_keeps_lower_bound():
    rules = {r for check in CHECKS for r in check["rules"] if r.startswith("TG-")}
    barrier = threading.Barrier(len(rules))
    class Client:
        def get(self, path, params):
            if "rule_id" in params:
                barrier.wait(timeout=5)
                offset = sorted(rules).index(params["rule_id"]) * 100
                return {"observations": [observation(offset + n, params["rule_id"]) for n in range(49, -1, -1)],
                        "counts": {"total": 50}, "window": {"truncated": True, "counts_lower_bound": True}}
            return {"observations": [], "counts": {"total": 250}, "window": {"truncated": True}}
    batch = LiveRuntimeSource(Client(), "http://runtime.test")._observation_events()
    assert len(batch.candidates) == 10 * len(rules)
    assert batch.truncated
    assert batch.source_windows["tetragon"]["total"] is None
    assert batch.source_windows["tetragon"]["total_lower_bound"] == 250


def test_rule_slice_does_not_mark_complete_general_feed_truncated():
    rows = [observation(n, 'TG-CODE-01') for n in range(20)]
    class Client:
        def get(self, path, params):
            if params['source'] != 'tetragon':
                return {'observations': [], 'counts': {'total': 0}}
            return {'observations': rows[:10] if 'rule_ids' in params else rows,
                    'counts': {'total': 20, 'rule_id': {'TG-CODE-01': 20}},
                    'window': {'rule_groups': {'max_rules': 5, 'per_rule_limit': 10}}}
    batch = LiveRuntimeSource(Client(), 'http://runtime.test')._observation_events()
    assert len(batch.candidates) == 20 and not batch.truncated
    assert batch.source_windows['tetragon'] == {
        'returned': 20, 'total': 20, 'limit': 100, 'truncated': False}


@pytest.mark.parametrize("evidence", [False, True])
def test_scoped_legacy_hubble_preserves_interval_flow_and_incomplete_window(evidence):
    route = "/api/observations/evidence" if evidence else "/api/observations"
    seen = []
    def handler(request):
        assert request.url.path == route
        params = dict(request.url.params)
        seen.append(params)
        unknown = sorted(params.keys() - {"source", "verdict"})
        if unknown:
            return httpx.Response(400, json={"error": {"code": "INVALID_QUERY",
                "message": "unknown observation filters: " + ", ".join(unknown)}})
        rows = [
            {**observation(n), "source": "hubble", "kind": "network_flow",
             "verdict": verdict, "reason_code": reason}
            for n, verdict, reason in ((1, "dropped", "POLICY_DENIED"), (2, "allowed", None),
                                       (3, "dropped", "OTHER"), (4, "dropped", "POLICY_DENIED"))
            if params.get("verdict", verdict) == verdict
        ]
        return httpx.Response(200, json={"observations": rows, "counts": {"total": 70}})
    runtime_client = RuntimeClient("http://runtime.test", None, transport=httpx.MockTransport(handler))
    try:
        runtime = LiveRuntimeSource(runtime_client, "http://runtime.test")
        scope = {"source": "hubble", "from": observation(1)["observed_at"],
                 "to": observation(3)["observed_at"], "flow": "policy_denied"}
        batch = runtime.scoped_events(scope, evidence=evidence)
        assert [row["event_id"] for row in batch.candidates] == [f"feed:{1:064x}"]
        assert batch.truncated
        assert batch.source_windows["hubble"] == {
            "returned": 1, "total": None, "total_lower_bound": 1, "limit": 50, "truncated": True,
        }
        assert seen == [scope, {"source": "hubble", "verdict": "dropped"}]
    finally:
        runtime_client.close()


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("present", [False, True])
def test_exact_event_id_keeps_base_result_without_checklist_fanout(legacy, present):
    from serving_runtime.observation.incident_summary import observations_summary

    selected = f"feed:{1:064x}"
    params_seen = []
    def handler(request):
        params = dict(request.url.params)
        params_seen.append(params)
        if "rule_id" in params or "rule_ids" in params:
            return httpx.Response(503)
        if legacy and "event_id" in params:
            return httpx.Response(400, json={"error": {"code": "INVALID_QUERY",
                "message": "unknown observation filters: event_id"}})
        records = [observation(2)] + ([observation(1)] if present else [])
        return httpx.Response(200, json=observations_summary({
            "observations": records, "counts": {"total": 51},
            "window": {"rule_groups": {"max_rules": 5, "per_rule_limit": 10}},
        }))
    runtime_client = RuntimeClient("http://runtime.test", None, transport=httpx.MockTransport(handler))
    try:
        runtime = LiveRuntimeSource(runtime_client, "http://runtime.test")
        batch = runtime.scoped_events({"source": "tetragon", "event_id": selected})
        assert (selected in {row["event_id"] for row in batch.candidates}) is present
        assert batch.truncated
        assert len(params_seen) == (2 if legacy else 1)
    finally:
        runtime_client.close()


@pytest.mark.parametrize("status,legacy_retry", [(401, False), (403, False), (403, True), (503, False)])
def test_scoped_export_keeps_upstream_errors_visible(tmp_path, status, legacy_retry):
    from fastapi.testclient import TestClient
    from byul_platform.main import create_app
    from test_auth import login

    attempts = []
    def handler(request):
        attempts.append(request.url.path)
        assert request.url.path == "/api/observations/evidence"
        if legacy_retry and len(attempts) == 1:
            return httpx.Response(400, json={"error": {"code": "INVALID_QUERY",
                "message": "unknown observation filters: event_id"}})
        return httpx.Response(status)

    app = create_app(Settings(runtime_base_url="http://runtime.test",
                              runtime_viewer_token="fixture-view", runtime_evidence_export_token="fixture-export",
                              login_enabled=True, accounts_file=tmp_path / "accounts.json"))
    with TestClient(app) as client:
        accounts = app.state.auth.accounts
        login(client, "scope-exporter", accounts.create("scope-exporter", "evidence_exporter"))
        state = app.state.byul
        with_client = RuntimeClient("http://runtime.test", "fixture-export", transport=httpx.MockTransport(handler))
        original = state.runtime._evidence_client
        state.runtime._evidence_client = with_client
        try:
            response = client.get("/api/runtime/events",
                                  params={"source": "tetragon", "event_id": f"feed:{1:064x}"})
        finally:
            state.runtime._evidence_client = original
            with_client.close()
    assert response.status_code == (503 if status == 503 else 502)
    assert response.json()["detail"]["code"] == (
        "RUNTIME_UNREACHABLE" if status == 503 else "RUNTIME_UNAUTHORIZED"
    )
    assert len(attempts) == (2 if legacy_retry else 1)

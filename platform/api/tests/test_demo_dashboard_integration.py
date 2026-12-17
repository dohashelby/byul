"""Runtime journal replay -> validated API responses -> dashboard web fixture."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from byul_platform.accounts import AccountStore
from byul_platform.config import Settings
from byul_platform.main import create_app
from byul_platform.sources.runtime import LiveRuntimeSource, RuntimeClient
from conftest import FIXTURES


BASE = datetime(2026, 12, 11, tzinfo=timezone.utc)
REQUEST_A, REQUEST_B = "a" * 32, "b" * 32
SESSION = "c" * 32
METRIC = "vllm:kv_cache_usage_perc"
RUNTIME_URL = "http://runtime.test"
VIEWER_TOKEN, EXPORT_TOKEN = "fixture-reader", "fixture-evidence"
WEB_FIXTURE = Path(__file__).resolve().parents[2] / "web/tests/fixtures/demo-dashboard-api.json"
EXPECTED_TIERS = {
    "1": "insufficient_coverage", "2": "plugin_matched", "3": "plugin_candidates", "4": "time_window_only",
}


def _time(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def _replay(tmp_path):
    from serving_runtime.enforcement.events import ObservationQuery
    from serving_runtime.gateway.backend import parse_prometheus_metrics
    from serving_runtime.observation.gpu_state import read_gpu_state
    from serving_runtime.observation.incident_summary import observations_summary, request_summary, request_view_summary
    from serving_runtime.observation.query import QueryService
    from serving_runtime.observation.store import JsonlStore

    gateway = JsonlStore(tmp_path / "gateway.jsonl")
    observations = ObservationQuery(tmp_path / "observations.jsonl")
    audit = tmp_path / "audit.jsonl"
    endpoint = {"source": "direct_pod", "namespace": "serving", "pod_name": "vllm-0",
                "pod_uid": "demo-engine-pod", "node": "demo-worker"}
    scope = {"environment": "demo-environment", "run_id": "demo-run", "data_origin": "real", "target_id": "demo-target"}
    records = []
    for request_id in (REQUEST_A, REQUEST_B):
        shared = {
            **scope, "schema_version": "runtime-mvp-record/1.0", "request_id": request_id,
            "upstream_request_id": "byul-cb-" + request_id, "backend_kind": "vllm",
            "observation_session_id": SESSION,
        }
        records.extend([
            {**shared, "phase": "started", "recorded_at": _time(0), "delivery": {"attempted": False}},
            {**shared, "phase": "final", "recorded_at": _time(12), "request": {"model": "demo-model"},
             "decision": {"result": "ALLOWED", "http_status": 200}, "delivery": {"attempted": True, "backend_pod": endpoint}},
        ])
    for record in sorted(records, key=lambda row: row["recorded_at"]):
        gateway.append(record)
    for index, at in enumerate((1, 4, 7, 10), start=1):
        observations.store.append({
            **scope, "schema_version": "runtime-observation/1.0", "source": "tetragon",
            "kind": "process_exec", "event_type": "process_exec", "event_key": str(index) * 64,
            "observed_at": _time(at), "observation_purpose": "runtime",
            "action_mode": "monitor", "exec_verdict": "suspect_binary",
            "pod": {"namespace": endpoint["namespace"], "pod": endpoint["pod_name"]},
            "process": {"pid": 101, "tid": 101, "binary": "/usr/bin/id", "parent": {"pid": 100}},
            "identity": {
                "state": "confirmed", "pod_uid": endpoint["pod_uid"], "node": endpoint["node"],
                "clock_sample": {
                    "schema_version": "runtime-node-clock-sample/1.0", "node": endpoint["node"],
                    "gateway_observation_session_id": SESSION, "evidence_sha256": "a" * 64,
                    "valid_from": _time(0), "sampled_at": _time(at), "valid_until": _time(12),
                    "offset_lower_ms": 0, "offset_upper_ms": 0, "derivation": "direct",
                },
            },
        })
    common_audit = {"record_kind": "sys_audit", "engine": "vllm", "pid": 100, "tid": 100,
                    "pod_uid": endpoint["pod_uid"], "audit_event": "subprocess.Popen", "detail": {"executable": "id"}}
    audit.write_text("".join(json.dumps(record) + "\n" for record in (
        {**common_audit, "scope": "request", "wall": _time(4), "request_id": "chatcmpl-byul-cb-" + REQUEST_A},
        {**common_audit, "scope": "batch", "wall": _time(7),
         "batch_request_ids": ["byul-cb-" + rid + "-deadbeef" for rid in (REQUEST_A, REQUEST_B)]},
    )))
    query = QueryService(gateway, JsonlStore(tmp_path / "receipts.jsonl"), lambda: {},
                         observation_store=observations.store, engine_audit_path=str(audit))

    # The unchanged management response shapes come from the existing native capture.
    management = json.loads((FIXTURES / "runtime/capture.json").read_text())["endpoints"]
    status = management["status"]
    status.update(status="ok", backend_kind="vllm", environment=scope["environment"], run_id=scope["run_id"],
                  target={**status.get("target", {}), "target_id": scope["target_id"], "target_ref": scope["target_id"]})
    status["policy"]["gateway_active"] = True
    status["auth"] = {"state": "ok"}
    management["revalidation"] = {"requests": []}
    management["baseline"] = {}
    management["target"] = {}
    modes = {"kv": "single"}
    gpu_path = tmp_path / "gpu.json"
    gpu_path.write_text(json.dumps({
        "schema_version": "runtime-gpu-status/1.0", "state": "ok", "collected_at": _time(10),
        "gpus": [{"index": 0, "name": "NVIDIA L4", "utilization_percent": 37,
                  "memory_used_mib": 18120, "memory_total_mib": 23034}],
    }))

    def respond(request):
        resource = request.url.path.removeprefix("/api/")
        expected_token = EXPORT_TOKEN if resource.endswith("/evidence") else VIEWER_TOKEN
        assert request.headers.get("Authorization") == f"Bearer {expected_token}", resource
        if resource.startswith("requests/"):
            _, request_id, *evidence = resource.split("/")
            detail = query.detail(request_id, lambda _: {}, SESSION)
            return httpx.Response(200, json=detail if evidence else request_summary(detail))
        if resource == "requests":
            page = query.request_page(include_records=False)
            page.update(detail_level="summary")
            page["requests"] = [request_view_summary(row) for row in page["requests"]]
            return httpx.Response(200, json=page)
        if resource == "summary":
            return httpx.Response(200, json=query.summary())
        if resource.startswith("observations"):
            source = request.url.params.get("source")
            sensor = observations.query({"source": "tetragon"}) if source in (None, "tetragon") else {}
            rows = sensor.get("observations", []) if not request.url.params.get("rule_id") else []
            payload = {"observations": query.attribute_observations(rows), "counts": {"total": len(rows)},
                       "window": {"truncated": source == "hubble"}}
            return httpx.Response(200, json=payload if resource.endswith("/evidence") else observations_summary(payload))
        if resource == "collectors":
            body = f'{METRIC}{{model_name="demo-model",engine="0"}} 0.42\n'
            if modes["kv"] == "multiple":
                body += f'{METRIC}{{model_name="demo-model",engine="1"}} 0.10\n'
            if modes["kv"] != "untyped":
                body = f"# TYPE {METRIC} gauge\n" + body
            metric = parse_prometheus_metrics(body.encode(), {
                "kv_cache_usage": {"metric": METRIC, "type": "gauge", "unit": "ratio"},
            })
            return httpx.Response(200, json={"generated_at": _time(11), "collectors": [
                {"source": "metrics", "state": "ok", "last_success_at": _time(11), "last_value": metric},
                {"source": "observation_feed_tetragon", "state": "ok", "last_success_at": _time(11), "last_value": {}},
            ]})
        if resource == "gpu-status":
            return httpx.Response(200, json=read_gpu_state(gpu_path, now=BASE + timedelta(seconds=12)))
        return httpx.Response(200, json=management[resource]) if resource in management else httpx.Response(404)

    return respond, modes


def test_runtime_dashboard_web_fixture(tmp_path, monkeypatch):
    from serving_runtime.observation import query

    monkeypatch.setattr(query, "_utc_now", lambda: _time(12))
    respond, modes = _replay(tmp_path)
    accounts_file = tmp_path / "accounts.json"
    accounts = AccountStore(accounts_file)
    accounts.ensure_bootstrap()
    password = "Fixture-only-demo-54!"
    for role in ("viewer", "evidence_exporter"):
        accounts.create(role, role)
        accounts.set_password(role, password)
    app = create_app(Settings(
        accounts_file=accounts_file, login_enabled=True, web_dist=tmp_path / "missing-web",
        runtime_base_url=RUNTIME_URL, runtime_viewer_token=VIEWER_TOKEN, runtime_evidence_export_token=EXPORT_TOKEN,
    ))
    runtime = RuntimeClient(RUNTIME_URL, VIEWER_TOKEN, transport=httpx.MockTransport(respond))
    exporter = RuntimeClient(RUNTIME_URL, EXPORT_TOKEN, transport=httpx.MockTransport(respond))
    path_a, path_b = (f"/api/runtime/requests/{rid}" for rid in (REQUEST_A, REQUEST_B))
    events_path = "/api/runtime/events"
    status_path = "/api/runtime/status"
    metrics = {}
    with TestClient(app) as client:
        app.state.byul.runtime.client.close()
        app.state.byul.runtime = LiveRuntimeSource(
            runtime, RUNTIME_URL, cache_ttl=0, target_ref="demo-target",
            protect_evidence_export=True, evidence_client=exporter,
        )

        def get(path):
            response = client.get(path)
            assert response.status_code == 200, (path, response.text)
            return response.json()

        def login(role):
            response = client.post("/api/auth/login", json={"username": role, "password": password})
            assert response.status_code == 200, response.text

        login("viewer")
        viewer_detail = get(path_a)
        assert viewer_detail["detail_level"] == "summary"
        assert client.get(path_a + "/evidence").status_code == 403
        assert "tetragon_attribution" not in viewer_detail["detail"]
        viewer_events = get(events_path)
        assert {row["native"]["record"]["attribution_state"] for row in viewer_events["items"]
                if row["source"] == "tetragon"} == set(EXPECTED_TIERS.values())
        for mode, reason in (("single", None), ("multiple", "multiple_samples"), ("untyped", "type_not_declared")):
            modes["kv"] = mode
            packet = get(status_path)
            assert packet["invalid"] is None, packet["invalid"]
            detail = next(c["detail"] for c in packet["item"]["collectors"] if c["source"] == "metrics")
            assert detail.get("kv_cache_usage_percent") == (42 if reason is None else None)
            assert detail.get("kv_cache_usage_unavailable") == reason
            metrics[mode] = detail
        modes["kv"] = "single"

        login("evidence_exporter")
        paths = ("/api/overview", "/api/runtime/requests", events_path, status_path,
                 "/api/runtime/gpu-status", path_a, path_b)
        api = {path: get(path) for path in paths}
        detail = api[path_a]
        assert detail["detail_invalid"] is None, detail["detail_invalid"]
        entries = detail["detail"]["tetragon_attribution"]["entries"]
        assert {e["event_id"][5]: e["attribution_evidence"]["tier"] for e in entries} == EXPECTED_TIERS
        assert {e["clock_derivation"] for e in entries} == {"direct"}
        events = {row["event_id"]: row["native"]["record"] for row in api[events_path]["items"] if row["source"] == "tetragon"}
        for entry in entries:
            source = events[entry["event_id"]]["request_attribution"]["request"]["attribution_evidence"]
            assert entry["attribution_evidence"]["tier"] == source["tier"]
            assert entry["attribution_evidence"]["plugin_matches"] == source["plugin_matches"]
        assert not api[events_path]["invalid"]
        assert len(api["/api/runtime/requests"]["items"]) == 2
        assert api["/api/overview"]["status"]["item"]["overall"] == "ok"
        assert api["/api/runtime/gpu-status"]["item"]["fresh"] is True

    runtime.close()
    exporter.close()

    # The web tests replay these validated responses. Equality prevents a hand-edited
    # response from masking a runtime or API drift.
    assert {"api": api, "viewer_metrics": metrics} == json.loads(WEB_FIXTURE.read_text())

@pytest.mark.parametrize("action", ["read", "write"])
def test_file_audit_detail_keeps_full_proof_in_export_only(contracts, action):
    from byul_platform.sources.runtime_details import _dashboard_attribution
    detail = json.loads(WEB_FIXTURE.read_text())["api"][f"/api/runtime/requests/{REQUEST_A}"]["detail"]
    original = detail["tetragon_attribution"]
    ev = next(row["attribution_evidence"] for row in original["entries"]
              if row["attribution_evidence"]["tier"] == "plugin_matched")
    match = dict(ev["plugin_match"], audit_event="byul.file." + action, access=action,
                 target_sha256="a"*64, pod_uid="fixture-private", started_at=_time(1))
    ev.update(plugin_match=match, plugin_matches=[match])
    assert contracts.errors("runtime-request-detail", detail)
    detail["tetragon_attribution"] = _dashboard_attribution(original)
    assert not contracts.errors("runtime-request-detail", detail)
    assert "fixture-private" not in json.dumps(detail) and "byul.file." + action in json.dumps(detail)
    assert ev["plugin_match"]["target_sha256"] == "a"*64


@pytest.mark.parametrize(("location", "field", "invalid", "rule"), [
    ("evidence", "unexpected", True, "Additional properties"),
    ("evidence", "tier", "sole", "is not one of"),
    ("evidence", "reason", "unknown_reason", "is not one of"),
    ("match", "unexpected", True, "Additional properties"),
    ("match", "source", "guess", "is not one of"),
    ("match", "request_id", "not-a-gateway-id", "does not match"),
    ("coverage", "unexpected", True, "Additional properties"),
    ("coverage", "record_count", -1, "less than the minimum"),
    ("coverage", "truncated", "false", "is not of type"),
    ("gap", "unexpected", True, "Additional properties"),
    ("gap", "scope", "unknown", "is not one of"),
    ("entry", "clock_derivation", "estimated", "is not one of"),
])
def test_request_detail_rejects_invalid_attribution_fields(contracts, location, field, invalid, rule):
    detail = json.loads(WEB_FIXTURE.read_text())["api"][f"/api/runtime/requests/{REQUEST_A}"]["detail"]
    entry = next(row for row in detail["tetragon_attribution"]["entries"]
                 if row["attribution_evidence"]["tier"] == "plugin_matched")
    evidence = entry["attribution_evidence"]
    coverage = evidence["coverage"]
    gap = {"gap_id": "fixture-gap", "stream": "engine_audit.pid100.jsonl", "cause": "reconnect",
           "scope": "pid", "pid": 100, "opened_at": _time(2), "closed_at": _time(3)}
    coverage["relay_gaps"] = [gap]
    assert not contracts.errors("runtime-request-detail", detail)
    target, suffix = {
        "entry": (entry, ""), "evidence": (evidence, "/attribution_evidence"),
        "match": (evidence["plugin_matches"][0], "/attribution_evidence/plugin_matches/0"),
        "coverage": (coverage, "/attribution_evidence/coverage"),
        "gap": (gap, "/attribution_evidence/coverage/relay_gaps/0"),
    }[location]
    target[field] = invalid
    path = f"/tetragon_attribution/entries/{detail['tetragon_attribution']['entries'].index(entry)}{suffix}"
    errors = contracts.errors("runtime-request-detail", detail)
    assert len(errors) == 1, errors
    assert errors[0].path == (path if rule == "Additional properties" else f"{path}/{field}")
    assert rule in errors[0].message

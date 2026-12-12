from pathlib import Path

from fastapi.testclient import TestClient

from byul_platform.accounts import AccountStore
from byul_platform.config import Settings
from byul_platform.main import create_app


def test_platform_viewer_cannot_read_example_native_records(tmp_path: Path):
    accounts_file = tmp_path / "accounts.json"
    accounts = AccountStore(accounts_file)
    accounts.ensure_bootstrap()
    for role in ("viewer", "evidence_exporter"):
        accounts.create(role, role)
        accounts.set_password(role, "Fixture-only-test-54!")
    app = create_app(Settings(accounts_file=accounts_file, login_enabled=True))
    app.state.byul.runtime.detail = "private runtime source"
    app.state.byul.store_detail = "private store source"
    with TestClient(app) as client:
        for role in ("viewer", "evidence_exporter"):
            assert client.post("/api/auth/login", json={"username": role, "password": "Fixture-only-test-54!"}).status_code == 200
            request_id = client.get("/api/runtime/requests").json()["items"][0]["request_id"]
            detail = client.get(f"/api/runtime/requests/{request_id}")
            assert detail.status_code == 200
            assert detail.json()["can_export_evidence"] is (role == "evidence_exporter")
            download = client.get(f"/api/runtime/requests/{request_id}/evidence")
            if role == "viewer":
                assert download.status_code == 403
                assert detail.json()["detail_level"] == "summary"
            events = client.get("/api/runtime/events").json()["items"]
            event = next(e for e in events if e["source"] == "tetragon")
            if role == "viewer":
                assert set(event["native"]["record"]) <= {"attribution_state", "request_attribution_state", "coverage"}
            else:
                assert event["native"]["record"].get("source") == "tetragon"
            environment_id = client.get("/api/environments").json()["items"][0]["doc_id"]
            policy_id = client.get("/api/policies").json()["items"][0]["doc_id"]
            routes = (
                "/api/runtime/summary", "/api/runtime/checks", "/api/runtime/gpu-status",
                "/api/environments", f"/api/environments/{environment_id}/revisions",
                "/api/policies", f"/api/policies/{policy_id}/revisions",
            )
            for route in routes:
                response = client.get(route)
                assert response.status_code == 200, route
                assert response.json()["source"]["detail"] == (
                    None if role == "viewer" else
                    "private runtime source" if route.startswith("/api/runtime/") else "private store source"
                )


def test_viewer_projection_preserves_time_window_candidate_and_safe_counts():
    from byul_platform.viewer_projection import viewer_event

    event = {
        "scope": {"request_id": "hidden"},
        "native": {"record": {"request_attribution": {"request": {
            "state": "candidate_set", "candidates": [{"request_id": "hidden"}],
            "attribution_evidence": {"tier": "time_window_only", "coverage": {
                "record_count": 0, "truncated": True, "detail": "hidden",
            }},
        }}}},
    }
    projected = viewer_event(event)
    assert projected["native"]["record"] == {
        "attribution_state": "time_window_only",
        "request_attribution_state": "candidate_set",
        "coverage": {"record_count": 0, "truncated": True},
    }
    assert projected["scope"]["request_id"] is None
    assert "hidden" not in str(projected)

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
    with TestClient(app) as client:
        for role in ("viewer", "evidence_exporter"):
            assert client.post("/api/auth/login", json={"username": role, "password": "Fixture-only-test-54!"}).status_code == 200
            events = client.get("/api/runtime/events").json()["items"]
            event = next(e for e in events if e["source"] == "tetragon")
            if role == "viewer":
                assert set(event["native"]["record"]) <= {"attribution_state", "coverage"}
            else:
                assert event["native"]["record"].get("source") == "tetragon"

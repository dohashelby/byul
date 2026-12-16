from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from byul_platform.config import Settings
from byul_platform.main import create_app
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import token_digest
from serving_runtime.policy.policy import load_policy

from test_auth import login


POLICY = Path(__file__).resolve().parents[3] / "runtime/examples/mvp/policy.json"
ACTIVITY = "/api/runtime/account-activity"
ROLES = {"viewer": "viewer", "exporter": "evidence_exporter", "member-a": "inference"}


def key(name):
    return f"synthetic-local-activity-{name}"


def headers(name):
    return {"Authorization": f"Bearer {key(name)}"}


def gateway_auth(tmp_path):
    import json

    document = {
        "schema_version": "runtime-auth/1.0",
        "auth_ref": "local-activity",
        "principals": [{"principal_id": name, "roles": [role], "token_sha256": token_digest(key(name)),
                        **({"group_id": "local-team"} if name == "member-a" else {})}
                       for name, role in ROLES.items()],
        "route_roles": {"GET /api/*": ["viewer"], "GET /api/requests/*/evidence": ["evidence_exporter"],
                        "POST /v1/completions": ["inference"], "POST /v1/chat/completions": ["inference"]},
    }
    path = tmp_path / "auth.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("size", [1050, 3100])
def test_real_gateway_and_platform_account_activity(tmp_path, size):
    cfg = MVPConfig(data_dir=str(tmp_path / "gateway"), gateway_port=0, engine_port=0,
                    policy_path=str(POLICY), auth_config_path=str(gateway_auth(tmp_path)))
    gateway = GatewayApp(cfg, load_policy(POLICY), ("127.0.0.1", 1))
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=57)
    records = []
    for i in range(size):
        denied = i >= size - size // 21
        records.append({
            "request_id": f"{i:032x}", "phase": "final", "data_origin": "synthetic",
            "recorded_at": (start + timedelta(seconds=i)).isoformat(),
            "observation_session_id": gateway.observation_session_id,
            "auth": {"state": "authenticated", "principal_id": f"member-{i % 5}"},
            "decision": {"result": "DENIED" if denied else "ALLOWED"},
            "delivery": {"attempted": not denied, "response": "not_sent" if denied else "completed",
                         "token_usage": {"prompt_tokens": 3, "completion_tokens": 2, "other": "audit-private"}
                         if i % 17 else None},
        })
    for row, group in zip(records[:15:5], ["first", "second", "bad id"]):
        row["auth"]["group_id"] = group
        row["recorded_at"] = records[0]["recorded_at"]
    unexpected = {**records[-1], "request_id": "f" * 32, "observation_session_id": "previous-session",
                  "auth": {"state": "authenticated", "principal_id": "previous-account"}}
    gateway._records.store.append_batch(records + [unexpected])
    gateway.start()
    try:
        url = f"http://127.0.0.1:{gateway.address[1]}"
        raw = "/api/usage/evidence?minutes=60"
        with httpx.Client(base_url=url, trust_env=False) as upstream:
            assert upstream.get(raw).status_code == 401
            assert upstream.get(raw, headers=headers("viewer")).status_code == 403
            assert upstream.get(raw, headers=headers("member-a")).status_code == 403
            assert upstream.get(raw + "&minutes=30", headers=headers("exporter")).status_code == 400
            assert upstream.get(raw, headers=headers("exporter")).headers["Cache-Control"] == "no-store"

        app = create_app(Settings(runtime_base_url=url, runtime_viewer_token=key("viewer"),
                                  runtime_evidence_export_token=key("exporter"), login_enabled=True,
                                  accounts_file=tmp_path / "accounts.json", platform_data_dir=tmp_path / "platform"))
        with TestClient(app) as client:
            accounts = app.state.auth.accounts
            login(client, "browser-viewer", accounts.create("browser-viewer", "viewer"))
            assert client.get(ACTIVITY).status_code == 403
            login(client, "browser-exporter", accounts.create("browser-exporter", "evidence_exporter"))
            full = client.get(ACTIVITY)
            assert full.status_code == 200, full.text[:300]
            assert full.headers["Cache-Control"] == "no-store"
            data = full.json()
            assert not data["truncated"]
            rows = data["buckets"]
            assert {r["principal_id"] for r in rows} == {f"member-{i}" for i in range(5)}
            assert {r["group_id"] for r in rows if r["principal_id"] == "member-0"} == {"first", "second", None}
            assert sum(r["requests"] for r in rows if r["group_id"]) == 2
            for account in {r["principal_id"] for r in rows}:
                assert sum(r["requests"] for r in rows if r["principal_id"] == account) == size // 5
            assert sum(r["requests"] for r in rows) == size
            token_samples = sum(r["token_samples"] for r in rows)
            assert token_samples == sum(bool(r["delivery"]["token_usage"]) for r in records
                                        if r["decision"]["result"] == "ALLOWED")
            assert sum(r["prompt_tokens"] for r in rows) == 3 * token_samples
            assert sum(r["completion_tokens"] for r in rows) == 2 * token_samples
            assert "browser-exporter" not in full.text and "audit-private" not in full.text
            assert "request_id" not in full.text and "previous-account" not in full.text
            short = client.get(ACTIVITY, params={"minutes": "30"}).json()
            cutoff = datetime.fromisoformat(short["start_at"])
            assert sum(r["requests"] for r in short["buckets"]) == sum(
                datetime.fromisoformat(r["recorded_at"]) >= cutoff for r in records)
            print(f"{size} exact requests, 5 accounts, {token_samples} reported usage samples, 30/60 minute bounds verified")
    finally:
        gateway.stop()


def test_completed_engine_response_feeds_activity_and_missing_usage_stays_missing(tmp_path):
    cfg = MVPConfig(data_dir=str(tmp_path / "gateway"), gateway_port=0, engine_port=0,
                    policy_path=str(POLICY), auth_config_path=str(gateway_auth(tmp_path)))
    backend = MockEngine(port=0).start()
    gateway = GatewayApp(cfg, load_policy(POLICY), backend.address).start()
    try:
        url = f"http://127.0.0.1:{gateway.address[1]}"
        with httpx.Client(base_url=url, trust_env=False) as client:
            completion = client.post("/v1/completions", headers=headers("member-a"),
                                     json={"model": "test-model", "prompt": "local fixture", "max_tokens": 8})
            chat = client.post("/v1/chat/completions", headers=headers("member-a"), json={
                "model": "test-model", "messages": [{"role": "user", "content": "local fixture"}], "max_tokens": 8,
            })
            assert completion.status_code == chat.status_code == 200, (completion.text[:300], chat.text[:300])
            usage = completion.json()["usage"]
            response = client.get("/api/usage/evidence?minutes=30", headers=headers("exporter"))
            buckets = response.json()["buckets"]
            assert {row["principal_id"] for row in buckets} == {"member-a"}
            assert {row["group_id"] for row in buckets} == {"local-team"}
            assert sum(row["requests"] for row in buckets) == 2
            assert sum(row["token_samples"] for row in buckets) == 1
            assert sum(row["prompt_tokens"] for row in buckets) == usage["prompt_tokens"]
            assert sum(row["completion_tokens"] for row in buckets) == usage["completion_tokens"]
            ordinary = client.get("/api/requests?dashboard=1", headers=headers("viewer"))
            assert "local-team" not in ordinary.text
            assert "member-a" not in ordinary.text and "token_usage" not in ordinary.text
    finally:
        gateway.stop()
        backend.stop()


def test_request_group_is_authenticated_historical_and_exporter_only():
    from byul_platform.sources.runtime_details import request_detail_doc
    from byul_platform.viewer_projection import viewer_request_detail

    auth = {"state": "authenticated", "principal_id": "member-a", "group_id": "historical-team"}
    record = {"request_id": "a" * 32, "phase": "final", "auth": auth}
    raw = {"request_id": record["request_id"], "gateway_records": [record]}
    detail = request_detail_doc(raw)
    assert detail["auth"]["group_id"] == "historical-team"
    assert "group_id" not in viewer_request_detail(detail)["auth"]
    for override in ({"group_id": None}, {"group_id": "bad id"}, {"state": "invalid"}, {"principal_id": None}):
        record["auth"] = {**auth, **override}
        assert request_detail_doc(raw)["auth"]["group_id"] is None
    record.update(auth=auth, request_id="b" * 32)
    assert request_detail_doc(raw)["auth"]["group_id"] is None

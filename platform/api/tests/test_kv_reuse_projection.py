import pytest

from byul_platform.sources.runtime import request_detail_doc
from byul_platform.viewer_projection import viewer_request_detail


COUNTS = {"same_principal_blocks": 0, "cross_principal_blocks": 14, "source_unknown_blocks": 1}
RID = "d" * 32


def document(**kwargs):
    return request_detail_doc({**{"backend_kind": "vllm", "request_id": RID,
                               "gateway_records": [{"request_id": RID, "backend_kind": "vllm", "phase": "final",
                                                    "auth": {"state": "authenticated", "principal_id": "recorded-account"}}],
                               "kv_prefix_reuse": COUNTS}, **kwargs})


def test_kv_detail_exporter_only():
    detail = document()
    assert detail["request"]["kv_prefix_reuse"] == COUNTS
    assert detail["auth"]["principal_id"] == "recorded-account"
    viewer = viewer_request_detail(detail)
    assert "kv_prefix_reuse" not in viewer["request"]
    assert viewer["auth"]["principal_id"] is None


@pytest.mark.parametrize("override", [
    {"kv_prefix_reuse": None}, {"kv_prefix_reuse": {**COUNTS, "same_principal_blocks": False}},
    {"kv_prefix_reuse": {**COUNTS, "cross_principal_blocks": -1}},
    {"kv_prefix_reuse": {**COUNTS, "source_request_id": RID}},
    {"backend_kind": "sglang"}, {"request_id": "e" * 32}, {"detail_level": "summary"},
])
def test_unverified_counts_are_absent(override):
    assert "kv_prefix_reuse" not in document(**override)["request"]


def test_counts_and_identity_require_the_same_authenticated_final_request():
    for phase, rid, state in (("started", RID, "authenticated"), ("final", "f" * 32, "authenticated"),
                              ("final", RID, "unavailable")):
        detail = document(gateway_records=[{"request_id": rid, "backend_kind": "vllm", "phase": phase,
                                            "auth": {"state": state, "principal_id": "unverified-account"}}])
        assert "kv_prefix_reuse" not in detail["request"]
        if phase != "final" or rid != RID:
            assert detail["auth"]["principal_id"] is None


def test_real_gateway_platform_link_shows_only_same_request_auth_and_kv_counts(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone

    from fastapi.testclient import TestClient
    from byul_platform.config import Settings
    from byul_platform.main import create_app
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.gateway.app import GatewayApp
    from serving_runtime.policy.policy import load_policy
    from test_auth import login
    from test_runtime_account_activity import POLICY, gateway_auth, key

    audit = tmp_path / "engine-audit"
    audit.mkdir(mode=0o700)
    cfg = MVPConfig(data_dir=str(tmp_path / "gateway"), gateway_port=0, engine_port=0,
                    policy_path=str(POLICY), auth_config_path=str(gateway_auth(tmp_path)),
                    engine_audit_dir=str(audit))
    gateway = GatewayApp(cfg, load_policy(POLICY), ("127.0.0.1", 1))
    now = datetime.now(timezone.utc) - timedelta(minutes=1)
    common = {"backend_kind": "vllm", "observation_session_id": gateway.observation_session_id,
              "environment": "local", "run_id": "scene-08", "data_origin": "synthetic"}
    delivery = {"attempted": True, "response": "completed", "backend_pod": {
        "source": "direct_pod", "pod_name": "fixture-engine", "pod_uid": "fixture-pod",
        "node": "fixture-node", "namespace": "serving",
    }}
    for rid, principal in (("a" * 32, "member-a"), ("b" * 32, "member-b"), (RID, "member-a")):
        gateway._records.store.append({**common, "request_id": rid, "phase": "started",
                                       "recorded_at": now.isoformat()})
        gateway._records.store.append({**common, "request_id": rid, "phase": "final",
            "recorded_at": (now + timedelta(seconds=2)).isoformat(), "delivery": delivery,
            "request": {"cache_isolation": {"applied": False}},
            "decision": {"result": "ALLOWED"}, "auth": {"state": "authenticated", "principal_id": principal,
                                                       "group_id": "alpha" if principal == "member-a" else "beta"}})
    (audit / "events.jsonl").write_text(json.dumps({
        "schema_version": "engine-audit-kv/1.0", "record_kind": "kv_prefix_reuse", "request_id": RID,
        "pod_uid": "fixture-pod", "wall": (now + timedelta(seconds=1)).isoformat(),
        "hits": [{"block_hmac": f"{i:064x}", "source_request_id": source}
                 for i, source in enumerate(("a" * 32, "b" * 32, "c" * 32))],
    }) + "\n")
    gateway.start()
    try:
        base = f"http://127.0.0.1:{gateway.address[1]}"
        app = create_app(Settings(runtime_base_url=base, runtime_departments={"alpha": "영업부", "beta": "심사부"}, runtime_viewer_token=key("viewer"),
                                  runtime_evidence_export_token=key("exporter"), login_enabled=True,
                                  accounts_file=tmp_path / "accounts.json", platform_data_dir=tmp_path / "platform"))
        with TestClient(app) as client:
            accounts = app.state.auth.accounts
            path = f"/api/runtime/requests/{RID}"
            login(client, "browser-viewer", accounts.create("browser-viewer", "viewer"))
            assert client.get("/api/runtime/kv-reuse").status_code == 403
            public = client.get("/api/runtime/requests?identities=true")
            assert public.status_code == 200 and "member-a" not in public.text
            viewer = client.get(path)
            assert viewer.status_code == 200 and viewer.json()["detail"]["auth"]["principal_id"] is None
            assert "kv_prefix_reuse" not in viewer.text and client.get(path + "/evidence").status_code == 403
            login(client, "browser-exporter", accounts.create("browser-exporter", "evidence_exporter"))
            assert "member-a" not in client.get("/api/runtime/requests").text
            private = client.get("/api/runtime/requests?identities=true")
            assert private.status_code == 200, private.text
            assert private.headers["cache-control"] == "no-store"
            identity = next(r for r in private.json()["items"] if r["request_id"] == RID)
            assert identity["principal_id"] == "member-a" and identity["department"] == "영업부"
            window = client.get("/api/runtime/kv-reuse?minutes=30")
            assert window.status_code == 200, window.text
            assert window.headers["cache-control"] == "no-store"
            data = window.json()
            assert data["incomplete"] and not data["truncated"]
            obs = next(item for item in data["items"] if item["request_id"] == RID)
            assert obs["department"] == "영업부" and obs["principal_id"] == "member-a"
            assert obs["producers"] == [{"department": "심사부", "blocks": 1}]
            assert obs["source_unknown_blocks"] == 1 and obs["cache_isolation_applied"] is False
            assert not any(secret in window.text for secret in ("block_hmac","group_id","source_request_id"))
            exported = client.get(path)
            detail = exported.json()["detail"]
            assert exported.status_code == 200 and detail["request_id"] == RID
            assert detail["auth"]["principal_id"] == "member-a"
            assert detail["request"]["kv_prefix_reuse"] == {
                "same_principal_blocks": 1, "cross_principal_blocks": 1, "source_unknown_blocks": 1,
            }
            assert "block_hmac" not in exported.text and "browser-exporter" not in exported.text
            print("same request final principal and KV self/other/unknown 1/1/1, viewer redaction and export 403 verified")
    finally:
        gateway.stop()

def test_kv_reason_is_allowlisted_and_hidden_from_viewers():
    detail = document(kv_prefix_reuse=None, kv_prefix_reuse_reason="audit_window_incomplete")
    assert detail["request"]["kv_prefix_reuse_reason"] == "audit_window_incomplete"
    assert "kv_prefix_reuse" not in detail["request"]
    assert "kv_prefix_reuse_reason" not in viewer_request_detail(detail)["request"]
    assert "kv_prefix_reuse_reason" not in document(kv_prefix_reuse_reason="/secret/path")["request"]
    assert "kv_prefix_reuse_reason" not in document(
        request_id="e"*32, kv_prefix_reuse_reason="audit_window_incomplete")["request"]

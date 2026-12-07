from dataclasses import replace
import json
from pathlib import Path
import sys

import pytest

from byul_platform.inputs import MVP_PACK
from byul_platform.routes import bundle_export, documents
from test_auth import audit, login, make
from test_bundle_export import _inputs


WRITE_ROUTES = {
    "/api/environments",
    "/api/policies",
    "/api/inputs/policy-preview",
    "/api/policies/{doc_id}/confirm",
    "/api/policies/{doc_id}/revisions/{revision}/bundle",
}


def test_every_policy_write_route_declares_a_role_dependency():
    routes = {
        route.path: route
        for router in (documents.router, bundle_export.router)
        for route in router.routes
        if "POST" in route.methods and route.path in WRITE_ROUTES
    }
    assert routes.keys() == WRITE_ROUTES
    unguarded = {
        path for path, route in routes.items()
        if not any(dependency.call.__name__ == "require_policy_writer" for dependency in route.dependant.dependencies)
    }
    assert not unguarded


def test_policy_write_schema_omits_server_owned_identity(tmp_path):
    with make(tmp_path) as client:
        schemas = client.app.openapi()["components"]["schemas"]
    assert "approved_by" not in schemas["PolicyConfirm"]["properties"]
    assert "requested_by_role" not in schemas["BundleExportRequest"]["properties"]


def session_headers(client, role):
    if role == "admin":
        user = login(client)
    else:
        name = f"test-{role}"
        password = client.app.state.auth.accounts.create(name, role)
        user = login(client, name, password)
    return {"X-CSRF-Token": user["csrf_token"]}, user["user"]["id"]


@pytest.mark.parametrize("role", ["admin", "approver", "viewer", "evidence_exporter", "runtime_operator"])
def test_policy_write_roles_and_session_audit(tmp_path, monkeypatch, role):
    may_write = role in {"admin", "approver"}
    with make(tmp_path) as client:
        state = client.app.state.byul
        monkeypatch.setattr(state, "settings", replace(state.settings, bundle_runtime_python=Path(sys.executable)))
        headers, user_id = session_headers(client, role)
        env, policy = _inputs()
        policy.update(status="DRAFT", approval=None)
        policy["verification"]["pack"] = dict(MVP_PACK)
        doc_id = policy["policy_id"]
        environment = client.post("/api/environments", headers=headers, json=env)
        if may_write:
            assert environment.status_code == 201, environment.text
            policy["environment_ref"]["sha256"] = environment.json()["saved"]["meta"]["sha256"]
        requests = [
            ("/api/policies", policy, 201),
            ("/api/inputs/policy-preview", {"document": policy}, 200),
            (f"/api/policies/{doc_id}/confirm", {"revision": 1, "allow_unverified_update": True}, 201),
            (f"/api/policies/{doc_id}/revisions/2/bundle",
             {"environment_id": env["environment_id"], "environment_revision": 1}, 200),
        ]
        responses = [environment]
        for path, body, ok_status in requests:
            response = client.post(path, headers=headers, json=body)
            assert response.status_code == (ok_status if may_write else 403), response.text
            responses.append(response)
        entries = audit(tmp_path)
        if may_write:
            approved = responses[3].json()["saved"]["document"]["approval"]
            assert approved["approved_by"] == user_id
            events = [row for row in entries if row["event"] == "policy_confirmed"]
            assert [(row["username"], row["role"], row["policy_id"], row["revision"]) for row in events] == [
                (user_id, role, doc_id, 2),
            ]
            [issued] = (state.policies.dir.parent / "bundle_exports").glob("*.json")
            assert json.loads(issued.read_text())["requested_by_role"] == role
        else:
            assert all(response.status_code == 403 and response.json()["detail"]["code"] == "ROLE_FORBIDDEN"
                       for response in responses)
            denied = [row for row in entries if row["event"] == "write_denied"]
            assert {row["route"] for row in denied} == WRITE_ROUTES
            assert len(denied) == len(WRITE_ROUTES)
            assert all(row["username"] == user_id and row["role"] == role
                       and row["ok"] is False and row["code"] == "ROLE_FORBIDDEN" for row in denied)
            assert not state.environments.list_latest()
            assert not state.policies.list_latest()


@pytest.mark.parametrize(("path", "body"), [
    ("/api/policies/example/confirm", {"revision": 1, "approved_by": "example-account"}),
    ("/api/policies/example/confirm", {"revision": 1, "approved_by_role": None}),
    ("/api/policies/example/revisions/1/bundle",
     {"environment_id": "example", "environment_revision": 1, "requested_by_role": "admin"}),
])
def test_session_identity_is_rejected_in_request_body(tmp_path, path, body):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, "approver")
        response = client.post(path, headers=headers, json=body)
        assert response.status_code == 400
        assert response.json()["detail"]["code"] == "SERVER_OWNED_IDENTITY"


@pytest.mark.parametrize("role", ["admin", "approver", "runtime_operator", "viewer", "evidence_exporter"])
def test_only_admin_can_enter_update_execution_routes(tmp_path, role):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, role)
        settings = client.get("/api/update/execution-settings").json()
        assert settings["can_execute"] == (role == "admin")
        body = {"environment": {"id": "missing", "revision": 1}, "policy": {"id": "missing", "revision": 1}}
        for path, data in [("/api/update/runs/prepare", body), ("/api/update/runs/missing/execute", None)]:
            response = client.post(path, headers=headers, json=data)
            if role == "admin":
                assert response.json()["detail"]["code"] != "ROLE_FORBIDDEN"
            else:
                assert response.status_code == 403
                assert response.json()["detail"]["code"] == "ROLE_FORBIDDEN"

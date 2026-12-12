from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import sys

import pytest

from byul_platform.contracts import canonical_sha256
from byul_platform.inputs import MVP_PACK
from byul_platform.routes import bundle_export, documents
from byul_platform.sources.update import report_content_sha256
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
            ("/api/policies", {key: value for key, value in policy.items() if key != "approval"}, 201),
            ("/api/inputs/policy-preview", {"document": policy}, 200),
            (f"/api/policies/{doc_id}/confirm", {"revision": 1, "allow_unverified_update": True}, 201),
            (f"/api/policies/{doc_id}/revisions/2/bundle",
             {"environment_id": env["environment_id"], "environment_revision": 1}, 200),
        ]
        responses = [environment]
        approver_role = ("approver" if role == "admin" else "admin") if may_write else role
        approver_id = user_id
        for path, body, ok_status in requests:
            if may_write and path.endswith("/confirm"):
                headers, approver_id = session_headers(client, approver_role)
            response = client.post(path, headers=headers, json=body)
            assert response.status_code == (ok_status if may_write else 403), response.text
            responses.append(response)
        entries = audit(tmp_path)
        if may_write:
            approved = responses[3].json()["saved"]["document"]["approval"]
            assert approved["approved_by"] == approver_id
            events = [row for row in entries if row["event"] == "policy_confirmed"]
            assert [(row["username"], row["role"], row["policy_id"], row["revision"]) for row in events] == [
                (approver_id, approver_role, doc_id, 2),
            ]
            [issued] = (state.policies.dir.parent / "bundle_exports").glob("*.json")
            assert json.loads(issued.read_text())["requested_by_role"] == approver_role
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


@pytest.mark.parametrize("role", ["admin", "approver"])
def test_policy_draft_stores_server_owned_author(tmp_path, role):
    with make(tmp_path) as client:
        headers, actor = session_headers(client, role)
        env, policy = _inputs()
        persisted = client.post("/api/environments", headers=headers, json=env).json()["saved"]
        policy.update(status="DRAFT")
        policy.pop("approval")
        policy["verification"]["pack"] = dict(MVP_PACK)
        policy["environment_ref"]["sha256"] = persisted["meta"]["sha256"]
        draft = client.post("/api/policies", headers=headers, json=policy)
        assert draft.status_code == 201
        stored = client.app.state.byul.policies.get(policy["policy_id"], 1)
        assert getattr(stored, "author_id", None) == actor
        assert "author_id" not in draft.json()["saved"]["meta"]
        denied = client.post(f"/api/policies/{policy['policy_id']}/confirm", headers=headers,
                             json={"revision": 1, "allow_unverified_update": True})
        assert denied.status_code == 403
        assert denied.json()["code"] == "SELF_APPROVAL_FORBIDDEN"
        assert len(client.app.state.byul.policies.revisions(policy["policy_id"])) == 1


def test_policy_draft_openapi_does_not_accept_approval(tmp_path):
    with make(tmp_path) as client:
        schema = client.app.openapi()
    route = schema["paths"]["/api/policies"]["post"]
    reference = route["requestBody"]["content"]["application/json"]["schema"]["$ref"]
    draft = schema["components"]["schemas"][reference.rsplit("/", 1)[-1]]
    assert "approval" not in draft["properties"]
    assert "400" in route["responses"]


def test_policy_draft_rejects_approval_and_confirm_records_session(tmp_path):
    with make(tmp_path) as client:
        headers, actor = session_headers(client, "approver")
        env, policy = _inputs()
        persisted = client.post("/api/environments", headers=headers, json=env).json()["saved"]
        policy.update(status="DRAFT")
        policy["verification"]["pack"] = dict(MVP_PACK)
        policy["environment_ref"]["sha256"] = persisted["meta"]["sha256"]
        for approval in (None, {"approved_by": "test-account"}):
            response = client.post("/api/policies", headers=headers, json={**policy, "approval": approval})
            assert response.status_code == 400 and response.json()["detail"]["code"] == "SERVER_OWNED_IDENTITY"
        assert not client.app.state.byul.policies.list_latest()
        policy.pop("approval")
        draft = client.post("/api/policies", headers=headers, json=policy)
        assert draft.status_code == 201
        assert draft.json()["saved"]["document"]["approval"] is None
        headers, actor = session_headers(client, "admin")
        confirmed = client.post(f"/api/policies/{policy['policy_id']}/confirm", headers=headers,
                                json={"revision": 1, "allow_unverified_update": True})
        assert confirmed.status_code == 201
        assert confirmed.json()["saved"]["document"]["approval"]["approved_by"] == actor


@pytest.fixture
def sealed_update_report(tmp_path):
    reports = tmp_path / "reports"
    objects = reports / "objects"
    objects.mkdir(parents=True)

    def write(engine, tamper=None):
        fixture = Path(__file__).parent / "fixtures/update/synthetic-update-mode.rpt.json"
        report = json.loads(fixture.read_text())
        report["by_check"] = [row for row in report["by_check"] if row["check_id"] == "SUP-01"]

        with closing(sqlite3.connect(objects / "store.sqlite")) as conn, conn:
            conn.execute("CREATE TABLE objects (id, revision, kind, content_sha256, body)")

            def save(kind, oid, **fields):
                body = {"kind": kind, "id": oid, "revision": 1, **fields}
                digest = canonical_sha256(body)
                if tamper == kind:
                    body["post_seal_change"] = True
                conn.execute("INSERT INTO objects VALUES (?, ?, ?, ?, ?)",
                             (oid, 1, kind, digest, json.dumps({**body, "content_sha256": digest})))
                return {"kind": kind, "id": oid, "revision": 1, "sha256": digest}

            baseline = save("ENV", "ENV-01M598RQGR67RF44J5BHFCKQ2D")
            candidate = save("ENV", "ENV-01M598RQGR67RF44J5BHFCKQ2E", engine=engine)
            plan = save("PLAN", "PLAN-01M598RQGT4DRY9XCVDYRZBRPW",
                        inputs={"environments": [baseline, candidate]})
        refs = [baseline, candidate, plan]
        for key in ("refs", "inputs_manifest"):
            report[key] = refs + [ref for ref in report[key] if ref["kind"] not in {"ENV", "PLAN"}]
        report["content_sha256"] = report_content_sha256(report)
        (reports / "report.json").write_text(json.dumps(report))
        return {"kind": "RPT", "id": report["id"], "revision": report["revision"],
                "sha256": report["content_sha256"]}

    return reports, write


@pytest.mark.parametrize(("report_case", "allow_unverified", "status", "code"), [
    ("qualified", False, 409, "UPDATE_VERIFICATION_FAIL"),
    ("qualified", True, 409, "UPDATE_VERIFICATION_FAIL"),
    ("bare", False, 409, "UPDATE_VERIFICATION_FAIL"),
    ("other_digest", False, 409, "STATUS_NOT_ALLOWED"),
    ("other_engine", False, 409, "STATUS_NOT_ALLOWED"),
    ("other_version", False, 409, "STATUS_NOT_ALLOWED"),
    ("missing_digest", False, 409, "STATUS_NOT_ALLOWED"),
    ("invalid_digest", False, 409, "STATUS_NOT_ALLOWED"),
    ("invalid_repository", False, 409, "STATUS_NOT_ALLOWED"),
    ("tampered_plan", False, 409, "STATUS_NOT_ALLOWED"),
    ("tampered_env", False, 409, "STATUS_NOT_ALLOWED"),
    ("no_report", False, 409, "STATUS_NOT_ALLOWED"),
    ("no_report", True, 201, None),
])
def test_confirmation_matches_sealed_update_candidate_and_audits_failure(
    tmp_path, sealed_update_report, report_case, allow_unverified, status, code,
):
    reports, write_report = sealed_update_report
    with make(tmp_path, update_reports_dir=reports) as client:
        headers, _ = session_headers(client, "approver")
        env, policy = _inputs()
        target = env["target"]["engine"]
        image = target["image_digest"]
        report_engine = {"name": target["runtime_kind"], "version": target["version"],
                         "image_digest": f"registry.example:5000/serving/engine@{image}"}
        changes = {
            "bare": {"image_digest": image},
            "other_digest": {"image_digest": "sha256:" + "f" * 64},
            "other_engine": {"name": "sglang"},
            "other_version": {"version": "0.0.0"},
            "missing_digest": {"image_digest": None},
            "invalid_digest": {"image_digest": image + "\n"},
            "invalid_repository": {"image_digest": f"invalid prefix@{image}"},
        }
        report_engine.update(changes.get(report_case, {}))
        if report_case != "no_report":
            tampered_kind = {"tampered_plan": "PLAN", "tampered_env": "ENV"}.get(report_case)
            report_ref = write_report(report_engine, tamper=tampered_kind)
            results = client.get("/api/update/results").json()
            assert not results["invalid"]
            assert [item["report_ref"] for item in results["items"]] == [report_ref]

        persisted = client.post("/api/environments", headers=headers, json=env).json()["saved"]
        policy.update(status="DRAFT")
        policy.pop("approval")
        policy["verification"]["pack"] = dict(MVP_PACK)
        policy["environment_ref"]["sha256"] = persisted["meta"]["sha256"]
        assert client.post("/api/policies", headers=headers, json=policy).status_code == 201
        headers, actor = session_headers(client, "admin")
        response = client.post(f"/api/policies/{policy['policy_id']}/confirm", headers=headers,
                               json={"revision": 1, "allow_unverified_update": allow_unverified})
        assert response.status_code == status, response.text
        revisions = client.app.state.byul.policies.revisions(policy["policy_id"])
        denied = [row for row in audit(tmp_path) if row["event"] == "policy_confirmation_denied"]
        if status == 201:
            assert len(revisions) == 2
            assert response.json()["saved"]["document"]["update_verification"]["state"] == "unverified_allowed"
            assert not denied
        else:
            assert len(revisions) == 1
            assert response.json()["code"] == code
            if code == "UPDATE_VERIFICATION_FAIL":
                [entry] = denied
                assert entry["username"] == actor
                assert entry["report_ref"] == report_ref
                assert entry["failed_checks"] == ["SUP-01"]
            else:
                assert not denied


def test_environment_save_replaces_server_generated_metadata(tmp_path):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, "approver")
        env, _ = _inputs()
        env.update(revision=100, created_at="2000-01-01T00:00:00Z")
        response = client.post("/api/environments", headers=headers, json=env)
        assert response.status_code == 201
        saved = response.json()["saved"]["document"]
        assert saved["revision"] == 1 and saved["created_at"] != env["created_at"]
        assert client.post("/api/environments", headers=headers, json={**env, "approval": None}).status_code == 422


def test_confirm_translates_unavailable_verification_source(tmp_path, store_client, monkeypatch):
    from byul_platform.sources.update import ExampleUpdateSource

    state = store_client.app.state.byul
    monkeypatch.setattr(state.update, "base", ExampleUpdateSource(tmp_path / "missing-examples"))
    environment, policy = _inputs()
    saved = store_client.post("/api/environments", json=environment).json()["saved"]
    policy.update(status="DRAFT")
    policy.pop("approval")
    policy["verification"]["pack"] = dict(MVP_PACK)
    policy["environment_ref"]["sha256"] = saved["meta"]["sha256"]
    assert store_client.post("/api/policies", json=policy).status_code == 201

    for allow_unverified in (False, True):
        response = store_client.post(f"/api/policies/{policy['policy_id']}/confirm",
                                     json={"revision": 1, "allow_unverified_update": allow_unverified})
        assert response.status_code == 503
        assert response.json()["code"] == "VERIFICATION_SOURCE_UNAVAILABLE"
        assert "missing-examples" not in response.text
    assert len(state.policies.revisions(policy["policy_id"])) == 1

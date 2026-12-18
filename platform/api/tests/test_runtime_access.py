import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from byul_platform.config import Settings
from byul_platform.main import create_app
from byul_platform.sources.runtime import RuntimeUnavailable
from test_auth import make
from test_policy_write_roles import session_headers

URL = "/api/runtime/access"
KEY = "example-123456789012345"
READER = {"principal_id": "monitor", "roles": ["reader"], "token_sha256": "a" * 64}


@pytest.fixture
def auth_file(tmp_path):
    path = tmp_path / "gateway.json"
    path.write_text(json.dumps({"schema_version": "runtime-auth/1.0", "principals": [READER],
                                "route_roles": {"GET /api/*": ["reader"],
                                                "POST /v1/chat/completions": ["inference"]}}))
    path.chmod(0o600)
    return path


def snapshot(client):
    response = client.get(URL)
    assert response.status_code == 200, response.text
    assert "token_sha256" not in response.text and KEY not in response.text
    return response.json()


def update(before):
    return dict(revision=before["revision"], groups=before["groups"], users=[
        {k: v for k, v in u.items() if k not in {"effective", "revoked"}} for u in before["users"]
    ])


def test_shared_limit_cannot_be_overridden_by_individual_users(auth_file, tmp_path):
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        body = update(snapshot(client))
        limit = dict(requests_per_minute=30, burst=2, max_concurrent=1)
        body["groups"] = [dict(group_id="team", roles=["inference"], shared_rate_limit=limit)]
        body["users"] = [dict(group_id="team", principal_id="u1", token=KEY),
                         dict(group_id="team", principal_id="u2", token=KEY + "2",
                              rate_limit=dict(requests_per_minute=500, burst=50))]
        result = client.put(URL, headers=headers, json=body)
        assert result.status_code == 200, result.text
        state = snapshot(client)
        assert state["groups"][0]["shared_rate_limit"]["burst"] == 2
        assert state["users"][0]["effective"]["rate_limit"] is None
        rows = json.loads(auth_file.read_bytes())["principals"]
        assert rows[0] == READER
        assert all(row["group_id"] == "team" and row["shared_rate_limit"] == limit for row in rows[1:])
        body = update(state)
        body["users"][0]["shared_rate_limit"] = limit
        assert client.put(URL, headers=headers, json=body).status_code == 422


def test_reload_inheritance_revocation_and_status(auth_file, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "runtime/src"))
    from serving_runtime.gateway.auth import AuthConfigReader

    reader = AuthConfigReader(auth_file, require_read_role=True)
    with make(tmp_path, runtime_auth_file=auth_file, runtime_base_url="http://localhost") as client:
        headers, _ = session_headers(client, "admin")
        runtime = client.app.state.byul.runtime.client

        def status(path):
            assert path == "/api/status"
            return {"auth": reader.current().status()}

        monkeypatch.setattr(runtime, "get", status)

        def save(body, expected=200):
            response = client.put(URL, headers=headers, json=body)
            assert response.status_code == expected, response.text
            assert KEY not in response.text
            return response.json()

        before = snapshot(client)
        assert before["status"] == "pending" and before["users"] == []
        body = update(before)
        body["groups"] = [
            dict(group_id="sales", roles=["inference"], allowed_models=["m"], allowed_tools=["query"],
                 rate_limit=dict(requests_per_minute=20, burst=2, tokens_per_minute=60, max_concurrent=3)),
            dict(group_id="other", roles=["inference"], allowed_tools=[], max_output_tokens=12),
        ]
        body["users"] = [dict(group_id="sales", principal_id="u", token=KEY)]
        after = save(body)
        assert after["status"] == "applied" and after["checked_at"]
        assert after["users"][0]["effective"]["rate_limit"]["token_burst"] == 60
        assert after["users"][0]["rate_limit"] is None
        assert json.loads(auth_file.read_text())["principals"][0] == READER
        assert reader.current().authenticate("Bearer " + KEY).principal.allowed_tools == ("query",)
        save(body, 409)
        body = update(snapshot(client))
        body["users"][0]["group_id"] = "other"
        body["users"][0]["allowed_tools"] = ["query"]
        save(body, 422)
        body["users"][0]["allowed_tools"] = None
        after = save(body)
        principal = reader.current().authenticate("Bearer " + KEY).principal
        assert principal.allowed_tools == () and principal.max_output_tokens == 12 and principal.rate_limit is None
        body = update(after)
        body["users"][0]["disabled"] = True
        after = save(body)
        assert reader.current().authenticate("Bearer " + KEY).principal is None
        body = update(after)
        body["users"][0]["revoke"] = True
        after = save(body)
        assert after["users"][0]["revoked"]
        assert hashlib.sha256(KEY.encode()).hexdigest() not in auth_file.read_text()
        body = update(after)
        body["users"][0].update(disabled=False, token=KEY)
        save(body, 422)
        body["users"][0]["token"] = KEY + "new"
        after = save(body)
        assert reader.current().authenticate("Bearer " + KEY + "new").principal
        assert reader.current().authenticate("Bearer " + KEY).principal is None
        monkeypatch.setattr(runtime, "get", lambda path: {"auth": {"state": "ok", "auth_ref": "old"}})
        assert snapshot(client)["status"] == "pending"

        def unavailable(path):
            raise RuntimeUnavailable()

        monkeypatch.setattr(runtime, "get", unavailable)
        deleted = save(dict(revision=after["revision"], groups=[], users=[]))
        assert deleted["status"] == "failed" and deleted["users"] == []
        assert reader.current().authenticate("Bearer " + KEY + "new").principal is None
        assert all(KEY.encode() not in f.read_bytes() for f in tmp_path.rglob("*") if f.is_file())


def test_invalid_inputs_redaction_and_tampering(tmp_path, auth_file):
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        before = snapshot(client)
        raw = auth_file.read_bytes()
        for fields in [dict(roles=["reader"]), dict(principal_id="monitor"), dict(group_id="missing"),
                       dict(roles=[]), dict(rate_limit={"burst": 0}), dict(token_sha256="d" * 64)]:
            body = update(before)
            body["users"] = [dict(principal_id="x", roles=["inference"], token=KEY) | fields]
            result = client.put(URL, json=body, headers=headers)
            assert result.status_code == 422 and KEY not in result.text
            assert raw == auth_file.read_bytes()
        assert client.put(URL, json=update(before), headers=headers).status_code == 200
        auth_file.write_bytes(auth_file.read_bytes() + b" ")
        assert client.get(URL).status_code == 503


@pytest.mark.parametrize("role", ["approver", "viewer", "runtime_operator", "evidence_exporter"])
def test_access_admin_only(tmp_path, role):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, role)
        assert client.get(URL).status_code == 403
        assert client.put(URL, json={}, headers=headers).status_code == 403


def test_no_implicit_access(tmp_path):
    with TestClient(create_app(Settings(login_enabled=False, platform_data_dir=tmp_path))) as client:
        assert client.get(URL).status_code == 403
    with make(tmp_path) as client:
        assert client.get(URL).status_code == 401
        headers, _ = session_headers(client, "admin")
        current = snapshot(client)
        assert current["status"] == "not_configured"
        assert client.put(URL, json=update(current)).status_code == 403
        assert client.put(URL, json=update(current), headers=headers).status_code == 409


def test_racing_updates_preserve_limits_and_reject_stale_writer(tmp_path, auth_file):
    from concurrent.futures import ThreadPoolExecutor

    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        body = update(snapshot(client))
        body["groups"] = [dict(group_id="team", roles=["inference"],
                               rate_limit=dict(requests_per_minute=10, burst=3, max_concurrent=1))]
        body["users"] = [dict(group_id="team", principal_id="member", token=KEY,
                              rate_limit=dict(requests_per_minute=20, burst=5))]

        def write(_):
            return client.put(URL, json=body, headers=headers).status_code

        with ThreadPoolExecutor(max_workers=2) as workers:
            assert sorted(workers.map(write, range(2))) == [200, 409]
        result = snapshot(client)
        member = result["users"][0]
        assert member["effective"]["rate_limit"]["max_concurrent"] == 1
        assert member["effective"]["rate_limit"]["burst"] == 5
        body = update(result)
        body["users"][0]["rate_limit"] = None
        body["groups"][0]["rate_limit"]["burst"] = 7
        response = client.put(URL, json=body, headers=headers)
        assert response.json()["users"][0]["effective"]["rate_limit"]["burst"] == 7


def test_audit_failure_does_not_publish(tmp_path, auth_file, monkeypatch):
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        before = snapshot(client)
        raw = auth_file.read_bytes()

        def fail(*args, **kwargs):
            raise OSError()

        monkeypatch.setattr(client.app.state.auth, "audit", fail)
        assert client.put(URL, json=update(before), headers=headers).status_code == 503
        assert raw == auth_file.read_bytes()
        assert snapshot(client) == before


def test_preview_compares_inherited_grants_without_publishing(tmp_path, auth_file):
    preview = URL + "/preview"
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        body = update(snapshot(client))
        body["groups"] = [dict(group_id="team", roles=["inference"], max_output_tokens=9)]
        body["users"] = [dict(principal_id="inherit", token=KEY, group_id="team"),
                         dict(principal_id="fixed", token=KEY+"2", group_id="team", max_output_tokens=3)]
        initial = client.put(URL, headers=headers, json=body)
        before = auth_file.read_bytes()
        sidecars = set(tmp_path.rglob("*"))
        assert client.post(preview, headers=headers, json=body).status_code == 409
        body = update(initial.json())
        body["groups"][0]["max_output_tokens"] = 7
        body["users"].append(dict(principal_id="new", token=KEY+"3", group_id="team"))
        result = client.post(preview, headers=headers, json=body)
        assert result.json() == dict(revision=body["revision"], added=["new"], changed=["inherit"],
                                     removed=[], unchanged=1)
        assert KEY not in result.text and "token_sha256" not in result.text
        body["users"][-1]["token"] = KEY
        assert client.post(preview, headers=headers, json=body).status_code == 422
        assert auth_file.read_bytes() == before and set(tmp_path.rglob("*")) == sidecars
        assert client.post(preview, json=body).status_code == 403


def test_preview_uses_gateway_defaults_for_unmanaged_file(auth_file, tmp_path):
    document = json.loads(auth_file.read_bytes())
    document["principals"].extend(
        dict(principal_id=name, token_sha256=hashlib.sha256(name.encode()).hexdigest(),
             roles=["inference"], rate_limit=dict(burst=2, requests_per_minute=10, tokens_per_minute=30))
        for name in ["alice", "bob"]
    )
    auth_file.write_text(json.dumps(document))
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        body = update(snapshot(client))
        body["users"][0]["max_output_tokens"] = 7
        result = client.post(URL + "/preview", headers=headers, json=body).json()
        assert result["changed"] == ["alice"]
        assert result["unchanged"] == 1


@pytest.mark.parametrize("shared", [False, True])
def test_import_explicit_gateway_group_keeps_individual_roles_and_budget(auth_file, tmp_path, shared):
    document = json.loads(auth_file.read_text())
    budget = dict(requests_per_minute=3, burst=1, tokens_per_minute=30)
    for i, role in enumerate(("inference", "research")):
        member = dict(principal_id=f"u{i}", roles=[role], group_id="existing",
                      token_sha256=hashlib.sha256(f"local-only-key-{i}".encode()).hexdigest())
        if shared:
            member["shared_rate_limit"] = budget
        document["principals"].append(member)
    auth_file.write_text(json.dumps(document))
    with make(tmp_path, runtime_auth_file=auth_file) as client:
        headers, _ = session_headers(client, "admin")
        initial = snapshot(client)
        assert initial["groups"][0]["group_id"] == "existing"
        assert initial["groups"][0]["roles"] == []
        body = update(initial)
        body["users"][0]["max_output_tokens"] = 12
        assert client.post(URL + "/preview", headers=headers, json=body).json()["changed"] == ["u0"]
        saved = client.put(URL, headers=headers, json=body)
        assert saved.status_code == 200, saved.text
        current = snapshot(client)
        assert current["groups"] == initial["groups"]
        assert current["users"][0]["effective"]["max_output_tokens"] == 12
        for old, new in zip(document["principals"], json.loads(auth_file.read_text())["principals"], strict=True):
            for field in ("token_sha256", "group_id", "roles", "shared_rate_limit"):
                assert new.get(field) == old.get(field)
        body = update(current)
        body["users"][0]["roles"] = None
        assert client.put(URL, headers=headers, json=body).status_code == 422
        body = update(current)
        body["groups"].append({"group_id": "new", "roles": []})
        assert client.put(URL, headers=headers, json=body).status_code == 422


def test_department_metadata_survives_reload_without_grant_changes(auth_file, tmp_path):
    from byul_platform.routes.runtime_access import department_names
    from fastapi import HTTPException

    options = dict(runtime_auth_file=auth_file, runtime_departments={"sales": "기본 부서"})
    with make(tmp_path, **options) as client:
        headers, _ = session_headers(client, "admin")
        body = update(snapshot(client))
        body["groups"] = [dict(group_id="sales", roles=["inference"], department="영업부")]
        body["users"] = [dict(group_id="sales", principal_id="u", token=KEY)]
        for name in ("", " ", "부서 미확인", "영업\n부", "x"*81):
            bad = body | {"groups": [body["groups"][0] | {"department": name}]}
            assert client.put(URL, headers=headers, json=bad).status_code == 422
        assert client.put(URL, headers=headers, json=body).status_code == 200
        doc = json.loads(auth_file.read_bytes())
        assert "department" not in str(doc)
        assert doc["principals"][1]["roles"] == ["inference"]

    with make(tmp_path, **options) as client:
        headers, _ = session_headers(client, "admin")
        settings = client.app.state.byul.settings
        assert department_names(settings) == {"sales": "영업부"}
        before = snapshot(client)
        assert before["groups"][0]["department"] == "영업부"
        assert before["department_defaults"] == options["runtime_departments"]
        edit = update(before)
        edit["groups"][0]["department"] = "국내영업부"
        assert client.post(URL + "/preview", headers=headers, json=edit).status_code == 200
        assert department_names(settings)["sales"] == "영업부"
        assert client.put(URL, headers=headers, json=edit).status_code == 200
        assert department_names(settings)["sales"] == "국내영업부"
        assert client.put(URL, headers=headers, json=edit).status_code == 409
        clear = update(snapshot(client))
        clear["groups"][0]["department"] = None
        assert client.put(URL, headers=headers, json=clear).status_code == 200
        assert department_names(settings)["sales"] == "기본 부서"
        final = json.loads(auth_file.read_bytes())
        assert doc["principals"] == final["principals"]
        (auth_file.parent / ".gateway.json.access" / final["auth_ref"]).write_text("{}")
        with pytest.raises(HTTPException) as error:
            department_names(settings)
        assert error.value.status_code == 503

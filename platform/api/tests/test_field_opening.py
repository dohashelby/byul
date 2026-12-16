"""Exercise Gateway 1.3 through authenticated policy approval and the real bundle builder."""

import io
import json
import os
from pathlib import Path
import sys
import tarfile

import pytest

from byul_platform.inputs import MVP_PACK
from test_auth import make
from test_bundle_export import RUNTIME, _inputs
from test_policy_write_roles import session_headers


def draft(client, version="runtime-mvp/1.3"):
    headers, _ = session_headers(client, "approver")
    env, policy = _inputs()
    env["deployment"]["gateway_schema_version"] = version
    saved = client.post("/api/environments", headers=headers, json=env)
    assert saved.status_code == 201, saved.text
    policy["environment_ref"]["sha256"] = saved.json()["saved"]["meta"]["sha256"]
    del policy["approval"]
    policy["status"] = "DRAFT"
    policy["verification"]["pack"] = dict(MVP_PACK)
    policy["runtime"]["gateway"].update(profile="default", field_opening={
        "tools": {"enabled": True, "allowed_tool_names": ["lookup"], "tool_roles": {"lookup": ["reader"]}},
        "structured_output": {"enabled": True, "mode": "registered", "registered_sha256": ["a" * 64]},
    })
    return headers, policy


@pytest.mark.parametrize("profile", ["default", "agent"])
def test_approved_field_opening(tmp_path, monkeypatch, profile):
    monkeypatch.syspath_prepend(str(RUNTIME / "src"))
    monkeypatch.setenv("PYTHONPATH", str(RUNTIME / "src") + os.pathsep + os.environ.get("PYTHONPATH", ""))
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.policy.policy import parse_policy_bytes

    with make(tmp_path, bundle_runtime_python=Path(sys.executable)) as client:
        headers, policy = draft(client)
        gateway = policy["runtime"]["gateway"]
        gateway["profile"] = profile
        if profile == "agent":
            gateway["field_opening"]["structured_output"] = {"enabled": False}
        saved = client.post("/api/policies", headers=headers, json=policy)
        assert saved.status_code == 201, saved.text
        path = "/api/policies/" + policy["policy_id"]
        body = {"revision": 1, "allow_unverified_update": True}
        assert client.post(path + "/confirm", headers=headers, json=body).status_code == 403
        headers, _ = session_headers(client, "admin")
        confirmed = client.post(path + "/confirm", headers=headers, json=body)
        assert confirmed.status_code == 201, confirmed.text
        response = client.post(path + "/revisions/2/bundle", headers=headers, json={
            "environment_id": "bundle-test-env", "environment_revision": 1, "bundle_id": "bundle-test",
        })
        assert response.status_code == 200, response.text
        with tarfile.open(fileobj=io.BytesIO(response.content)) as archive:
            raw = archive.extractfile("bundle-test/runtime-policy.json").read()
        assert json.loads(raw)["field_opening"] == gateway["field_opening"]
        parsed = parse_policy_bytes(raw, "runtime-policy.json")
        assert parsed.ok, parsed.error_message
        switches = parsed.policy.field_opening
        assert switches.tools.tool_roles == (("lookup", ("reader",)),)
        assert switches.structured_output.enabled == (profile == "default")

        request = json.dumps({
            "model": "test-model", "messages": [{"role": "user", "content": "lookup"}],
            "tools": [{"type": "function", "function": {"name": "lookup", "parameters": {
                "type": "object", "properties": {}, "additionalProperties": False,
            }}}],
            "tool_choice": {"type": "function", "function": {"name": "lookup"}},
        }).encode()
        for role, expected in (("reader", "ALLOWED"), ("sales", "DENIED")):
            decision = validate_request(request, "application/json", parsed, tool_call_parser_configured=True,
                                        principal_roles=frozenset({"inference", "tool_use", role}))
            assert decision.result == expected, decision.reason_code
            if role == "sales":
                assert decision.reason_code == "TOOL_ROLE_REQUIRED"


@pytest.mark.parametrize("case", [
    "1.1", "1.2", "missing", "agent", "multimodal", "zeroday-lab", "role", "size",
    "names", "hash", "limits", "overlap", "implicit", "unknown",
])
def test_invalid_field_opening(tmp_path, case):
    with make(tmp_path) as client:
        headers, policy = draft(client, "runtime-mvp/" + (case if case.startswith("1.") else "1.3"))
        gateway = policy["runtime"]["gateway"]
        opening = gateway["field_opening"]
        tools = opening["tools"]
        structured = opening["structured_output"]
        if case == "missing":
            policy["environment_ref"]["revision"] = 2
        elif case == "agent":
            gateway["profile"] = "agent"
            del gateway["field_opening"]
        elif case in ("multimodal", "zeroday-lab"):
            gateway["profile"] = case
        elif case == "role":
            tools["tool_roles"] = {"other": ["reader"]}
        elif case == "size":
            tools["max_total_definition_bytes"] = 1024
        elif case == "names":
            del tools["allowed_tool_names"]
        elif case == "hash":
            del structured["registered_sha256"]
        elif case == "limits":
            structured["mode"] = "limits"
        elif case == "overlap":
            gateway["extra_fields"] = {"tools": {}}
        elif case == "implicit":
            del structured["enabled"]
        elif case == "unknown":
            opening["multimodal"] = {"enabled": True}
        response = client.post("/api/policies", headers=headers, json=policy)
        assert response.status_code == 422, response.text
        assert not client.app.state.byul.policies.list_latest()


def test_unverified_confirmation_cannot_open_tools_without_deployment_report(tmp_path):
    with make(tmp_path, deployment_required_checks=("REQ-01",)) as client:
        author, policy = draft(client)
        assert client.post("/api/policies", headers=author, json=policy).status_code == 201
        path = "/api/policies/" + policy["policy_id"]
        reviewer, _ = session_headers(client, "admin")
        result = client.post(path + "/confirm", headers=reviewer, json={"revision": 1})
        assert result.status_code == 409
        assert result.json()["code"] == "STATUS_NOT_ALLOWED"
        result = client.post(path + "/confirm", headers=reviewer, json={
            "revision": 1, "allow_unverified_update": True,
        })
        assert result.status_code == 201
        result = client.post(path + "/revisions/2/bundle", headers=reviewer, json={
            "environment_id": "bundle-test-env", "environment_revision": 1, "bundle_id": "bundle-test",
        })
        assert result.status_code == 409
        assert result.json()["code"] == "DEPLOYMENT_REPORT_REQUIRED"
        assert not (client.app.state.byul.policies.dir.parent / "bundle_exports").exists()

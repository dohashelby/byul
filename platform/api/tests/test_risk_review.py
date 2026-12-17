"""The risk review is an inspection, never a policy write or an approval."""
from types import SimpleNamespace

import pytest

from byul_platform.routes import risk_review
from test_auth import make
from test_bundle_export import _inputs
from test_policy_write_roles import session_headers


def _draft(client):
    state = client.app.state.byul
    env, policy = _inputs()
    saved = state.environments.append(env["environment_id"], env["revision"], env, status="DRAFT", label=None)
    policy.update(status="DRAFT", approval=None, revision=1)
    policy["environment_ref"] = {"id": saved.doc_id, "revision": saved.revision, "sha256": saved.sha256}
    doc_id = policy["policy_id"]
    state.policies.append(doc_id, 1, policy, status="DRAFT", label=None, author_id="writer")
    return f"/api/policies/{doc_id}/revisions/1/risk-review", env


@pytest.mark.parametrize("role", ["viewer", "runtime_operator", "evidence_exporter"])
def test_read_requires_policy_role(tmp_path, role):
    with make(tmp_path) as client:
        session_headers(client, role)
        path, _ = _draft(client)
        assert client.get(path).status_code == 403


def test_latest_only_and_read_only(tmp_path, monkeypatch):
    with make(tmp_path) as client:
        headers, _ = session_headers(client, "approver")
        path, env = _draft(client)
        assert client.get(path.replace("/1/", "/2/")).json()["detail"]["code"] == "STALE_POLICY"
        assert client.get(path).json()["detail"]["code"] == "OFFICIAL_REPORT_REQUIRED"
        assert client.post(path, json={}, headers=headers).status_code == 405
        report = {"mode": "update", "official": True, "report_ref": {"id": "current", "revision": 1,
                  "sha256": "1" * 64}, "checks": []}
        for key, verdict, tag in [("PLT-08", "FAIL", "CONFIRMED_VIOLATION"),
                                  ("REQ-07", "PASS", "CONFIRMED_VIOLATION"),
                                  ("LIF-02", "PASS", "INSUFFICIENT_EVIDENCE")]:
            field = "security_reason_tags" if verdict == "PASS" else "security_failure_tags"
            report["checks"].append({"check_id": key, "selected": True,
                                     "sides": {"candidate": {"security": verdict, field: [tag]}}})
        current = SimpleNamespace(candidate=report, object_store=None)
        older = SimpleNamespace(candidate=dict(report), object_store=None)
        monkeypatch.setattr(risk_review, "_results", lambda _: ([current, older], [], {}))
        monkeypatch.setattr(risk_review, "report_engine", lambda _: env["target"]["engine"])
        monkeypatch.setattr(risk_review, "matching_review_inputs", lambda entry, *_: entry is older)
        assert client.get(path).json()["detail"]["code"] == "UPDATE_POLICY_MISMATCH"
        monkeypatch.setattr(risk_review, "matching_review_inputs", lambda entry, *_: entry is current)
        monkeypatch.setattr(risk_review, "report_view", lambda *_: {"checks": []})
        board = client.get(path).json()
        assert [(r["check_id"], r["security"]) for r in board["findings"]] == [("PLT-08", "FAIL"), ("REQ-07", "PASS")]
        assert board["pending_checks"] == {"INSUFFICIENT_EVIDENCE": ["LIF-02"]}
        assert report["checks"][1]["sides"]["candidate"]["security"] == "PASS"
        report["checks"][0]["sides"]["candidate"].pop("security_failure_tags")
        assert client.get(path).json()["findings"][0]["check_id"] == "PLT-08"

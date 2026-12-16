import json
import stat

import pytest

from byul_platform.config import Settings
from byul_platform.sources.runtime import RuntimeUnavailable
from test_auth import make
from test_policy_write_roles import session_headers

URL = "/api/runtime/retention"
LIMITS = {"max_age_days": 20, "max_bytes": 1024**3}


def test_publish_and_compare_active_values(tmp_path, monkeypatch):
    path = tmp_path / "limits.json"
    monkeypatch.setenv("BYUL_RETENTION_FILE", str(path))
    assert Settings.from_env().retention_file == path
    with make(tmp_path, retention_file=path, runtime_base_url="http://localhost") as client:
        headers, _ = session_headers(client, "admin")
        current = {"max_age_days": 1.5, "max_bytes": 1024, "enforce": False, "managed": False, "error": False}

        def status(endpoint):
            assert endpoint == "/api/status"
            return {"retention_settings": current}

        source = client.app.state.byul.runtime.client
        monkeypatch.setattr(source, "get", status)
        initial = client.get(URL).json()
        assert initial["current"] == current and initial["revision"] == "" and initial["status"] == "pending"
        body = dict(revision="", **LIMITS)
        assert client.put(URL, json=body).status_code == 403
        assert not path.exists()
        result = client.put(URL, headers=headers, json=body).json()
        assert result["status"] == "pending" and result["revision"]
        assert json.loads(path.read_text()) == LIMITS and stat.S_IMODE(path.stat().st_mode) == 0o600
        assert client.put(URL, headers=headers, json=body).status_code == 409
        current.update(LIMITS)
        assert client.get(URL).json()["status"] == "pending"
        current.update(managed=True)
        snapshot = client.get(URL).json()
        assert snapshot["status"] == "applied" and snapshot["checked_at"] and not snapshot["current"]["enforce"]
        current.update(error=True)
        assert client.get(URL).json()["status"] == "failed"

        def offline(endpoint):
            raise RuntimeUnavailable()

        monkeypatch.setattr(source, "get", offline)
        result = client.put(URL, headers=headers, json=dict(body, revision=snapshot["revision"], max_age_days=8)).json()
        assert result["status"] == "failed" and result["current"] is None and result["max_age_days"] == 8
        assert json.loads(path.read_text())["max_age_days"] == 8


def test_invalid_limits_and_unsafe_files(tmp_path):
    path = tmp_path / "config"
    with make(tmp_path, retention_file=path) as client:
        headers, _ = session_headers(client, "admin")
        body = dict(revision="", **LIMITS)
        for invalid in [dict(max_bytes=0), dict(max_bytes=2**53), dict(max_age_days=36501), dict(max_age_days=False),
                        dict(max_age_days=0.5), dict(enforce=True), dict(managed=True)]:
            assert client.put(URL, json=body | invalid, headers=headers).status_code == 422
        assert not path.exists()
        path.write_text('{"max_bytes":1,"max_bytes":2,"max_age_days":7}')
        assert client.put(URL, headers=headers, json=body).status_code == 503
        path.unlink()
        path.symlink_to(tmp_path / "missing")
        assert client.get(URL).status_code == 503
        assert client.put(URL, headers=headers, json=body).status_code == 503
        assert path.is_symlink()


@pytest.mark.parametrize("role", ["viewer", "admin"])
def test_explicit_connection_required(tmp_path, role):
    with make(tmp_path) as client:
        assert client.get(URL).status_code == 401
        headers, _ = session_headers(client, role)
        response = client.get(URL)
        if role == "viewer":
            assert response.status_code == 403
        else:
            assert response.json()["status"] == "not_configured"
        assert client.put(URL, headers=headers, json=dict(revision="", **LIMITS)).status_code == (403 if role == "viewer" else 409)


@pytest.mark.parametrize("enforce", [True, False])
def test_runtime_reads_published_limits_without_changing_enforcement(tmp_path, monkeypatch, enforce):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "runtime/src"))
    from serving_runtime.observation.retention import RecordRetention

    path = tmp_path / "shared.json"
    runtime = RecordRetention(tmp_path / "journal", settings_path=path, enforce=enforce)
    with make(tmp_path, retention_file=path, runtime_base_url="http://localhost") as client:
        headers, _ = session_headers(client, "admin")
        source = client.app.state.byul.runtime.client
        monkeypatch.setattr(source, "get", lambda endpoint: {"retention_settings": runtime.settings()})
        assert client.get(URL).json()["current"]["error"]
        response = client.put(URL, headers=headers, json=dict(revision="", **LIMITS))
        snapshot = response.json()
        assert snapshot["status"] == "applied"
        assert snapshot["current"] == dict(LIMITS, managed=True, enforce=enforce, error=False)
        assert runtime.enforce is enforce
        assert not (tmp_path / "journal" / "retention_log.jsonl").exists()

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from byul_platform.config import Settings
from test_auth import make
from test_policy_write_roles import session_headers

URL = "/api/runtime/notifications"
SECRET = "https://example.invalid/hook/private-opaque-url"


def write(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


@pytest.fixture
def directory(tmp_path, monkeypatch):
    root = tmp_path / "notify"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("BYUL_NOTIFY_DIR", str(root))
    assert Settings.from_env().notify_dir == root
    write(root / "channels.json", {"team": {"format": "slack", "url": SECRET},
                                  "local": {"format": "generic", "url": "http://localhost:9999"}})
    return root


def test_notifier_channel_readback_and_freshness(tmp_path, directory, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "runtime/tools"))
    import alert_notifier as notifier

    with make(tmp_path, notify_dir=directory) as client:
        headers, _ = session_headers(client, "admin")

        def read():
            response = client.get(URL)
            assert SECRET not in response.text
            assert response.status_code == 200
            return response.json()

        initial = read()
        assert initial["channels"] == ["local", "team"] and initial["status"] == "pending"
        body = {"channel": "team", "revision": initial["revision"]}
        assert client.put(URL, json=body).status_code == 403
        result = client.put(URL, headers=headers, json=body)
        assert SECRET not in result.text and result.json()["status"] == "pending"
        assert client.put(URL, headers=headers, json=body).status_code == 409
        assert json.loads((directory / "settings.json").read_text()) == {"channel": "team"}
        assert notifier.managed_channel(directory, notifier.empty_state()) == ("team", "slack", SECRET, False, 2)

        def acknowledge(channel, delta=0, mode="preview"):
            when = datetime.now(timezone.utc) + timedelta(seconds=delta)
            notifier.save_state(directory / "current.json", dict(channel=channel, mode=mode, checked_at=when.isoformat()))
            return read()

        assert acknowledge("team", -301)["status"] == "pending"
        assert acknowledge("team", 60)["status"] == "failed"
        snapshot = acknowledge("team")
        assert snapshot["status"] == "applied" and snapshot["mode"] == "preview"
        assert client.put(URL, headers=headers, json={"channel": "team"}).json()["status"] == "pending"
        assert client.put(URL, headers=headers, json={"channel": "local"}).json()["status"] == "pending"
        draining = dict(notifier.empty_state(), channel="team", pending=[{}])
        assert notifier.managed_channel(directory, draining) == ("team", "slack", SECRET, True, 2)
        assert acknowledge("team")["status"] == "pending"
        active = acknowledge("local", mode="send")
        assert active["status"] == "applied" and active["mode"] == "send"
        assert SECRET not in (tmp_path / "data/accounts/auth-audit.jsonl").read_text()


def test_notification_secrets_and_invalid_registry(tmp_path, directory):
    with make(tmp_path, notify_dir=directory) as client:
        headers, _ = session_headers(client, "admin")
        for body in ({"channel": SECRET}, {"channel": "team", "url": SECRET}, {"channel": "unregistered"}):
            result = client.put(URL, json=body, headers=headers)
            assert result.status_code == 422 and SECRET not in result.text
        path = directory / "channels.json"
        path.chmod(0o644)
        assert client.get(URL).json()["status"] == "failed"
        write(path, {"team": {"format": "slack", "url": "http://example.invalid/secret"}})
        assert client.get(URL).json()["status"] == "failed"
        assert client.put(URL, json={"channel": "team"}, headers=headers).status_code == 503
        assert not (directory / "settings.json").exists()


@pytest.mark.parametrize("role", ["admin", "runtime_operator", "viewer"])
def test_no_authorization_by_default(tmp_path, role):
    with make(tmp_path) as client:
        assert client.get(URL).status_code == 401
        headers, _ = session_headers(client, role)
        result = client.get(URL)
        if role == "admin":
            assert result.json()["status"] == "not_configured"
        else:
            assert result.status_code == 403
        assert client.put(URL, json={"channel": "team"}, headers=headers).status_code == (409 if role == "admin" else 403)


def test_alert_threshold_controls_real_notifier(tmp_path, directory, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "runtime/tools"))
    import alert_notifier as notifier

    with make(tmp_path, notify_dir=directory) as client:
        headers, _ = session_headers(client, "admin")
        for bad in (0, -1, 101, True, "1"):
            assert client.put(URL, headers=headers, json=dict(channel="team", failure_threshold=bad)).status_code == 422
        result = client.put(URL, headers=headers, json=dict(channel="team", failure_threshold=3))
        assert result.status_code == 200
        state = notifier.empty_state()
        threshold = notifier.managed_channel(directory, state).failure_threshold
        assert threshold == 3
        assert [len(notifier.unreachable(state, "TIMEOUT", threshold)) for _ in range(4)] == [0, 0, 1, 0]
        for value, expected in [(2, "pending"), (3, "applied")]:
            write(directory / "current.json", dict(channel="team", mode="preview",
                checked_at=datetime.now(timezone.utc).isoformat(), failure_threshold=value))
            assert client.get(URL).json()["status"] == expected

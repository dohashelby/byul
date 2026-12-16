from pathlib import Path
import base64
import json
import os
import subprocess
import sys
import time

import pytest

from byul_platform.maintenance import release_digest
from test_auth import make
from test_policy_write_roles import session_headers

URL = "/api/runtime/maintenance"


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)


def fixture(root):
    root.mkdir(mode=0o700)
    pins = {}
    for name in ("v1", "v2"):
        package = root / "releases" / name / "runtime/src/serving_runtime"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("")
        (package / "__main__.py").write_text(f"print('{name}')")
        pins[name] = release_digest(root / "releases" / name)
    write(root / "releases.json", pins)
    (root / "current").symlink_to("releases/v1")
    (root / "journal-data").mkdir()
    write(root / "journal-data/gateway_records.jsonl", '{"request_id":"original"}\n')
    return root


def read(client):
    result = client.get(URL)
    assert result.status_code == 200, result.text
    return result.json()


def change(client, headers, before, action, expected=200, **extra):
    result = client.post(URL, headers=headers, json=dict(revision=before["revision"], action=action, **extra))
    assert result.status_code == expected, result.text
    return result.json()


def version(root):
    return subprocess.check_output([sys.executable, "-B", "-P", "-m", "serving_runtime"], cwd=root,
                                   env={"PYTHONPATH": str(root / "current/runtime/src")}).decode().strip()


def test_activation_and_rollback(tmp_path):
    root = fixture(tmp_path / "managed")
    with make(tmp_path, maintenance_dir=root) as client:
        headers, _ = session_headers(client, "admin")
        old = read(client)
        assert old["current"] == version(root) == "v1"
        change(client, {}, old, "upgrade", 403, target="v2")
        change(client, headers, old, "upgrade", 422, target="../v2")
        change(client, headers, old, "upgrade", 422, target="v2", command="ls")
        change(client, headers, old, "upgrade", 409, target="none")
        new = change(client, headers, old, "upgrade", target="v2")
        assert new["current"] == version(root) == "v2" and new["previous"] == "v1"
        change(client, headers, old, "rollback", 409)
        restored = change(client, headers, new, "rollback")
        assert restored["current"] == version(root) == "v1"
        (root / "releases/v2/runtime/src/serving_runtime/__main__.py").write_text("modified")
        change(client, headers, restored, "upgrade", 503, target="v2")
        assert version(root) == "v1"
        (root / "releases/v2/link").symlink_to("/tmp")
        change(client, headers, restored, "upgrade", 503, target="v2")


def test_verified_journal_recovery_without_overwrite(tmp_path):
    root = fixture(tmp_path / "managed")
    source = root / "journal-data/gateway_records.jsonl"
    original = source.read_bytes()
    with make(tmp_path, maintenance_dir=root) as client:
        headers, _ = session_headers(client, "admin")
        saved = change(client, headers, read(client), "backup")
        key, = saved["backups"]
        write(source, '{"request_id":"later"}\n')
        restored = change(client, headers, saved, "restore", target=key)
        assert restored["restores"] == [key]
        assert (root / "restores" / key / source.name).read_bytes() == original
        assert "later" in source.read_text()
        change(client, headers, restored, "restore", 409, target=key)
        write(root / "backups" / key / source.name, "tampered")
        change(client, headers, restored, "restore", 409, target=key)
        assert (root / "restores" / key / source.name).read_bytes() == original


def test_service_account_renewal_uses_existing_mirror(tmp_path):
    root = fixture(tmp_path / "managed")

    key = tmp_path / "issuer.pem"
    subprocess.run(["/usr/bin/openssl", "genrsa", "-out", str(key), "2048"],
                   check=True, stderr=subprocess.DEVNULL)
    write(root / "service-account.pub", subprocess.check_output(
        ["/usr/bin/openssl", "rsa", "-in", str(key), "-pubout"], stderr=subprocess.DEVNULL).decode())

    def part(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    def token(seconds, account="reader", uid="trusted", nbf=0, alg="RS256"):
        body = dict(iss="local-test", sub="system:serviceaccount:ns:" + account,
                    aud=["local"], exp=int(time.time()) + seconds, nbf=nbf)
        body["kubernetes.io"] = dict(namespace="ns", serviceaccount=dict(name=account, uid=uid))
        value = part(json.dumps(dict(alg=alg)).encode()) + "." + part(json.dumps(body).encode())
        signature = subprocess.check_output(["/usr/bin/openssl", "dgst", "-sha256", "-sign", str(key)],
                                            input=value.encode())
        return value + "." + part(signature)

    old, new = token(10), token(3600)
    write(root / "kubeconfig.json", dict(users=[dict(name="reader", user=dict(token=old))]))
    with make(tmp_path, maintenance_dir=root) as client:
        headers, _ = session_headers(client, "admin")
        for invalid in (token(15), token(3600, "other"), token(3600, uid="foreign"),
                        token(3600, nbf=int(time.time()) + 100), token(3600, alg="none"),
                        new[:-10] + "abcdefghij", "malformed"):
            write(root / "projected-token", invalid)
            before = read(client)
            assert not before["credential_ready"]
            change(client, headers, before, "renew", 409)
            assert old in (root / "kubeconfig.json").read_text()
        write(root / "projected-token", new)
        before = read(client)
        assert before["credential_ready"]
        after = change(client, headers, before, "renew")
        assert not after["credential_ready"] and after["credential_expires_at"] != before["credential_expires_at"]
        assert new in (root / "kubeconfig.json").read_text()
        assert new not in json.dumps(after) and new not in (tmp_path / "data/accounts/auth-audit.jsonl").read_text()


@pytest.mark.parametrize("role", ["viewer", "approver", "runtime_operator"])
def test_only_admin_and_no_implicit_config(tmp_path, role):
    with make(tmp_path) as client:
        assert client.get(URL).status_code == 401
        headers, _ = session_headers(client, role)
        assert client.get(URL).status_code == 403
        change(client, headers, {"revision": "0" * 64}, "backup", 403)
        headers, _ = session_headers(client, "admin")
        assert not read(client)["configured"]
        change(client, headers, {"revision": "0" * 64}, "backup", 409)


def test_configurable_runtime_timeout(monkeypatch, tmp_path):
    from byul_platform.config import Settings
    monkeypatch.setenv("BYUL_RUNTIME_QUERY_TIMEOUT_S", "13.5")
    timeout = Settings.from_env().runtime_query_timeout_s
    with make(tmp_path, runtime_base_url="http://localhost", runtime_query_timeout_s=timeout) as client:
        assert client.app.state.byul.runtime.client._http.timeout.read == 13.5
    for invalid in ("nan", "inf", "-1", "0", "121"):
        monkeypatch.setenv("BYUL_RUNTIME_QUERY_TIMEOUT_S", invalid)
        with pytest.raises(ValueError):
            Settings.from_env()

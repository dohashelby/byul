import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1] / 'deploy/gateway/customer'
SPEC = importlib.util.spec_from_file_location('collector_token_mirror', ROOT / 'collector_token_mirror.py')
mirror = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mirror)


def token(seconds):
    payload = {'exp': int((datetime.now(timezone.utc) + timedelta(seconds=seconds)).timestamp())}
    part = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
    return 'header.' + part + '.signature'


def bootstrap(tmp_path, seconds=300):
    projected = tmp_path / 'projected'
    credential = tmp_path / 'collector.kubeconfig'
    old = token(seconds)
    projected.write_text(old)
    credential.write_text(json.dumps({'users': [{'name': 'byul-collector', 'user': {'token': old}}],
                                      'clusters': [{'name': 'pinned', 'cluster': {'server': 'https://example.invalid',
                                                                                 'certificate-authority-data': 'fixture'}}]}))
    credential.chmod(0o600)
    return projected, credential


def test_projected_token_rotation_and_recovery(tmp_path):
    projected, credential = bootstrap(tmp_path)
    changed, _ = mirror.sync(projected, credential)
    assert not changed
    original = json.loads(credential.read_text())
    projected.write_text(token(30))
    with pytest.raises(ValueError, match='near expiration'):
        mirror.sync(projected, credential)
    assert json.loads(credential.read_text()) == original
    projected.write_text(token(-1))
    with pytest.raises(ValueError, match='near expiration'):
        mirror.sync(projected, credential)
    assert json.loads(credential.read_text()) == original
    fresh = token(600)
    projected.write_text(fresh)
    changed, remaining = mirror.sync(projected, credential)
    assert changed and remaining > 500
    new = json.loads(credential.read_text())
    assert new['users'][0]['user']['token'] == fresh
    assert new['clusters'] == original['clusters']
    assert credential.stat().st_mode & 0o777 == 0o600
    changed, _ = mirror.sync(projected, credential)
    assert not changed


def test_invalid_credential_permissions_fail_closed(tmp_path):
    projected, credential = bootstrap(tmp_path)
    credential.chmod(0o644)
    with pytest.raises(PermissionError, match='owner-only'):
        mirror.sync(projected, credential)


def test_readiness_requires_current_projected_token(tmp_path, monkeypatch):
    projected, credential = bootstrap(tmp_path)
    monkeypatch.setattr(sys, 'argv', ['mirror', 'check', '--projected', str(projected),
                                     '--kubeconfig', str(credential)])
    mirror.main()
    projected.write_text(token(600))
    with pytest.raises(SystemExit) as outcome:
        mirror.main()
    assert outcome.value.code == 1
    mirror.sync(projected, credential)
    mirror.main()


def test_rotator_uses_projected_token_and_existing_scoped_service_account():
    image = 'customer/gateway@sha256:' + 'a' * 64
    raw = subprocess.check_output([sys.executable, str(ROOT / 'collector_rbac.py'), 'render-rotator',
                                   '--namespace', 'byul-serving', '--node', 'control.example', '--image', image,
                                   '--uid', '10011', '--gid', '10010',
                                   '--host-directory', '/etc/byul/collector-credentials',
                                   '--expiration-seconds', '600'], text=True)
    objects = json.loads(raw)['items']
    assert [item['kind'] for item in objects] == ['ConfigMap', 'Deployment']
    pod = objects[1]['spec']['template']['spec']
    assert pod['serviceAccountName'] == 'byul-collector'
    assert pod['automountServiceAccountToken'] is False
    assert pod['securityContext']['runAsUser'] == 10011
    volumes = {item['name']: item for item in pod['volumes']}
    assert volumes['projected-token']['projected']['sources'][0]['serviceAccountToken']['expirationSeconds'] == 600
    assert volumes['credential']['hostPath']['path'] == '/etc/byul/collector-credentials'
    assert pod['containers'][0]['image'] == image
    assert pod['containers'][0]['securityContext']['allowPrivilegeEscalation'] is False
    assert 'TOKEN_REFRESH_ERROR' in objects[0]['data']['collector_token_mirror.py']


def test_installer_template_uses_rotating_credential_path():
    config = json.loads((ROOT / 'collector.example.json').read_text())
    assert config['kubeconfig'] == '/etc/byul/collector-credentials/collector.kubeconfig'


def test_relay_rotator_uses_existing_relay_account_and_separate_private_file():
    raw = subprocess.check_output([
        sys.executable, str(ROOT / "collector_rbac.py"), "render-rotator",
        "--namespace", "byul-serving", "--node", "control.example", "--image", "customer/gateway@sha256:" + "a" * 64,
        "--service-account", "byul-relay", "--name", "byul-relay-token-rotator",
        "--uid", "10000", "--gid", "10000", "--host-directory", "/etc/byul/relay-credentials",
    ], text=True)
    objects = json.loads(raw)["items"]
    pod = objects[1]["spec"]["template"]["spec"]
    assert [obj["kind"] for obj in objects] == ["ConfigMap", "Deployment"]
    assert pod["serviceAccountName"] == "byul-relay"
    assert pod["securityContext"]["runAsUser"] == 10000
    host_paths = [volume["hostPath"] for volume in pod["volumes"] if "hostPath" in volume]
    assert host_paths == [{"path": "/etc/byul/relay-credentials", "type": "Directory"}]
    assert pod["containers"][0]["command"][-1] == "/credential/collector.kubeconfig"

import json
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from importlib.util import spec_from_file_location, module_from_spec


SCRIPTS = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"


@pytest.fixture
def installer(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    specification = spec_from_file_location("customer_install_relay", SCRIPTS / "install_relay.py")
    module = module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def test_installer_provisions_dedicated_credential_and_enables_relay(installer, tmp_path, monkeypatch):
    cfg = {key: "/srv/byul/" + key for key in installer.REQUIRED}
    cfg.update(namespace="byul", context="customer", engine_node="engine", kubeconfig=str(tmp_path / "relay.conf"))
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps(cfg))
    unit = tmp_path / "relay.service"
    monkeypatch.setattr(installer, "UNIT", unit)
    provision = Mock()
    monkeypatch.setattr(installer, "provision_credential", provision, raising=False)
    run = Mock()
    monkeypatch.setattr(installer.subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["install_relay.py", "install", "--config", str(settings)])
    installer.main()
    provision.assert_called_once_with(cfg)
    assert f"Environment=KUBECONFIG={cfg['kubeconfig']}" in unit.read_text()
    assert run.call_args.args == (["systemctl", "enable", "--now", unit.name],)


def test_relay_role_grants_exec_only_to_the_selected_agent(installer):
    from argparse import Namespace

    doc = installer.relay_binding(Namespace(namespace="byul", service_account="byul-relay", agent_pod=["node-agent"]))
    role = next(item for item in doc["items"] if item["kind"] == "Role")
    assert role["rules"] == [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"], "resourceNames": ["node-agent"]},
    ]

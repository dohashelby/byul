import importlib.util
import json
from pathlib import Path

import pytest


CUSTOMER = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"
SPEC = importlib.util.spec_from_file_location("customer_collectors", CUSTOMER / "install_collectors.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


def test_missing_clock_binding_is_an_install_configuration_error(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.pop("gateway_pod", None)
    config.pop("gateway_session", None)
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    with pytest.raises(ValueError, match="clock collection"):
        installer.settings(path)


def test_standard_install_renders_identity_collector_with_clock_enabled(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.update(gateway_pod="serving-gateway-example", gateway_session="a" * 32)
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    units = installer.render(installer.settings(path))
    assert set(units) == set(installer.UNITS)
    identities = units[installer.UNITS[2]]
    assert "--clock-gateway-pod serving-gateway-example" in identities
    assert "--clock-gateway-session-id " + "a" * 32 in identities
    assert "--watch" in identities
    assert "[Install]" in identities


def test_installer_verifies_approved_active_policies(monkeypatch):
    from types import SimpleNamespace

    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    result = SimpleNamespace(stdout='{"items":[{"metadata":{"name":"approved-tracing-policy"}}]}')
    monkeypatch.setattr(installer.subprocess, "run", lambda *args, **kwargs: result)
    installer.verify_policies(cfg)
    cfg["policies"] = ["absent-policy"]
    with pytest.raises(ValueError, match="approved tracing policy is absent"):
        installer.verify_policies(cfg)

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
    assert [call.args[0] for call in run.call_args_list][-2:] == [
        ["systemctl", "enable", unit.name], ["systemctl", "restart", unit.name],
    ]


def test_relay_role_grants_exec_only_to_the_selected_agent(installer):
    from argparse import Namespace

    doc = installer.relay_binding(Namespace(namespace="byul", service_account="byul-relay", agent_pod=["node-agent"]))
    role = next(item for item in doc["items"] if item["kind"] == "Role")
    assert role["rules"] == [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"], "resourceNames": ["node-agent"]},
    ]


@pytest.mark.parametrize("allow_unrelated", [False, True])
def test_existing_relay_credential_is_rotated_and_revalidated(installer, tmp_path, monkeypatch, allow_unrelated):
    from types import SimpleNamespace

    monkeypatch.setattr(installer, "verify_relay_identity", Mock())
    path = tmp_path / "relay.conf"
    path.write_text("previous credential")
    path.chmod(0o600)
    monkeypatch.setattr(installer.stat, "S_ISREG", lambda mode: True)
    original_lstat = installer.Path.lstat

    def lstat(self):
        found = original_lstat(self)
        return SimpleNamespace(st_mode=found.st_mode, st_uid=10000) if self == path else found

    monkeypatch.setattr(installer.Path, "lstat", lstat)
    monkeypatch.setattr(installer.os, "chown", Mock())
    pod = {"metadata": {"name": "current-agent"}, "spec": {"nodeName": "engine"},
           "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}}

    def run(command, **kwargs):
        if "get" in command:
            items = [pod] if "--field-selector" in command else [pod, {"metadata": {"name": "unrelated-pod"}}]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"items": items}))
        if "can-i" in command:
            allowed = "pods/current-agent" in command or allow_unrelated and "pods/unrelated-pod" in command
            answer = "yes" if allowed else "no"
            return SimpleNamespace(stdout=answer, stderr="", returncode=answer != "yes")
        return SimpleNamespace()

    def issue(args):
        args.output.write_text("dedicated replacement")
        args.output.chmod(0o600)

    monkeypatch.setattr(installer.subprocess, "run", run)
    monkeypatch.setattr(installer, "issue", issue)
    cfg = {"kubeconfig": str(path), "namespace": "ns", "context": "target", "engine_node": "engine"}
    if allow_unrelated:
        with pytest.raises(PermissionError, match="named Pod authorization"):
            installer.provision_credential(cfg)
        assert path.read_text() == "previous credential"
    else:
        installer.provision_credential(cfg)
        assert path.read_text() == "dedicated replacement"


def test_relay_rejects_unrelated_uid_before_issuing_credentials(installer, monkeypatch):
    from types import SimpleNamespace

    unrelated = SimpleNamespace(pw_name="existing-user", pw_gid=10000, pw_shell="/usr/sbin/nologin")
    monkeypatch.setattr(installer.pwd, "getpwuid", lambda uid: unrelated)
    monkeypatch.setattr(installer.grp, "getgrgid", lambda gid: SimpleNamespace(gr_name="byul-runtime"))
    with pytest.raises(PermissionError, match="identity conflicts"):
        installer.provision_credential({})


def test_stable_relay_installer_binds_verified_singleton_name_and_uid(installer, tmp_path, monkeypatch):
    from types import SimpleNamespace

    name = "byul-node-agent-0"
    pod = {"metadata": {"name": name, "ownerReferences": [
        {"kind": "StatefulSet", "name": "byul-node-agent", "uid": "controller-uid", "controller": True},
    ]}, "spec": {"nodeName": "engine"},
        "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}}
    other = {"metadata": {"name": "legacy-agent"}, "spec": pod["spec"], "status": pod["status"]}
    applies = []

    def run(command, **kwargs):
        if "statefulset" in command:
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                "metadata": {"name": "byul-node-agent", "uid": "controller-uid"}, "spec": {"replicas": 1},
            }))
        if "get" in command:
            return SimpleNamespace(returncode=0, stdout=json.dumps({"items": [other, pod]}))
        if "can-i" in command:
            allowed = f"pods/{name}" in command
            return SimpleNamespace(returncode=0 if allowed else 1, stdout="yes" if allowed else "no", stderr="")
        if "apply" in command:
            applies.append(json.loads(kwargs["input"]))
        return SimpleNamespace()

    def issue(args):
        args.output.write_text("fixture")
        args.output.chmod(0o600)

    monkeypatch.setattr(installer, "verify_relay_identity", Mock())
    monkeypatch.setattr(installer, "issue", issue)
    monkeypatch.setattr(installer.os, "chown", Mock())
    monkeypatch.setattr(installer.subprocess, "run", run)
    config = {key: "/srv/byul/" + key for key in installer.REQUIRED}
    config.update(kubeconfig=str(tmp_path / "relay.conf"), namespace="test", context="target",
                  engine_node="engine", agent_pod=name)
    controller = installer.provision_credential(config)
    assert controller == "controller-uid"
    assert len(applies) == 2
    role = next(item for item in applies[-1]["items"] if item["kind"] == "Role")
    assert role["rules"][-1] == {"apiGroups": [""], "resources": ["pods/exec"],
                                 "verbs": ["create"], "resourceNames": [name]}
    assert f"--agent-pod {name} --agent-controller-uid controller-uid" in installer.render(config, controller)


def test_relay_timing_reaches_service_and_cli(installer, tmp_path):
    import shlex
    from tools import node_observation_relay

    cfg = {key: "/srv/byul/" + key for key in installer.REQUIRED}
    cfg.update(namespace="team", context="customer", engine_node="engine")
    path = tmp_path / "settings.json"
    timing = dict(interval_s=1.25, asset_interval_s=31, asset_timeout_s=240, gpu_interval_s=7)
    path.write_text(json.dumps(dict(cfg, **timing)))
    unit = installer.render(installer.settings(path))
    command = shlex.split(unit.split("ExecStart=")[1].splitlines()[0])
    args = node_observation_relay._parser().parse_args(command[4:])
    for key, value in timing.items():
        assert getattr(args, key.removesuffix("_s")) == value
        for invalid in (True, 0, -1, float("nan"), float("inf"), "1"):
            path.write_text(json.dumps(dict(cfg, **{key: invalid})))
            with pytest.raises(ValueError):
                installer.settings(path)


@pytest.mark.parametrize("option", ["--interval", "--asset-interval", "--asset-timeout", "--gpu-interval"])
@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "0", "-1"])
def test_relay_rejects_invalid_timing_before_io(option, value, tmp_path):
    from tools import node_observation_relay

    args = ["run", "--once", "--context", "c", "--namespace", "ns", "--node", "n",
            "--management-dir", str(tmp_path / "mgmt"), "--state-dir", str(tmp_path / "state")]
    with pytest.raises(SystemExit) as error:
        node_observation_relay.main(args + [f"{option}={value}"], fetch=Mock(side_effect=AssertionError))
    assert error.value.code == 2

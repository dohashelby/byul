import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib
from unittest.mock import patch

import pytest


CUSTOMER = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"
SPEC = importlib.util.spec_from_file_location("customer_collectors", CUSTOMER / "install_collectors.py")
installer = importlib.util.module_from_spec(SPEC)
with patch.object(sys, "path", [str(CUSTOMER), *sys.path]):
    SPEC.loader.exec_module(installer)


def test_missing_clock_binding_is_an_install_configuration_error(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.pop("gateway_selector", None)
    config.pop("gateway_pod", None)
    config.pop("gateway_session", None)
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    with pytest.raises(ValueError, match="clock collection"):
        installer.settings(path)


def test_standard_install_automatically_discovers_current_gateway(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    unit = installer.render(installer.settings(path))[installer.UNITS[2]]
    assert "--clock-gateway-selector app=serving-gateway" in unit
    assert "--interval 2" in unit


def test_standard_install_renders_identity_collector_with_clock_enabled(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.pop("gateway_selector")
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


@pytest.mark.parametrize(("kind", "expected"), [(None, "vllm"), ("vllm", "vllm"), ("sglang", "sglang")])
def test_collector_uses_the_selected_phase_parser(tmp_path, kind, expected):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.pop("engine_kind", None)
    if kind is not None:
        config["engine_kind"] = kind
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    unit = installer.render(installer.settings(path))[installer.UNITS[0]]
    assert f"--phase-timeline --phase-engine {expected} " in unit


def test_receipt_collector_reads_the_approved_engine_container(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.update(engine_container="engine-server")
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    units = installer.render(installer.settings(path))
    assert "--container engine-server " in units[installer.UNITS[3]]
    assert "--target-container engine-server " in units[installer.UNITS[0]]


def test_custom_sensor_container_reaches_all_tetragon_readers(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config.update(tetragon_container="sensor-agent", sensor_namespace="monitoring")
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    units = installer.render(installer.settings(path))
    for index in (1, 2, 4):
        assert "Environment=BYUL_TETRAGON_CONTAINER=sensor-agent\n" in units[installer.UNITS[index]]
    for index in (0, 3):
        assert "BYUL_TETRAGON_CONTAINER" not in units[installer.UNITS[index]]


@pytest.mark.parametrize("field", ["engine_container", "tetragon_container"])
@pytest.mark.parametrize("value", ["bad name", "--other", "", "a" * 64, None])
def test_invalid_container_stops_unit_creation(tmp_path, field, value):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config[field] = value
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    with pytest.raises(ValueError, match=field):
        installer.settings(path)


def test_engine_selector_is_shared_by_all_collectors(tmp_path):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    config["engine_selector"] = "org.io/role==engine,tenant=blue"
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    for unit in installer.render(installer.settings(path)).values():
        assert "org.io/role=engine,tenant=blue" in unit.split()
    for invalid in ("tenant=blue,tenant=red", "role=", "role=engine,,tenant=blue"):
        config["engine_selector"] = invalid
        path.write_text(json.dumps(config))
        with pytest.raises(ValueError, match="engine_selector"):
            installer.settings(path)


def test_installer_verifies_approved_active_policies(monkeypatch):
    from types import SimpleNamespace

    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    result = SimpleNamespace(returncode=0, stdout='{"items":[{"metadata":{"name":"approved-tracing-policy"}}]}')
    monkeypatch.setattr(installer.subprocess, "run", lambda *args, **kwargs: result)
    installer.verify_policies(cfg)
    cfg["policies"] = ["absent-policy"]
    with pytest.raises(ValueError, match="approved tracing policy is absent"):
        installer.verify_policies(cfg)


def test_collector_heartbeat_paths_match_gateway_with_a_different_host_mount(tmp_path):
    host = "/srv/byul/observation"
    values = json.loads((CUSTOMER / "customer.example.json").read_text())
    values["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    values["observation_host_path"] = host
    path = tmp_path / "gateway.json"
    path.write_text(json.dumps(values))
    manifest = subprocess.check_output(
        [sys.executable, str(CUSTOMER / "render.py"), str(path)], text=True,
    )
    _, config_map, deployment, _ = [
        json.loads(document) for document in manifest.split("---\n")[1:]
    ]
    pod = deployment["spec"]["template"]["spec"]
    host_mount = next(volume for volume in pod["volumes"] if volume["name"] == "observation")
    assert host_mount["hostPath"]["path"] == host
    node = tomllib.loads(config_map["data"]["node.toml"])

    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    units = installer.render({**config, "output_dir": host})
    for name, collector, output_option, path_option in (
        (installer.UNITS[0], "hubble", "--output-dir", "--hubble-heartbeat-feed-path"),
        (installer.UNITS[1], "tetragon", "--output", "--heartbeat-feed-path"),
    ):
        command = shlex.split(units[name].split("ExecStart=", 1)[1].splitlines()[0])
        assert command[command.index(output_option) + 1] == host
        assert command[command.index(path_option) + 1] == node["observation_feeds"][collector]


def test_reinstall_restarts_collectors_with_new_gateway_session(tmp_path, monkeypatch):
    config = json.loads((CUSTOMER / "collector.example.json").read_text())
    credential = tmp_path / "kubeconfig"
    credential.touch(mode=0o600)
    config.pop("gateway_selector")
    config.update(kubeconfig=str(credential), gateway_pod="gateway-old", gateway_session="a" * 32)
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(installer.os, "getgroups", lambda: [config["reader_gid"]])
    monkeypatch.setattr(installer, "verify_policies", lambda cfg: None)
    monkeypatch.setattr(sys, "argv", ["install_collectors.py", "install", "--config", str(path)])
    commands = []
    monkeypatch.setattr(installer, "command", lambda *args: commands.append(args))

    installer.main()
    config.update(gateway_pod="gateway-new", gateway_session="b" * 32)
    path.write_text(json.dumps(config))
    commands.clear()
    installer.main()

    identity = tmp_path / ".config/systemd/user" / installer.UNITS[2]
    assert "--clock-gateway-pod gateway-new" in identity.read_text()
    assert "--clock-gateway-session-id " + "b" * 32 in identity.read_text()
    assert commands == [
        ("systemctl", "--user", "daemon-reload"),
        ("systemctl", "--user", "enable", *installer.UNITS),
        ("systemctl", "--user", "restart", *installer.UNITS),
    ]


def test_status_writer_uses_the_same_sensor_credential_and_gateway_volume(monkeypatch):
    monkeypatch.syspath_prepend(str(CUSTOMER))
    import render

    values = json.loads((CUSTOMER / "customer.example.json").read_text())
    values["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    manifest = render.render(values)
    config_map = next(item for item in manifest if item["kind"] == "ConfigMap")
    gateway_config = tomllib.loads(config_map["data"]["node.toml"])
    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    cfg.update(output_dir=values["observation_host_path"])
    status = installer.render(cfg)[installer.UNITS[4]]
    assert "WantedBy=default.target" in status
    assert "Restart=on-failure" in status
    assert f"Environment=KUBECONFIG={cfg['kubeconfig']}" in status
    assert f"--engine-namespace {cfg['namespace']}" in status
    assert f"--engine-selector {cfg['engine_selector']}" in status
    assert "--require-policy approved-tracing-policy" in status
    public = cfg["output_dir"] + "/tetragon-status/tetragon-state.json"
    assert "--public-output " + public in status
    assert "ExecStopPost=/usr/bin/rm -f -- " + public in status
    assert "ExecStartPre=/usr/bin/install -d -m 2750 -g 10010" in status
    assert gateway_config["tetragon_state_path"] == public.replace(
        cfg["output_dir"], installer.GATEWAY_OBSERVATION_DIR, 1,
    )


@pytest.mark.parametrize("selector", ["app=serving-engine", "app==serving-engine"])
def test_unsubscribed_runtime_policy_blocks_install_without_adopting_other_policies(monkeypatch, selector):
    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    cfg["engine_selector"] = selector
    items = [
        {"metadata": {"name": "other-engine", "annotations": {"serving-runtime.local/rule-id": "TG-FILE-01"}},
         "spec": {"podSelector": {"matchLabels": {"app": "another-engine"}}}},
        {"metadata": {"name": "approved-tracing-policy"}},
        {"metadata": {"name": "third-party"}},
        {"metadata": {"name": "engine-file", "annotations": {"serving-runtime.local/rule-id": "TG-FILE-01"}},
         "spec": {"podSelector": {"matchLabels": {"app": "serving-engine"}}}},
    ]
    monkeypatch.setattr(installer.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(
        a, 0, stdout=json.dumps({"items": items})))
    with pytest.raises(ValueError, match="engine-file"):
        installer.verify_policies(cfg)
    cfg["policies"].append("engine-file")
    installer.verify_policies(cfg)
    units = installer.render(cfg)
    assert "--policy engine-file" in units["byul-customer-stream.service"]
    assert "--require-policy engine-file" in units["byul-customer-tetragon-status.service"]
    assert "third-party" not in "".join(units.values())


def test_required_profile_policy_cannot_be_omitted_before_install(tmp_path):
    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    cfg["required_policies"] = ["custom-engine-watch"]
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(cfg))
    with pytest.raises(ValueError, match="missing required policy subscriptions"):
        installer.settings(path)
    cfg["policies"].append("custom-engine-watch")
    path.write_text(json.dumps(cfg))
    assert "--policy custom-engine-watch" in installer.render(installer.settings(path))[installer.UNITS[1]]

@pytest.mark.parametrize("poll,stale", [(5,8), (8,17), (5,float("nan"))])
def test_collector_rejects_unsafe_gateway_snapshot_age(tmp_path, poll, stale):
    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    cfg.update(collector_interval_s=poll, collector_stale_after_s=stale)
    path = tmp_path / "collector.json"
    path.write_text(json.dumps(cfg))
    with pytest.raises(ValueError, match="Gateway"):
        installer.settings(path)


def test_feed_unit_uses_nondefault_gateway_timing(tmp_path):
    from tools import k8s_observation_feed as feed
    cfg = json.loads((CUSTOMER / "collector.example.json").read_text())
    cfg.update(collector_interval_s=9, collector_stale_after_s=16, target_snapshot_interval_s=2)
    path = tmp_path / "collector.json"
    path.write_text(json.dumps(cfg))
    unit = installer.render(installer.settings(path))[installer.UNITS[0]]
    args = feed.build_parser().parse_args(shlex.split(unit.split("tools.k8s_observation_feed ")[1].splitlines()[0]))
    assert (args.target_interval, args.gateway_collector_interval, args.gateway_stale_after) == (2, 9, 16)
    feed.TargetPodSnapshotWriter(path, None, interval_s=2, gateway_interval_s=9, gateway_stale_after_s=16)
    with pytest.raises(ValueError, match="Gateway"):
        feed.TargetPodSnapshotWriter(path, None, interval_s=2, gateway_interval_s=9, gateway_stale_after_s=15)


def test_staged_timing_validation_runs_without_installed_runtime(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(CUSTOMER))
    spec = importlib.util.spec_from_file_location("timing_package", CUSTOMER / "package.py")
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.stage_inputs(CUSTOMER.parents[3], tmp_path)
    assert (tmp_path / "runtime/src/serving_runtime/config/config.py").is_file()
    manifest = tmp_path / "runtime/deploy/gateway/customer"
    values = json.loads((manifest / "customer.example.json").read_text())
    values["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    configured = tmp_path / "configured.json"
    configured.write_text(json.dumps(values))
    for command in ([tmp_path / "install_collectors.py", "install", "--config",
                     tmp_path / "collector.example.json", "--dry-run"],
                    [manifest / "render.py", configured]):
        subprocess.run([sys.executable, "-B", "-S", *command], cwd=tmp_path, env={"HOME":str(tmp_path)},
                       check=True, stdout=subprocess.PIPE, timeout=15)

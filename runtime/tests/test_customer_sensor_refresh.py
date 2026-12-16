"""Local operator contract. No calls to a real cluster."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"
with patch.object(sys, "path", [str(ROOT), *sys.path]):
    import collector_rbac as rbac
    import install_collectors as install


def controller(kind, uid):
    return {"controller": True, "kind": kind, "uid": uid}


def pod(name, kind, uid, labels):
    return {"metadata": {"name": name, "labels": labels, "ownerReferences": [controller(kind, uid)]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}}


def test_refresh_only_authorizes_new_ready_controller_owned_pods():
    pods = [pod("new-relay", "ReplicaSet", "rs", {"app": "relay"}),
            pod("new-agent", "DaemonSet", "ds", {"app": "agent"}),
            pod("wrong-agent", "DaemonSet", "other", {"app": "agent"}),
            pod("old-agent", "DaemonSet", "ds", {"app": "agent"})]
    pods[-1]["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    replicas = [{"metadata": {"uid": "rs", "ownerReferences": [controller("Deployment", "dep")]}}]
    service = {"spec": {"selector": {"app": "relay"}}}
    assert rbac.sensor_names(pods, replicas, service, "ds", "dep") == (["new-agent"], ["new-relay"])
    for bad_ds, bad_dep in (("old", "dep"), ("ds", "old")):
        with pytest.raises(ValueError):
            rbac.sensor_names(pods, replicas, service, bad_ds, bad_dep)
    pods[0]["status"]["conditions"][0]["status"] = "False"
    with pytest.raises(ValueError):
        rbac.sensor_names(pods, replicas, service, "ds", "dep")


def test_configured_sensor_namespace_and_relay_reach_units_and_commands(tmp_path, monkeypatch):
    from tools import k8s_observation_feed as feed
    doc = json.loads((ROOT / "collector.example.json").read_text())
    doc.update(sensor_namespace="sensor-test", hubble_service="custom-relay", hubble_port=4333, hubble_local_port=5321)
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(doc))
    units = install.render(install.settings(path))
    for name in install.UNITS:
        if name != "byul-customer-engine-receipts.service":
            assert "Environment=BYUL_SENSOR_NAMESPACE=sensor-test" in units[name]
    for line in units[install.UNITS[0]].splitlines():
        if line.startswith("Environment=BYUL_"):
            key, value = line.removeprefix("Environment=").split("=", 1)
            monkeypatch.setenv(key, value)
    assert feed.hubble_port_forward_command("demo") == [
        "kubectl", "--context", "demo", "--namespace", "sensor-test", "port-forward",
        "service/custom-relay", "5321:4333"]
    assert "127.0.0.1:5321" in feed.hubble_command(namespace="test")
    for invalid in (0, -1, True, "80", 65536):
        path.write_text(json.dumps(dict(doc, hubble_local_port=invalid)))
        with pytest.raises(ValueError):
            install.settings(path)
    doc["sensor_namespace"] = "bad\nname"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        install.settings(path)


def test_refresh_preserves_role_version_and_denies_existing_scope_drift(monkeypatch, capsys):
    args = SimpleNamespace(sensor_namespace="sensors", service_account="byul-collector",
                           hubble_service="relay", context="approved",
                           tetragon_uid="ds", hubble_uid="dep")
    role = rbac.role("byul-collector", "sensors", [
        rbac.rule("", ["pods"], ["get", "list"]),
        rbac.rule("", ["pods/exec"], ["create"], ["previous-agent"]),
        rbac.rule("", ["pods/portforward"], ["create"], ["previous-relay"]),
        rbac.rule("", ["services"], ["get"], ["relay"])])
    role["metadata"]["resourceVersion"] = "7"
    data = {
        "role": role,
        "service": {"spec": {"selector": {"app": "relay"}}},
        "replicasets": {"items": [{"metadata": {"uid": "rs", "ownerReferences": [controller("Deployment", "dep")]}}]},
        "pods": {"items": [pod("agent-next", "DaemonSet", "ds", {}),
                           pod("relay-next", "ReplicaSet", "rs", {"app": "relay"})]},
    }

    def read(command):
        assert command[:6] == ["kubectl", "--context", "approved", "-n", "sensors", "get"]
        return SimpleNamespace(stdout=json.dumps(data[command[6]]))

    monkeypatch.setattr(rbac, "read_kubernetes", read)
    rbac.refresh(args)
    result = json.loads(capsys.readouterr().out)
    assert result["metadata"] == role["metadata"]
    assert result["rules"][1]["resourceNames"] == ["agent-next"]
    assert result["rules"][2]["resourceNames"] == ["relay-next"]
    role["rules"][1].pop("resourceNames")
    with pytest.raises(ValueError, match="scope"):
        rbac.refresh(args)


def test_customer_nondefault_service_ids(tmp_path):
    with patch.object(sys, "path", [str(ROOT), *sys.path]):
        import install_relay
        import customer_split_full as split
    ids = {"runtime_uid": 24000, "agent_uid": 24005, "reader_gid": 24010}
    cfg = json.loads((ROOT / "customer.example.json").read_text())
    cfg["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    cfg.update(ids, node_selector={"kubernetes.io/hostname": "control"})
    extra = {key: "/srv/customer/" + key for key in split.PATHS}
    extra.update(agent_image="registry.example/agent@sha256:" + "a" * 64,
                 engine_node_selector={"kubernetes.io/hostname": "engine"}, engine_node_name="engine",
                 control_audit=cfg["observation_host_path"] + "/engine-audit",
                 control_gpu=cfg["observation_host_path"] + "/gpu-status")
    docs = split.render(cfg, extra)
    for kind, expected in (("Deployment", 24000), ("DaemonSet", 24005)):
        pod = next(doc for doc in docs if doc["kind"] == kind)["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsUser"] == pod["securityContext"]["runAsGroup"] == expected
        assert pod["securityContext"]["supplementalGroups"] == [24010]
    for uid in (0, True, 24005, -1):
        with pytest.raises(ValueError):
            split.render(dict(cfg, runtime_uid=uid), extra)
    settings = {name: "/srv/" + name for name in install_relay.REQUIRED}
    settings.update(context="approved", namespace="other", engine_node="worker", runtime_uid=24000, reader_gid=24010)
    path = tmp_path / "relay.json"
    path.write_text(json.dumps(settings))
    assert "User=24000\nGroup=24000\nSupplementaryGroups=24010" in install_relay.render(install_relay.settings(path))
    assert "--expect-uid 24000" in install_relay.render(install_relay.settings(path))


def test_custom_sensor_selector_reaches_tetragon_service(tmp_path):
    doc = json.loads((ROOT / "collector.example.json").read_text())
    doc["tetragon_selector"] = "app=tenant-tetra"
    path = tmp_path / "collector.json"
    path.write_text(json.dumps(doc))
    units = install.render(install.settings(path))
    for index in (1, 2, 4):
        assert "Environment=BYUL_TETRAGON_SELECTOR=app=tenant-tetra" in units[install.UNITS[index]]


def test_sensor_queries_require_the_configured_daemon_owner(monkeypatch):
    from unittest.mock import Mock
    from serving_runtime.operations.agent import Agent, Config
    monkeypatch.setenv("BYUL_SENSOR_NAMESPACE", "custom-sensors")
    monkeypatch.setenv("BYUL_TETRAGON_CONTAINER", "custom-agent")
    monkeypatch.setenv("BYUL_TETRAGON_DAEMONSET", "tenant-sensor")
    monkeypatch.setenv("BYUL_TETRAGON_SELECTOR", "role=sensor")
    agent = Agent(Mock(), Config("tenant", "/unused", "approved", "workload"))
    owner = {"controller": True, "uid": "ds1", "name": "tenant-sensor", "kind": "DaemonSet"}
    pod = {"metadata": {"name": "node-agent", "ownerReferences": [owner]}, "spec": {"nodeName": "n1"},
           "status": {"containerStatuses": [{"name": "custom-agent", "ready": True}]}}
    calls = []

    def run(command):
        calls.append(command)
        if "exec" in command:
            return SimpleNamespace(returncode=0, stdout="ID NAME STATE FILTERID NAMESPACE SENSORS KERNELMEMORY MODE\n"
                                   "1 rule enabled 1 workload kprobe 1MB monitor\n")
        doc = ({"metadata": {"uid": "ds1"}, "status": {"desiredNumberScheduled": 1, "numberReady": 1}}
               if "daemonset" in command else {"items": [pod]})
        return SimpleNamespace(returncode=0, stdout=json.dumps(doc))

    agent.run = run
    assert agent.sync_mode("rule") == "monitor"
    assert all(cmd[4] == "custom-sensors" for cmd in calls)
    assert "tenant-sensor" in calls[0] and "role=sensor" in calls[1]
    assert calls[2][5:9] == ["exec", "node-agent", "-c", "custom-agent"]
    calls.clear()
    agent.snapshot = Mock(return_value={"policies": []})
    assert agent.live_safety("rule")["capabilities"][0]["node"] == "n1"
    assert all(cmd[5:9] == ["exec", "node-agent", "-c", "custom-agent"] for cmd in calls[2:])
    calls.clear()
    owner["uid"] = "ds-before-replacement"
    assert agent.sync_mode("rule") is None
    with pytest.raises(ValueError, match="SAFETY_REJECTED"):
        agent.live_safety("rule")
    assert all("exec" not in cmd for cmd in calls)


def test_daemon_queries_use_separate_sensor_namespace():
    from unittest.mock import Mock
    from serving_runtime.operations.agent import Agent, Config
    cfg = Config("tenant", "/unused", "approved", "workload", sensor_namespace="custom-sensors")
    agent = Agent(Mock(), cfg)
    agent.run = Mock(return_value=Mock(returncode=1, stdout=""))
    agent.sync_modes(["rule"])
    assert agent.run.call_count == 2
    for call in agent.run.call_args_list:
        assert call.args[0][:5] == ["kubectl", "--context", cfg.context, "-n", "custom-sensors"]
    with pytest.raises(ValueError):
        Agent(Mock(), Config("tenant", "/unused", "approved", "workload", sensor_namespace="--invalid"))

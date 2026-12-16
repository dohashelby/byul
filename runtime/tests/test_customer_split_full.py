import importlib.util
import json
from pathlib import Path
import tomllib

import pytest


CUSTOMER = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"
SPEC = importlib.util.spec_from_file_location("byul_split_full", CUSTOMER / "customer_split_full.py")
split_config = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(split_config)


def test_split_customer_paths_are_inside_the_observation_mount():
    base = json.loads((CUSTOMER / "customer.example.json").read_text())
    base["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    base["node_selector"] = {"kubernetes.io/hostname": "control"}
    base["observation_host_path"] = "/srv/customer/observe"
    split = {key: "/srv/customer/" + key for key in split_config.PATHS}
    split.update(
        agent_image="registry.example/byul/agent@sha256:" + "a" * 64,
        engine_node_selector={"kubernetes.io/hostname": "engine"},
        engine_node_name="engine",
        control_audit=base["observation_host_path"] + "/engine-audit",
        control_gpu=base["observation_host_path"] + "/gpu-status",
    )
    with pytest.raises(ValueError, match="agent_image"):
        split_config.render(base, dict(split, agent_image="customer/agent@sha256:" + "0" * 64))
    rendered = split_config.render(base, split)
    cfg = tomllib.loads(next(row for row in rendered if row["kind"] == "ConfigMap")["data"]["node.toml"])
    pod = next(row for row in rendered if row["kind"] == "Deployment")["spec"]["template"]["spec"]
    mount = next(row for row in pod["containers"][0]["volumeMounts"] if row["name"] == "observation")
    assert mount["mountPath"] == "/srv/serving/observation"
    assert cfg["gpu_state_path"] == mount["mountPath"] + "/gpu-status/gpu-state.json"
    assert cfg["engine_audit_dir"] == mount["mountPath"] + "/engine-audit"
    for source in ("hubble", "tetragon"):
        assert cfg["observation_feeds"][source] == mount["mountPath"] + f"/{source}.jsonl"
        assert cfg["observation_heartbeats"][source] == mount["mountPath"] + f"/{source}.heartbeat.json"


    stable = split_config.render(base, split, stable_agent=True)
    workload, = [row for row in stable if row["kind"] == "StatefulSet"]
    service, = [row for row in stable if row["kind"] == "Service" and row["metadata"]["name"] == "byul-node-agent"]
    previous, = [row for row in rendered if row["kind"] == "DaemonSet"]
    assert workload["metadata"]["name"] == "byul-node-agent"
    assert workload["spec"]["serviceName"] == service["metadata"]["name"]
    assert workload["spec"]["replicas"] == 1
    assert service["spec"]["clusterIP"] == "None"
    assert workload["spec"]["template"]["spec"] == previous["spec"]["template"]["spec"]
    assert not any(row["kind"] == "DaemonSet" for row in stable)
    assert [r for r in stable if "NetworkPolicy" in r["kind"]] == [
        r for r in rendered if "NetworkPolicy" in r["kind"]
    ]

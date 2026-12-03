"""Offline checks for the two-rank vLLM deployment and its Gateway destination."""

import json
from pathlib import Path
import shlex
import shutil
import subprocess

import pytest
import yaml

from serving_runtime.cli import build_parser
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.backend import load_backend_config
from serving_runtime.target.pod_routes import ready_pod_routes
from serving_runtime.target.target import load_target
from tools.k8s_observation_feed import _reduce_pod, hubble_command

T = Path(__file__).resolve().parents[1] / "deploy/gpu-lab-t"


@pytest.fixture(scope="module")
def objects():
    if not shutil.which("kubectl"):
        pytest.skip("kubectl kustomize unavailable")
    output = subprocess.check_output(["kubectl", "kustomize", str(T)], text=True)
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(output)}


def test_ranks_use_the_same_engine_and_model_on_different_nodes(objects):
    target = load_target(T / "target.json")
    assert target.state == "ok"
    for rank, name, role in [(0, "serving-engine", "head"), (1, "serving-engine-worker", "worker")]:
        deployment = objects["Deployment", name]["spec"]
        pod = deployment["template"]["spec"]
        engine = next(c for c in pod["containers"] if c["name"] == "engine")
        env = {e["name"]: e for e in engine["env"]}
        args = engine["args"]
        assert deployment["replicas"] == 1 and pod["nodeSelector"]["byul.io/tp-role"] == role
        assert pod["nodeSelector"]["byul.io/engine-node"] == "true"
        terms = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        assert terms == [{"matchExpressions": [{"key": "byul.io/role", "operator": "DoesNotExist"}]}]
        assert engine["image"].endswith("@" + target.image_digest)
        assert engine["resources"]["limits"]["nvidia.com/gpu"] == "1"
        assert engine["command"] == ["vllm", "serve"]
        for flag, value in [("--tensor-parallel-size", "2"), ("--nnodes", "2"),
                            ("--distributed-executor-backend", "mp"), ("--node-rank", "$(TP_RANK)"),
                            ("--master-addr", "$(TP_MASTER)"), ("--master-port", "29501")]:
            assert args.count(flag) == 1 and args[args.index(flag) + 1] == value
        assert env["TP_RANK"]["value"] == str(rank)
        assert env["VLLM_HOST_IP"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
        model = next(v for v in pod["volumes"] if v["name"] == "model")
        assert model["hostPath"]["path"] == f"/srv/byul-t/models/{target.model_revision}"
        assert ("--headless" in args) == (rank == 1)
        if rank == 0:
            assert env["TP_MASTER"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
            assert engine["readinessProbe"]["httpGet"]["port"] == "http"
            assert any(c["name"] == "management-listener" for c in pod["containers"])
        else:
            assert env["TP_MASTER"]["value"] == "tp-head.serving-t.svc.cluster.local"
            assert len(pod["containers"]) == 1 and "readinessProbe" not in engine


def test_routing_and_discovery_select_only_the_ready_head(objects):
    target = load_target(T / "target.json")
    backend = load_backend_config(T / "backend.json")
    mounted = objects["ConfigMap", "serving-gateway-backend"]["data"]["backend.json"]
    assert json.loads(mounted) == json.loads((T / "backend.json").read_text())
    assert target.kubernetes.namespace == "serving-t"
    assert backend.target.host == backend.metrics_target.host == "serving-engine.serving-t.svc.cluster.local"
    selector = dict(target.kubernetes.selector)
    for name, port in [("serving-engine", 8000), ("serving-engine-management", 8001), ("tp-head", 29501)]:
        service = objects["Service", name]["spec"]
        assert service["selector"] == selector and service["ports"][0]["port"] == port
        assert service.get("publishNotReadyAddresses", False) == (name == "tp-head")
    assert objects["Service", "tp-head"]["spec"]["clusterIP"] == "None"
    targets = [name for (kind, name), obj in objects.items() if kind == "Deployment"
               and selector.items() <= obj["spec"]["template"]["metadata"]["labels"].items()]
    assert targets == ["serving-engine"]


def test_cilium_limits_both_directions_to_the_expected_peers(objects):
    policy = objects["CiliumNetworkPolicy", "env-t-engine"]
    assert policy["metadata"]["namespace"] == "serving-t"
    specs = {s["endpointSelector"]["matchLabels"]["byul.io/tp-role"]: s for s in policy["specs"]}
    head = specs["head"]["endpointSelector"]
    worker = specs["worker"]["endpointSelector"]
    for name, selector in [("serving-engine", head), ("serving-engine-worker", worker)]:
        labels = objects["Deployment", name]["spec"]["template"]["metadata"]["labels"]
        assert selector["matchLabels"] == {"app": labels["app"], "byul.io/tp-role": labels["byul.io/tp-role"]}
    dynamic = {"port": "32768", "endPort": 60999, "protocol": "TCP"}
    for name in ("serving-engine", "serving-engine-worker"):
        pod = objects["Deployment", name]["spec"]["template"]["spec"]
        assert pod["securityContext"]["sysctls"] == [
            {"name": "net.ipv4.ip_local_port_range", "value": f"{dynamic['port']} {dynamic['endPort']}"},
        ]
    rendezvous = {"port": "29501", "protocol": "TCP"}

    def rule(peer_key, selector, *ports):
        return {peer_key: [selector], "toPorts": [{"ports": list(ports)}]}

    gateway = {"matchLabels": {"app": "serving-gateway"}}
    observer = {"matchLabels": {"app": "serving-observer"}}
    dns = {"matchLabels": {"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns"}}
    assert specs["head"]["ingress"] == [
        rule("fromEndpoints", gateway, {"port": "8000", "protocol": "TCP"}),
        rule("fromEndpoints", observer, {"port": "8001", "protocol": "TCP"}),
        rule("fromEndpoints", worker, rendezvous, dynamic),
    ]
    assert specs["head"]["egress"] == [rule("toEndpoints", worker, dynamic)]
    assert specs["worker"]["ingress"] == [rule("fromEndpoints", head, dynamic)]
    assert specs["worker"]["egress"] == [
        rule("toEndpoints", head, rendezvous, dynamic),
        rule("toEndpoints", dns, {"port": "53", "protocol": "UDP"}, {"port": "53", "protocol": "TCP"}),
    ]


def test_split_gateway_consumes_the_t_target_and_its_own_storage(objects):
    target = load_target(T / "target.json")
    pod = objects["Deployment", "serving-gateway"]["spec"]["template"]["spec"]
    assert pod["nodeSelector"] == {"byul.io/role": "control"}
    gw, = pod["containers"]
    parsed = build_parser().parse_args(gw["args"])
    cfg = MVPConfig(data_dir=parsed.data_dir, **_options_from_args(parsed))
    assert cfg.kube_context == target.kubernetes.context and cfg.target_pod_route_port == 8000
    assert cfg.require_client_auth and cfg.run_id == cfg.observation_run_id == "byul-t-tp2"
    assert cfg.environment == cfg.observation_environment == "byul-t"
    assert any(e["name"] == "SERVING_RUNTIME_CACHE_SALT_KEY" and "secretKeyRef" in e["valueFrom"] for e in gw["env"])
    head = objects["Deployment", "serving-engine"]["spec"]["template"]["spec"]
    listener = next(c for c in head["containers"] if c["name"] == "management-listener")
    assert listener["image"] == gw["image"] and "@sha256:" in gw["image"]
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert all(v["hostPath"]["path"].startswith("/srv/byul-t/") for v in pod["volumes"] if "hostPath" in v)
    cm = volumes["backend-config"]["configMap"]["name"]
    assert ("ConfigMap", cm) in objects
    claim = volumes["runtime-data"]["persistentVolumeClaim"]["claimName"]
    journal_mount, = (m for m in gw["volumeMounts"] if m["name"] == "runtime-data")
    assert journal_mount["mountPath"] == gw["args"][gw["args"].index("--data-dir") + 1]
    assert not journal_mount.get("readOnly", False)
    pvc = objects["PersistentVolumeClaim", claim]
    assert pvc["spec"]["volumeName"] == "byul-t-journal" and pvc["spec"]["accessModes"] == ["ReadWriteOncePod"]
    pv = objects["PersistentVolume", pvc["spec"]["volumeName"]]["spec"]
    assert pv["claimRef"] == {"namespace": target.kubernetes.namespace, "name": claim}
    assert pv["storageClassName"] == pvc["spec"]["storageClassName"] == ""
    assert pv["capacity"] == pvc["spec"]["resources"]["requests"] == {"storage": "32Gi"}
    assert pv["accessModes"] == pvc["spec"]["accessModes"] and pv["persistentVolumeReclaimPolicy"] == "Retain"
    assert pv["local"] == {"path": "/srv/byul-journals/serving-t"}
    assert pv["nodeAffinity"]["required"]["nodeSelectorTerms"] == [{"matchExpressions": [
        {"key": "kubernetes.io/hostname", "operator": "In", "values": ["byul-s-control-worker"]},
        {"key": "byul.io/role", "operator": "In", "values": ["control"]},
    ]}]
    for (kind, _), obj in objects.items():
        if kind in {"Namespace", "PersistentVolume"}:
            assert "namespace" not in obj["metadata"]
        else:
            assert obj["metadata"]["namespace"] == target.kubernetes.namespace
        if kind in {"Deployment", "DaemonSet"}:
            spec = obj["spec"]["template"]["spec"]
            assert ("ServiceAccount", spec["serviceAccountName"]) in objects
            assert all("@sha256:" in c["image"] and "REPLACE" not in c["image"] for c in spec["containers"])
    agent = objects["DaemonSet", "byul-node-agent"]["spec"]["template"]["spec"]
    agent_vols = {v["name"]: v for v in agent["volumes"]}
    head_vols = {v["name"]: v for v in head["volumes"]}
    for name in ("model", "management-access"):
        assert agent_vols[name]["hostPath"] == head_vols[name]["hostPath"]


@pytest.mark.parametrize("head_ready, expected", [(True, ["head"]), (False, [])])
def test_snapshot_routes_only_a_ready_head_even_if_worker_is_ready(objects, head_ready, expected):
    target = load_target(T / "target.json")
    reduced = []
    for i, (name, role) in enumerate([("serving-engine", "head"), ("serving-engine-worker", "worker")], start=1):
        template = objects["Deployment", name]["spec"]["template"]
        pod = {
            "metadata": {"uid": f"00000000-0000-4000-8000-{i:012d}", "namespace": "serving-t",
                         "name": role, "labels": template["metadata"]["labels"]},
            "spec": {**template["spec"], "nodeName": f"gpu-{i}"},
            "status": {"phase": "Running", "podIP": f"10.42.0.{i}",
                       "conditions": [{"type": "Ready", "status": str(head_ready if role == "head" else True)}],
                       "containerStatuses": [{"name": "engine", "ready": True, "state": {"running": {}},
                                              "imageID": target.image_digest, "containerID": f"containerd://{i:064x}"}]},
        }
        reduced.append(_reduce_pod(pod, "engine"))
    routes = ready_pod_routes(reduced, namespace=target.kubernetes.namespace, selector=dict(target.kubernetes.selector),
                              container_name=target.kubernetes.container, image_digest=target.image_digest)
    assert [r.pod_name for r in routes] == expected


def test_observation_service_collects_successful_tp_traffic_and_uses_the_gateway_selector(objects):
    target = load_target(T / "target.json")
    text = (T / "observation-feed.conf").read_text().replace("\\\n", " ")
    args = shlex.split(next(line.removeprefix("ExecStart=") for line in text.splitlines()
                            if line.startswith("ExecStart=/")))
    assert args[args.index("--target-selector") + 1] == target.kubernetes.label_selector()
    assert args[args.index("--kube-context") + 1] == target.kubernetes.context
    ns = args[args.index("--target-namespace") + 1]
    assert ns == target.kubernetes.namespace and "--hubble-only" in args
    assert "--verdict" not in hubble_command(namespace=ns, include_forwarded="--include-forwarded" in args)
    gateway = objects["Deployment", "serving-gateway"]["spec"]["template"]["spec"]["containers"][0]
    path = args[args.index("--hubble-heartbeat-feed-path") + 1]
    assert f"hubble={path}" in gateway["args"]

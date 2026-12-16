#!/usr/bin/env python3
"""Render customer Gateway plus engine-node agent in the verified split-full shape."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
RENDERER = HERE / "render.py"
if not RENDERER.is_file():
    RENDERER = HERE / "runtime/deploy/gateway/customer/render.py"
SPEC = importlib.util.spec_from_file_location("byul_customer_render", RENDERER)
customer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(customer)
IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
PATHS = (
    "engine_code", "engine_management", "engine_gpu", "engine_audit", "engine_model",
    "control_management", "control_asset_report", "control_audit", "control_gpu",
    "control_approved", "control_relay_state",
)


def resource(kind, api, name, namespace, **extra):
    return {"apiVersion": api, "kind": kind,
            "metadata": {"name": name, "namespace": namespace}, **extra}


def render(base: dict, split: dict, *, stable_agent: bool = False) -> list[dict]:
    customer._validate(base)
    required = set(PATHS) | {"agent_image", "engine_node_selector", "engine_node_name"}
    if set(split) != required:
        raise ValueError(f"split keys differ: missing={sorted(required-set(split))}, extra={sorted(set(split)-required)}")
    if not IMAGE.fullmatch(split["agent_image"]):
        raise ValueError("agent_image must be pinned to a SHA-256 digest")
    if not customer._selector(split["engine_node_selector"]):
        raise ValueError("engine_node_selector must be explicit")
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", split["engine_node_name"]):
        raise ValueError("engine_node_name must be a Kubernetes node name")
    gateway_node = base["node_selector"].get("kubernetes.io/hostname")
    if not gateway_node or split["engine_node_selector"].get("kubernetes.io/hostname") != split["engine_node_name"]:
        raise ValueError("Gateway and engine selectors must name their separate nodes")
    if gateway_node == split["engine_node_name"]:
        raise ValueError("Gateway and engine nodes must differ")
    if any(not customer._absolute(split[key]) for key in PATHS):
        raise ValueError("all split host paths must be absolute canonical paths")
    observation_root = base["observation_host_path"]
    if (split["control_audit"] != observation_root + "/engine-audit"
            or split["control_gpu"] != observation_root + "/gpu-status"):
        raise ValueError("audit and GPU copies must be inside the shared observation root")
    resources = customer.render(base)
    config = next(row for row in resources if row["kind"] == "ConfigMap")
    deployment = next(row for row in resources if row["kind"] == "Deployment")
    text = config["data"]["node.toml"]
    settings = {
        "asset_manifest_path": "/etc/byul/approved/asset-manifest.json",
        "asset_report_path": "/var/lib/byul/asset-report/asset-report.json",
        "gpu_state_path": customer.OBSERVATION + "/gpu-status/gpu-state.json",
    }
    additions = "".join(f"{name} = {json.dumps(value)}\n" for name, value in settings.items())
    text = text.replace("\n[observation_feeds]\n", "\n" + additions + "\n[observation_feeds]\n", 1)
    text = text.replace("\n[observation_heartbeats]\n",
                        '\nmanagement_listener = "/var/lib/byul/management/access.jsonl"\n'
                        "\n[observation_heartbeats]\n", 1)
    text += 'management_listener = "/var/lib/byul/management/heartbeat.json"\n'
    config["data"]["node.toml"] = text
    # The rendered ConfigMap name includes its content hash; refresh the name
    # after adding the split inputs and update the Deployment reference.
    digest = hashlib.sha256(json.dumps(config["data"], sort_keys=True).encode()).hexdigest()[:16]
    config["metadata"]["name"] = "serving-gateway-config-" + digest
    pod = deployment["spec"]["template"]["spec"]
    for name, host, mount in (
        ("management-access", split["control_management"], "/var/lib/byul/management"),
        ("asset-report", split["control_asset_report"], "/var/lib/byul/asset-report"),
        ("approved", split["control_approved"], "/etc/byul/approved"),
    ):
        pod["volumes"].append({"name": name, "hostPath": {"path": host, "type": "Directory"}})
        pod["containers"][0]["volumeMounts"].append(
            {"name": name, "mountPath": mount, "readOnly": True})
    for volume in pod["volumes"]:
        if volume["name"] == "config":
            volume["configMap"]["name"] = config["metadata"]["name"]
    ns = base["namespace"]
    labels = {"app": "byul-node-agent"}
    agent_mounts = [("code", "engine_code", "/opt/byul/runtime"),
                    ("management", "engine_management", "/srv/serving/runtime/management-access"),
                    ("gpu", "engine_gpu", "/srv/serving/observation/gpu-status"),
                    ("audit", "engine_audit", "/srv/serving/observation/engine-audit"),
                    ("model", "engine_model", "/models")]
    agent_uid = base.get("agent_uid", 10005)
    agent_spec = {
        "serviceAccountName": "byul-node-agent", "automountServiceAccountToken": False,
        "enableServiceLinks": False, "nodeSelector": split["engine_node_selector"],
        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "NotIn",
                 "values": [gateway_node]}
            ]}]}}},
        "tolerations": [{"key": "nvidia.com/gpu", "operator": "Exists", "effect": "NoSchedule"}],
        "securityContext": {"runAsNonRoot": True, "runAsUser": agent_uid, "runAsGroup": agent_uid,
                            "supplementalGroups": [base.get("reader_gid", 10010)],
                            "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "agent", "image": split["agent_image"],
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["python", "-I", "-c", "import time; time.sleep(10**9)"],
                        "securityContext": {"allowPrivilegeEscalation": False,
                                            "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}},
                        "readinessProbe": {"exec": {"command": ["python", "-I", "-B",
                            "/opt/byul/runtime/tools/node_agent_reader.py", "check"]},
                            "periodSeconds": 30, "timeoutSeconds": 5},
                        "resources": {"requests": {"cpu": "20m", "memory": "32Mi"},
                                      "limits": {"memory": "128Mi"}},
                        "volumeMounts": [{"name": name, "mountPath": mount, "readOnly": True}
                                         for name, _, mount in agent_mounts]}],
        "volumes": [{"name": name, "hostPath": {"path": split[key], "type": "Directory"}}
                    for name, key, _ in agent_mounts],
    }
    agent_template = {"metadata": {"labels": labels}, "spec": agent_spec}
    if stable_agent:
        # Only the stable agent participates in the governing Service.
        stable_labels = {**labels, "byul.io/agent-controller": "statefulset"}
        agent_template["metadata"] = {"labels": stable_labels}
        resources.append(resource("Service", "v1", "byul-node-agent", ns,
                                  spec={"clusterIP": "None", "selector": stable_labels,
                                        "ports": [{"name": "identity", "port": 80}]}))
        agent = resource("StatefulSet", "apps/v1", "byul-node-agent", ns,
                         spec={"serviceName": "byul-node-agent", "replicas": 1,
                               "selector": {"matchLabels": stable_labels}, "template": agent_template})
    else:
        agent = resource("DaemonSet", "apps/v1", "byul-node-agent", ns,
                         spec={"selector": {"matchLabels": labels}, "template": agent_template,
                               "updateStrategy": {"type": "RollingUpdate"}})
    resources.extend([
        resource("ServiceAccount", "v1", "byul-node-agent", ns,
                 automountServiceAccountToken=False),
        agent,
        resource("NetworkPolicy", "networking.k8s.io/v1", "byul-node-agent-deny-all", ns,
                 spec={"podSelector": {"matchLabels": labels},
                       "policyTypes": ["Ingress", "Egress"]}),
        resource("CiliumNetworkPolicy", "cilium.io/v2", "byul-node-agent-deny-all", ns,
                 spec={"endpointSelector": {"matchLabels": labels},
                       "ingressDeny": [{"fromEntities": ["all"]}],
                       "egressDeny": [{"toEntities": ["all"]}]}),
    ])
    return resources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("customer_values", type=Path)
    parser.add_argument("split_values", type=Path)
    parser.add_argument("--stable-agent", action="store_true",
                        help="render one named StatefulSet agent for existing single-Pod authorization")
    args = parser.parse_args()
    for item in render(json.loads(args.customer_values.read_text()),
                       json.loads(args.split_values.read_text()), stable_agent=args.stable_agent):
        print("---")
        print(json.dumps(item, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

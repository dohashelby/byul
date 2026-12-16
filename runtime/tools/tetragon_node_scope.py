"""Classify Kubernetes nodes before collecting per-node Tetragon evidence."""

import json
import os
import re


def sensor_container():
    name = os.environ.get("BYUL_TETRAGON_CONTAINER", "tetragon")
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", name):
        raise ValueError("invalid Tetragon container name")
    return name


def node_readiness(run, context):
    response = run(["kubectl", "--context", context, "get", "nodes", "-o", "json"])
    if response.returncode:
        raise ValueError("Kubernetes nodes could not be queried")
    nodes = {}
    for node in json.loads(response.stdout)["items"]:
        name = node["metadata"]["name"]
        conditions = node.get("status", {}).get("conditions", [])
        nodes[name] = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
    if not nodes:
        raise ValueError("Kubernetes nodes are missing")
    return nodes


def engine_nodes(run, context, namespace, label="app=serving-engine"):
    response = run(["kubectl", "--context", context, "-n", namespace, "get", "pods", "-l", label, "-o", "json"])
    if response.returncode:
        raise ValueError("engine pods could not be queried")
    return {
        pod.get("spec", {}).get("nodeName")
        for pod in json.loads(response.stdout)["items"]
        if not pod.get("metadata", {}).get("deletionTimestamp")
        and pod.get("status", {}).get("phase") not in {"Succeeded", "Failed"}
        and pod.get("spec", {}).get("nodeName")
    }

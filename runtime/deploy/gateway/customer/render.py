#!/usr/bin/env python3
"""Render customer Gateway resources as a Kubernetes YAML stream."""

import argparse
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import sys


# Both the standalone renderer and the split renderer use the staged source.
if not __package__:
    _runtime_src = str(Path(__file__).resolve().parents[3] / "src")
    if _runtime_src not in sys.path:
        sys.path.insert(0, _runtime_src)

from serving_runtime.config.config import snapshot_poll_settings


NAME = "serving-gateway"
CONFIG = "/etc/byul/config"
BUNDLES = "/etc/byul/bundles"
AUTH = "/etc/byul/auth"
TLS = "/etc/byul/tls"
JOURNAL = "/var/lib/byul/journals"
OBSERVATION = "/srv/serving/observation"
CAPACITY_FIELDS = {
    "max_concurrent_requests", "max_connections", "relay_timeout_s", "stream_idle_timeout_s",
    "request_deadline_s", "request_header_timeout_s", "request_body_timeout_s", "stream_liveness_interval_s",
    "status_timeout_s", "fair_queue_wait_s", "fair_queue_max_waiting", "retention_interval_s",
    "collector_interval_s", "collector_stale_after_s", "asset_interval_s", "target_snapshot_interval_s",
}
IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")
SCOPE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def pinned_image(value):
    return isinstance(value, str) and IMAGE.fullmatch(value) is not None and not value.endswith("0" * 64)


def _absolute(path):
    return (
        isinstance(path, str) and path.startswith("/") and path != "/"
        and str(PurePosixPath(path)) == path and ".." not in PurePosixPath(path).parts
    )


def _selector(value):
    return isinstance(value, dict) and value and all(
        isinstance(key, str) and key and isinstance(label, str) and label for key, label in value.items()
    )


def _validate(values):
    required = {
        "namespace", "gateway_image", "node_selector", "engine", "tls_secret", "auth_secret",
        "client_namespace", "client_labels", "bundle_root", "journal", "observation_host_path", "kube_context",
    }
    optional = {
        "runtime_uid", "agent_uid", "reader_gid", "gateway_port", "inference_port",
        "direct_engine_pod_port", "capacity", "tolerations", "resources",
        "observation_scope", "cache_salt_secret", "phase_timeline", "backend_credential_secret", "retention_hold",
    }
    if not isinstance(values, dict) or required - values.keys() or values.keys() - required - optional:
        raise ValueError("customer settings fields do not match the template")
    ports = (values.get("gateway_port", 8080), values.get("inference_port", 9443))
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or ports[0] == ports[1]:
        raise ValueError("expected distinct unprivileged Gateway and inference ports")
    ids = (values.get("runtime_uid", 10000), values.get("agent_uid", 10005), values.get("reader_gid", 10010))
    if any(type(n) is not int or not 0 < n < 2**31 for n in ids) or len(set(ids)) != len(ids):
        raise ValueError("runtime_uid, agent_uid and reader_gid must be distinct non-root IDs")
    for field in ("namespace", "auth_secret", "tls_secret", "client_namespace", "cache_salt_secret", "backend_credential_secret"):
        if field not in values:
            continue
        value = values[field]
        if not isinstance(value, str) or len(value) > 63 or not DNS_LABEL.fullmatch(value):
            raise ValueError(f"{field} must be a Kubernetes DNS label")
    secret_names = [values[field] for field in ("auth_secret", "tls_secret", "cache_salt_secret", "backend_credential_secret") if field in values]
    if len(set(secret_names)) != len(secret_names):
        raise ValueError("auth, TLS and cache salt require separate Secrets")
    if not pinned_image(values["gateway_image"]):
        raise ValueError("gateway_image must use a nonzero immutable SHA-256 digest")
    if not _selector(values["node_selector"]) or not _selector(values["client_labels"]):
        raise ValueError("node_selector and client_labels require explicit labels")
    tolerations = values.get("tolerations", [])
    if not isinstance(tolerations, list) or any(not isinstance(item, dict) for item in tolerations):
        raise ValueError("tolerations must be a Kubernetes toleration list")
    resources = values.get("resources", {})
    if not isinstance(resources, dict) or resources.keys() - {"requests", "limits"}:
        raise ValueError("resources must contain Kubernetes requests or limits")
    engine = values["engine"]
    if not isinstance(engine, dict) or engine.get("kind") not in ("vllm", "sglang"):
        raise ValueError("engine.kind must be vllm or sglang")
    if not isinstance(engine.get("base_url"), str) or not _selector(engine.get("model_map")):
        raise ValueError("engine requires base_url and model_map")
    if "backend_credential_secret" in values and "credential" in engine:
        raise ValueError("backend_credential_secret and engine.credential are mutually exclusive")
    if {"schema_version", "timeouts"} & engine.keys():
        raise ValueError("use capacity for timeouts; the backend schema is set by the renderer")
    if not _absolute(values["bundle_root"]):
        raise ValueError("bundle_root must be an absolute host directory")
    journal = values["journal"]
    if not isinstance(journal, dict) or set(journal) not in (
        {"host_path"}, {"existing_pvc"}, {"existing_pvc", "pvc_subpath"},
    ):
        raise ValueError("journal requires host_path or existing_pvc with an optional pvc_subpath")
    if "host_path" in journal and not _absolute(journal["host_path"]):
        raise ValueError("journal.host_path must be an absolute host directory")
    if "existing_pvc" in journal and (
        not isinstance(journal["existing_pvc"], str) or not DNS_LABEL.fullmatch(journal["existing_pvc"])
    ):
        raise ValueError("journal.existing_pvc must be an existing Kubernetes claim name")
    if "pvc_subpath" in journal and (
        not isinstance(journal["pvc_subpath"], str) or len(journal["pvc_subpath"]) > 63
        or not DNS_LABEL.fullmatch(journal["pvc_subpath"])
    ):
        raise ValueError("journal.pvc_subpath must be a single directory name using a DNS label")
    observation = values["observation_host_path"]
    if not _absolute(observation):
        raise ValueError("observation_host_path must be an absolute host directory")
    host_paths = list(filter(None, (values["bundle_root"], journal.get("host_path"), observation)))
    for i, path in enumerate(host_paths):
        for other in host_paths[i + 1:]:
            if PurePosixPath(path).is_relative_to(other) or PurePosixPath(other).is_relative_to(path):
                raise ValueError("bundle, journal and observation host directories must be separate")
    context, port = values["kube_context"], values.get("direct_engine_pod_port")
    if not isinstance(context, str) or not context.strip():
        raise ValueError("kube_context must be a nonempty context name")
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("direct_engine_pod_port must be a TCP port")
    scope = values.get("observation_scope")
    if scope is not None and (
        not isinstance(scope, dict) or scope.keys() != {"environment", "run_id"}
        or not all(isinstance(value, str) and SCOPE_ID.fullmatch(value) for value in scope.values())
    ):
        raise ValueError("observation_scope requires valid environment and run_id identifiers")
    if "phase_timeline" in values and type(values["phase_timeline"]) is not bool:
        raise ValueError("phase_timeline must be a boolean")
    if "retention_hold" in values and type(values["retention_hold"]) is not bool:
        raise ValueError("retention_hold must be a boolean")
    capacity = values.get("capacity", {})
    if not isinstance(capacity, dict) or capacity.keys() - CAPACITY_FIELDS:
        raise ValueError("unsupported capacity setting")
    for key, value in capacity.items():
        if key == "fair_queue_wait_s":
            if type(value) not in (int, float) or not 0 <= value <= 60:
                raise ValueError(f"{key} must be between 0 and 60 seconds")
            continue
        if key == "fair_queue_max_waiting":
            if type(value) is not int or value < 0:
                raise ValueError(f"{key} must be a non-negative integer")
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError(f"{key} must be a finite positive number")
        if key.startswith("max_") and type(value) is not int:
            raise ValueError(f"{key} must be a positive integer")
        if key == "stream_liveness_interval_s" and value < 0.1:
            raise ValueError("stream_liveness_interval_s must be at least 0.1 seconds")
    snapshot_poll_settings(capacity)
    return ports


def _resource(kind, version, name, namespace, **fields):
    return {"apiVersion": version, "kind": kind, "metadata": {"name": name, "namespace": namespace}, **fields}


def _mount(name, path, *, read_only=True):
    return {"name": name, "mountPath": path, "readOnly": read_only}


def _directory(name, path):
    return {"name": name, "hostPath": {"path": path, "type": "Directory"}}


def render(values):
    gateway_port, inference_port = _validate(values)
    runtime_uid = values.get("runtime_uid", 10000)
    namespace = values["namespace"]
    labels = {"app": NAME}
    engine = {"schema_version": "runtime-backend/1.0", **values["engine"]}
    kv_metrics = {
        "vllm": ("vllm:kv_cache_usage_perc", "https://docs.vllm.ai/en/v0.34.0/usage/metrics/"),
        "sglang": ("sglang:token_usage",
                   "https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/observability/metrics_collector.py"),
    }
    if engine["kind"] in kv_metrics:
        metric, reference = kv_metrics[engine["kind"]]
        engine.setdefault("metrics_url", engine["base_url"].rstrip("/") + "/metrics")
        engine["metrics_map"] = {
            "kv_cache_usage": {
                "metric": metric, "type": "gauge", "unit": "ratio",
                "source_doc": reference, "verified": False,
            },
            **engine.get("metrics_map", {}),
        }
    capacity = values.get("capacity", {}).copy()
    status_timeout = capacity.pop("status_timeout_s", None)
    if status_timeout is not None:
        engine["timeouts"] = {"status_timeout_s": status_timeout}
    options = {
        "backend": engine["kind"], "backend_config_path": CONFIG + "/backend.json",
        "policy_bundle_path": BUNDLES + "/current", "revocations_path": BUNDLES + "/revocations.json",
        "auth_config_path": AUTH + "/auth.json",
        "gateway_port": gateway_port, "inference_port": inference_port,
        "inference_tls_cert": TLS + "/tls.crt", "inference_tls_key": TLS + "/tls.key",
        "data_dir": JOURNAL, "kube_context": values["kube_context"],
        "target_pod_snapshot": OBSERVATION + "/target-pods.json",
        "engine_receipts_path": OBSERVATION + "/engine-receipts/engine-receipts.json",
        "engine_audit_dir": OBSERVATION + "/engine-audit",
        "tetragon_identities_path": OBSERVATION + "/tetragon-identities.json",
        "tetragon_state_path": OBSERVATION + "/tetragon-status/tetragon-state.json", **capacity,
    }
    volumes = [
        _directory("bundles", values["bundle_root"]),
        {"name": "auth", "secret": {"secretName": values["auth_secret"], "defaultMode": 0o440,
                                    "items": [{"key": "auth.json", "path": "auth.json"}]}},
        {"name": "tls", "secret": {"secretName": values["tls_secret"], "defaultMode": 0o440,
                                   "items": [{"key": name, "path": name} for name in ("tls.crt", "tls.key")]}},
    ]
    journal = values["journal"]
    if "host_path" in journal:
        volumes.append(_directory("journal", journal["host_path"]))
    else:
        volumes.append({"name": "journal", "persistentVolumeClaim": {"claimName": journal["existing_pvc"]}})
    journal_mount = _mount("journal", JOURNAL, read_only=False)
    if "pvc_subpath" in journal:
        journal_mount["subPath"] = journal["pvc_subpath"]
    mounts = [_mount("config", CONFIG), _mount("bundles", BUNDLES), _mount("auth", AUTH), _mount("tls", TLS),
              journal_mount, _mount("tmp", "/tmp", read_only=False)]
    if credential_secret := values.get("backend_credential_secret"):
        credential_dir = "/etc/byul/backend-credential"
        volumes.append({"name": "backend-credential", "secret": {
            "secretName": credential_secret, "defaultMode": 0o440,
            "items": [{"key": "token", "path": "token"}],
        }})
        mounts.append(_mount("backend-credential", credential_dir))
        engine["credential"] = {"file": credential_dir + "/token"}
    volumes.append(_directory("observation", values["observation_host_path"]))
    mounts.append(_mount("observation", OBSERVATION))
    if values.get("retention_hold"):
        options["retention_hold_path"] = JOURNAL + "/retention-hold.json"
    if values.get("phase_timeline"):
        options["observation_timeline_path"] = OBSERVATION + "/phase-timeline.json"
    if values.get("direct_engine_pod_port") is not None:
        options["target_pod_route_port"] = values["direct_engine_pod_port"]
    if scope := values.get("observation_scope"):
        options.update(scope)
        options.update({f"observation_{key}": value for key, value in scope.items()})

    config_text = "".join(f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in options.items())
    for table, suffix in (("observation_feeds", ".jsonl"), ("observation_heartbeats", ".heartbeat.json")):
        config_text += f"\n[{table}]\n"
        for component in ("hubble", "tetragon"):
            config_text += f'{component} = "{OBSERVATION}/{component}{suffix}"\n'
    data = {"node.toml": config_text, "backend.json": json.dumps(engine, indent=2) + "\n"}
    config_hash = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    config_name = f"{NAME}-config-{config_hash[:16]}"
    volumes.extend([{"name": "config", "configMap": {"name": config_name}}, {"name": "tmp", "emptyDir": {}}])
    probe = f"import socket; socket.create_connection(('127.0.0.1', {options['gateway_port']}), timeout=0.5).close()"
    containers = [{
        "name": "gateway", "image": values["gateway_image"], "imagePullPolicy": "IfNotPresent",
        "args": ["serve", "--config", CONFIG + "/node.toml"],
        "ports": [{"name": "inference-https", "containerPort": options["inference_port"]}],
        "securityContext": {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        },
        "readinessProbe": {"exec": {"command": ["python3", "-I", "-S", "-c", probe]}, "periodSeconds": 2},
        "volumeMounts": mounts,
    }]
    if salt_secret := values.get("cache_salt_secret"):
        containers[0]["env"] = [{
            "name": "SERVING_RUNTIME_CACHE_SALT_KEY",
            "valueFrom": {"secretKeyRef": {"name": salt_secret, "key": "cache_salt_key"}},
        }]
    if values.get("resources"):
        containers[0]["resources"] = values["resources"]
    pod = {
        "terminationGracePeriodSeconds": 35,
        "nodeSelector": values["node_selector"], "automountServiceAccountToken": False, "enableServiceLinks": False,
        "securityContext": {
            "runAsNonRoot": True, "runAsUser": runtime_uid, "runAsGroup": runtime_uid, "fsGroup": runtime_uid,
            "supplementalGroups": [values.get("reader_gid", 10010)], "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": containers, "volumes": volumes,
    }
    if "pvc_subpath" in journal:
        # Keep kubelet from widening the pre-provisioned private journal directory and its files.
        pod["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
    if values.get("tolerations"):
        pod["tolerations"] = values["tolerations"]
    peer = {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": values["client_namespace"]}},
        "podSelector": {"matchLabels": values["client_labels"]},
    }
    return [
        _resource("NetworkPolicy", "networking.k8s.io/v1", NAME + "-customer-inference", namespace,
                  spec={"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress"],
                        "ingress": [{"from": [peer], "ports": [{"port": options["inference_port"], "protocol": "TCP"}]}]}),
        _resource("ConfigMap", "v1", config_name, namespace, immutable=True, data=data),
        _resource("Deployment", "apps/v1", NAME, namespace,
                  spec={"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": labels},
                        "template": {"metadata": {"labels": labels}, "spec": pod}}),
        _resource("Service", "v1", NAME + "-inference", namespace,
                  spec={"type": "ClusterIP", "selector": labels,
                        "ports": [{"name": "https", "port": 443, "targetPort": "inference-https"}]}),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("values", type=Path, help="customer deployment settings JSON")
    args = parser.parse_args()
    try:
        for resource in render(json.loads(args.values.read_text())):
            print("---")
            # JSON objects are valid YAML documents. Each resource is emitted separately for kubectl.
            print(json.dumps(resource, indent=2, ensure_ascii=False))
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()

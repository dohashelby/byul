"""Render the selected held programs on existing, explicitly approved volumes."""

from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_routes import EXTERNAL


_ROOT = "/guard-lifecycle"
_NAMES = {"engine": "serving-engine", "gateway": "serving-gateway"}
_VOLUMES = {"engine": "guard-sensor-data", "gateway": "runtime-data"}
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}")


def prepare_req03_deployment(inputs, holds, env):
    """Produce previews only, from the exact approved existing workload and route documents."""
    if type(inputs) is not dict or set(inputs) != {"engine", "gateway", "route"} or set(holds) != set(_NAMES):
        raise ValueError("SGLANG_REQ03_DEPLOYMENT_INPUTS_REQUIRED")
    route = _approved_document(inputs["route"])
    if (type(route) is not dict or set(route) != {"namespace", "external_probe", "gateway_port", "ingress_container",
                                               "ingress_container_sha256", "upstream"}
            or route["namespace"] != "serving-lab" or route["upstream"] != "http://127.0.0.1:8080"
            or type(route["gateway_port"]) is not int or not 1024 <= route["gateway_port"] <= 65535
            or type(route["external_probe"]) is not dict
            or set(route["external_probe"]) != {"namespace", "pod", "container"}
            or any(type(value) is not str or re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", value) is None
                   for value in route["external_probe"].values())):
        raise ValueError("SGLANG_REQ03_APPROVED_EXTERNAL_ROUTE_REQUIRED")
    manifests, mounts = {}, {}
    for role, (ticket, source) in holds.items():
        doc = _approved_document(inputs[role])
        manifests[role], mounts[role] = _overlay(role, doc, ticket, sha256_hex(source), env, route)
    return manifests, {"schema": "guard-sglang-req03-owned-deployment-preview/1",
                       "source_sha256": {key: value["sha256"] for key, value in inputs.items()},
                       "rendered_sha256": {key: sha256_hex(canonical_json(body)) for key, body in manifests.items()},
                       "mounts": mounts, "route": route, "deployed": False, "reachability_verified": False}


def _approved_document(item):
    if (type(item) is not dict or set(item) != {"raw", "sha256"} or type(item["raw"]) is not bytes
            or not item["raw"] or len(item["raw"]) > 131072 or sha256_hex(item["raw"]) != item["sha256"]):
        raise ValueError("SGLANG_REQ03_APPROVED_DEPLOYMENT_BYTES_CHANGED")
    return strict_json(item["raw"], limit=131072)


def _overlay(role, document, ticket, source_sha, env, route):
    manifest = deepcopy(document)
    try:
        spec = manifest["spec"]
        pod = spec["template"]["spec"]
        containers = pod["containers"]
        selected, = [c for c in containers if c["name"] == role]
        volume, = [v for v in pod["volumes"] if v["name"] == _VOLUMES[role]]
        mounts = selected["volumeMounts"]
        uid = selected.get("securityContext", {}).get("runAsUser", pod["securityContext"]["runAsUser"])
        if (manifest["kind"] != "Deployment" or manifest["metadata"]["name"] != _NAMES[role]
                or manifest["metadata"]["namespace"] != "serving-lab" or spec["replicas"] != 1
                or spec["strategy"] != {"type": "Recreate"} or pod["automountServiceAccountToken"] is not False
                or type(uid) is not int or uid <= 0 or pod.get("hostNetwork", False) is not False
                or not _IMAGE.fullmatch(selected["image"])
                or not {"persistentVolumeClaim", "hostPath"} & volume.keys()
                or sha256_hex(canonical_json(selected["args"])) != ticket["argv_sha256"]
                or ticket["role"] != role or not re.fullmatch("[0-9a-f]{32}", ticket["id"])):
            raise ValueError
        if role == "engine":
            if selected["image"] != env.engine.image_digest:
                raise ValueError
            existing = [m for m in mounts if m["mountPath"] in {_ROOT, _ROOT + "/data"}]
            if not any(m["mountPath"] == _ROOT + "/data" and m["name"] == _VOLUMES[role]
                       and m.get("readOnly", False) is False for m in existing):
                raise ValueError
        else:
            ingress, = [c for c in containers if c["name"] == route["ingress_container"] and c["name"] != role]
            if (pod["serviceAccountName"] != "gateway" or any(m["mountPath"] == _ROOT for m in mounts)
                    or not _IMAGE.fullmatch(ingress["image"])
                    or sha256_hex(canonical_json(ingress)) != route["ingress_container_sha256"]
                    or not any(p.get("containerPort") == route["gateway_port"] and p.get("protocol", "TCP") == "TCP"
                               for p in ingress.get("ports", []))):
                raise ValueError
        reserved = [m["mountPath"] for m in mounts if m["mountPath"].startswith(_ROOT + "/")]
        if any(path != _ROOT + "/data" for path in reserved):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_REQ03_APPROVED_CURRENT_WORKLOAD_UNSUPPORTED") from None
    subpath = "req03-" + role + "-" + ticket["id"]
    selected["volumeMounts"] = [m for m in mounts if m["mountPath"] not in {_ROOT, _ROOT + "/data"}]
    selected["volumeMounts"].append({"name": _VOLUMES[role], "mountPath": _ROOT, "subPath": subpath})
    selected["command"] = ["python3", _ROOT + "/req03-held.py"]
    return manifest, {"volume_name": _VOLUMES[role], "subpath": subpath, "uid": uid, "root_mode": "0700",
                      "data_mode": "0700", "program_mode": "0600", "program_sha256": source_sha}


def verify_selected_external_route(routes, receipt):
    """Keep the actual reachability check on the existing bound external Pod."""
    route = receipt["route"]
    external, gateway = (routes.binding[key] for key in ("external_probe", "gateway"))
    if (any(external[k] != v for k, v in route["external_probe"].items())
            or gateway["namespace"] != route["namespace"] or routes.gateway.port != route["gateway_port"]):
        raise ValueError("SGLANG_REQ03_APPROVED_EXTERNAL_ROUTE_CHANGED")
    gateway_doc = routes.base._call(["--namespace=" + gateway["namespace"], "get", "pod", gateway["pod"], "-o", "json"])
    try:
        ingress, = [c for c in gateway_doc["spec"]["containers"] if c["name"] == route["ingress_container"]]
    except (KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_REQ03_APPROVED_EXTERNAL_ROUTE_CHANGED") from None
    if (gateway_doc["metadata"]["uid"] != gateway["pod_uid"]
            or sha256_hex(canonical_json(ingress)) != route["ingress_container_sha256"]):
        raise ValueError("SGLANG_REQ03_APPROVED_EXTERNAL_ROUTE_CHANGED")
    row, = routes(EXTERNAL, [{"id": "req03-gateway-ready", "method": "TCP", "mode": "tcp",
                              "url": routes.gateway.geturl()}], 3)
    if row["outcome"] != "connected":
        raise ValueError("SGLANG_REQ03_APPROVED_GATEWAY_PROBE_PATH_UNAVAILABLE")


def verify_selected_mounts(routes, receipt):
    for role, expected in receipt["mounts"].items():
        binding = routes.binding[role]
        doc = routes.base._call(["--namespace=" + binding["namespace"], "get", "pod", binding["pod"], "-o", "json"])
        try:
            spec = doc["spec"]
            container, = [c for c in spec["containers"] if c["name"] == role]
            mount, = [m for m in container["volumeMounts"] if m["mountPath"] == _ROOT]
            uid = container.get("securityContext", {}).get("runAsUser", spec["securityContext"]["runAsUser"])
            if (doc["metadata"]["uid"] != binding["pod_uid"] or uid != expected["uid"]
                    or mount["name"] != expected["volume_name"] or mount["subPath"] != expected["subpath"]
                    or mount.get("readOnly", False) is not False
                    or container["command"] != ["python3", _ROOT + "/req03-held.py"]):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError("SGLANG_REQ03_CURRENT_PRIVATE_MOUNT_CHANGED") from None

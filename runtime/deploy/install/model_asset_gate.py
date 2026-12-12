"""Render an init gate over an approved, read-only engine model mount."""

from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path, PurePosixPath
import re


NAME = "check-approved-model"
MANIFEST_DIR = "/etc/byul/model-approval"


def render(deployment, *, image, config_map, manifest_sha256):
    if not re.fullmatch(r"[^\s@]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("use a pinned verification image digest")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", config_map):
        raise ValueError("invalid approval ConfigMap name")
    if not re.fullmatch(r"[a-f0-9]{64}", manifest_sha256):
        raise ValueError("specify the reviewed manifest digest")
    if deployment.get("kind") != "Deployment" or deployment.get("apiVersion") != "apps/v1":
        raise ValueError("expected an apps/v1 Deployment")
    result = deepcopy(deployment)
    spec = result["spec"]["template"]["spec"]
    engine, = [c for c in spec["containers"] if c["name"] == "engine"]
    mount, = [m for m in engine["volumeMounts"] if m["mountPath"] == "/models"]
    if mount.get("readOnly") is not True or "subPathExpr" in mount:
        raise ValueError("the engine model mount must be read-only with a fixed path")
    model_path = PurePosixPath(mount["mountPath"])
    if any(PurePosixPath(other["mountPath"]).is_relative_to(model_path)
           for other in engine["volumeMounts"] if other is not mount):
        raise ValueError("another engine mount overlaps the verified model tree")
    volumes = spec["volumes"]
    if sum(v["name"] == mount["name"] for v in volumes) != 1:
        raise ValueError("model volume does not match the engine mount")
    initializers = spec.setdefault("initContainers", [])
    peers = spec["containers"] + [item for item in initializers if item.get("restartPolicy") == "Always"]
    if any(other["name"] == mount["name"] and other.get("readOnly") is not True
           for peer in peers for other in peer.get("volumeMounts", [])):
        raise ValueError("a running container has a writable mount of the model volume")
    if any(v["name"] == NAME for v in volumes) or any(i["name"] == NAME for i in initializers):
        raise ValueError("deployment already uses the model gate name")
    volumes.append({"name": NAME, "configMap": {
        "name": config_map, "items": [{"key": "manifest.json", "path": "manifest.json"}],
    }})
    security = {
        "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]},
        "runAsNonRoot": True, "readOnlyRootFilesystem": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    for key in ("runAsUser", "runAsGroup"):
        identity = engine.get("securityContext", {}).get(key, spec.get("securityContext", {}).get(key))
        if type(identity) is int and identity > 0:
            security[key] = identity
    initializers.append({
        "name": NAME, "image": image, "securityContext": security,
        "args": ["assets", "verify", "--manifest", MANIFEST_DIR + "/manifest.json",
                 "--manifest-sha256", manifest_sha256, "--root", "/models"],
        "volumeMounts": [deepcopy(mount), {"name": NAME, "mountPath": MANIFEST_DIR, "readOnly": True}],
    })
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--config-map", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        document = render(json.loads(args.deployment.read_text()), image=args.image,
                          config_map=args.config_map, manifest_sha256=args.manifest_sha256)
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(document, indent=2))


if __name__ == "__main__":
    main()

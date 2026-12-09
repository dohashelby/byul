"""Render an engine Pod template patch for the approved Tetragon-only comparison."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


AUDIT_VOLUMES = {"byul-audit-plugin", "byul-audit-tmp", "engine-audit"}
STRIPPED_ENV = {"VLLM_PLUGINS": (",", "byul_audit"), "PYTHONPATH": (":", "/opt/byul-audit-plugin")}


def engine_env_without_audit(items):
    for item in items:
        name = item["name"]
        if name.startswith("BYUL_AUDIT_"):
            continue
        if name in STRIPPED_ENV:
            separator, removed = STRIPPED_ENV[name]
            if "value" not in item:
                raise ValueError("ENGINE_PLUGIN_ENV_NOT_LITERAL")
            kept = [value for value in item["value"].split(separator) if value != removed]
            if not kept:
                continue
            item = {**item, "value": separator.join(kept)}
        yield item


def build_patch(deployment, engine_name):
    pod = deepcopy(deployment["spec"]["template"]["spec"])
    init = pod.get("initContainers", [])
    audit = [item for item in init if item["name"] == "install-byul-audit"]
    if len(audit) != 1 or any(item["name"] == "install-byul-lab" for item in init):
        raise ValueError("EXPECTED_PRODUCT_AUDIT_OVERLAY")
    engines = [item for item in pod["containers"] if item["name"] == engine_name]
    if len(engines) != 1:
        raise ValueError("EXPECTED_ONE_BENCHMARK_ENGINE")
    engine = engines[0]
    engine["env"] = list(engine_env_without_audit(engine.get("env", [])))
    engine["volumeMounts"] = [
        item for item in engine.get("volumeMounts", []) if item["name"] not in AUDIT_VOLUMES
    ]
    pod["initContainers"] = [item for item in init if item["name"] != "install-byul-audit"]
    if any(item["name"] in AUDIT_VOLUMES
           for container in [*pod["initContainers"], *pod["containers"]]
           for field in ("volumeMounts", "volumeDevices") for item in container.get(field, [])):
        raise ValueError("AUDIT_VOLUME_USED_BY_ANOTHER_CONTAINER")
    pod["volumes"] = [item for item in pod.get("volumes", []) if item["name"] not in AUDIT_VOLUMES]
    return [
        {"op": "test", "path": "/metadata/resourceVersion", "value": deployment["metadata"]["resourceVersion"]},
        {"op": "replace", "path": "/spec/template/spec", "value": pod},
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", required=True, type=Path, help="approved benchmark Deployment JSON")
    parser.add_argument("--engine-container", required=True)
    args = parser.parse_args(argv)
    try:
        patch = build_patch(json.loads(args.deployment.read_bytes()), args.engine_container)
    except (OSError, ValueError, TypeError, KeyError) as error:
        code = str(error) if str(error).isupper() else "INVALID_BENCHMARK_DEPLOYMENT"
        print(code, file=sys.stderr)
        return 1
    print(json.dumps(patch))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

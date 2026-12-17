"""Apply and verify the frozen engine audit release during a customer rollout."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple


INIT = "install-byul-audit"
PIN = "BYUL_AUDIT_PLUGIN_SHA256"
RECEIPT = "BYUL_AUDIT_WHEEL_SHA256="
SHA = r"[0-9a-f]{64}"
INSTALL = """
import glob, hashlib, os, subprocess, sys
wheels = glob.glob("/opt/serving-runtime/dist/serving_runtime-*.whl")
if len(wheels) != 1:
    raise SystemExit("AUDIT_WHEEL_COUNT_MISMATCH")
with open(wheels[0], "rb") as wheel:
    actual = hashlib.file_digest(wheel, "sha256").hexdigest()
if actual != os.environ["BYUL_AUDIT_PLUGIN_SHA256"]:
    raise SystemExit("AUDIT_WHEEL_SHA256_MISMATCH")
subprocess.check_call([
    sys.executable, "-m", "pip", "install", "--no-index", "--no-deps",
    "--no-cache-dir", "--no-compile", "--upgrade", "--target", "/opt/byul-audit-plugin", wheels[0],
])
with open("/dev/termination-log", "w") as receipt:
    receipt.write("BYUL_AUDIT_WHEEL_SHA256=" + actual)
""".strip()


class Release(NamedTuple):
    deployment: str
    container: str
    image: str
    image_id: str
    wheel_sha256: str


def load_release(path):
    release = Release(**json.loads(path.read_bytes()))
    for name in (release.deployment, release.container):
        if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?", name):
            raise ValueError("INVALID_ENGINE_AUDIT_TARGET")
    if (not re.fullmatch(r"[^\s@]+@sha256:" + SHA, release.image)
            or not re.fullmatch("sha256:" + SHA, release.image_id)
            or not re.fullmatch(SHA, release.wheel_sha256)):
        raise ValueError("INVALID_ENGINE_AUDIT_RELEASE_PIN")
    return release


def named(items, name):
    found = [item for item in items if item.get("name") == name]
    if len(found) != 1:
        raise ValueError(f"EXPECTED_ONE_ENGINE_CONTAINER:{name}")
    return found[0]


def refresh_patch(deployment, release):
    pod = deployment["spec"]["template"]["spec"]
    named(pod.get("initContainers", []), INIT)
    named(pod["containers"], release.container)
    if any(item.get("name") == "install-byul-lab" for item in pod.get("initContainers", [])):
        raise ValueError("LAB_OVERLAY_PRESENT")
    env = [{"name": PIN, "value": release.wheel_sha256}]
    return {
        "metadata": {"resourceVersion": deployment["metadata"]["resourceVersion"]},
        "spec": {"template": {"spec": {
            "initContainers": [{
                "name": INIT, "image": release.image, "env": env, "command": ["python", "-c", INSTALL],
                "args": [], "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
            }],
            "containers": [{"name": release.container, "env": env}],
        }}},
    }


def owned(item, kind, uid):
    return any(ref.get("kind") == kind and ref.get("uid") == uid and ref.get("controller") is True
               for ref in item["metadata"].get("ownerReferences", []))


def owned_engine_pods(deployment, items):
    rs_uids = {item["metadata"]["uid"] for item in items if item["kind"] == "ReplicaSet"
               and owned(item, "Deployment", deployment["metadata"]["uid"])}
    return [item for item in items if item["kind"] == "Pod"
            and any(owned(item, "ReplicaSet", uid) for uid in rs_uids)]


def verify(deployment, items, release):
    if any(item.get("name") == "install-byul-lab" for item in deployment["spec"]["template"]["spec"].get("initContainers", [])):
        raise ValueError("LAB_OVERLAY_PRESENT")
    pods = owned_engine_pods(deployment, items)
    replicas = deployment["spec"].get("replicas", 1)
    if replicas < 1 or len(pods) != replicas:
        raise ValueError("ENGINE_AUDIT_POD_COUNT_MISMATCH")
    for pod in pods:
        if any(item.get("name") == "install-byul-lab" for item in pod["spec"].get("initContainers", [])):
            raise ValueError("LAB_OVERLAY_PRESENT")
        status = pod["status"]
        if pod["metadata"].get("deletionTimestamp") or not any(
            row.get("type") == "Ready" and row.get("status") == "True" for row in status.get("conditions", [])
        ):
            raise ValueError("ENGINE_AUDIT_POD_NOT_READY")
        init = named(pod["spec"].get("initContainers", []), INIT)
        engine = named(pod["spec"]["containers"], release.container)
        if (init.get("image") != release.image or init.get("command") != ["python", "-c", INSTALL]
                or any(named(container.get("env", []), PIN).get("value") != release.wheel_sha256
                       for container in (init, engine))):
            raise ValueError("ENGINE_AUDIT_POD_PIN_MISMATCH")
        live = named(status.get("initContainerStatuses", []), INIT)
        # CRI may report a manifest digest or an image config digest. The release
        # records the specific identity expected from the rehearsal runtime.
        image_id = re.search(r"(?:^|[@/])(sha256:" + SHA + r")$", live.get("imageID", ""))
        if image_id is None or image_id[1] != release.image_id:
            raise ValueError("ENGINE_AUDIT_IMAGE_ID_MISMATCH")
        stopped = live.get("state", {}).get("terminated", {})
        if stopped.get("exitCode") != 0 or stopped.get("message", "").strip() != RECEIPT + release.wheel_sha256:
            raise ValueError("ENGINE_AUDIT_WHEEL_RECEIPT_MISMATCH")
    return replicas


def rollout(kube, release, gateway_manifest, *, apply):
    engine = "deployment/" + release.deployment
    observed = json.loads(kube("get", engine, "-o", "json"))
    patch = ("patch", engine, "--type=strategic", "--patch", json.dumps(refresh_patch(observed, release)))
    gateway = ("apply", "-f", str(gateway_manifest))
    kube(*patch, "--dry-run=server")
    # Resolve the actual Deployment from the server-normalized manifest before mutation.
    resources = kube(*gateway, "--dry-run=server", "-o", "name").splitlines()
    deployments = [r for r in resources if re.fullmatch(r"deployment(?:[.]apps)?/[a-z0-9][-a-z0-9.]*", r)]
    if len(deployments) != 1 or deployments[0].split("/")[1] == release.deployment:
        raise ValueError("AMBIGUOUS_GATEWAY_DEPLOYMENT")
    if not apply:
        return {"state": "dry_run"}
    kube(*patch)
    kube("rollout", "status", engine, "--timeout=600s")
    updated = json.loads(kube("get", engine, "-o", "json"))
    if updated["metadata"]["uid"] != observed["metadata"]["uid"]:
        raise ValueError("ENGINE_DEPLOYMENT_CHANGED_DURING_ROLLOUT")
    inventory = json.loads(kube("get", "replicasets,pods", "-o", "json"))
    terminating = [
        "pod/" + pod["metadata"]["name"] for pod in owned_engine_pods(updated, inventory["items"])
        if pod["metadata"].get("deletionTimestamp")
    ]
    if terminating:
        kube("wait", "--for=delete", "--timeout=120s", *terminating)
        inventory = json.loads(kube("get", "replicasets,pods", "-o", "json"))
    count = verify(updated, inventory["items"], release)
    kube(*gateway)
    kube("rollout", "status", deployments[0], "--timeout=600s")
    return {"state": "verified", "engine_pods": count}


def check_live(kube, release):
    deployment = json.loads(kube("get", "deployment/" + release.deployment, "-o", "json"))
    inventory = json.loads(kube("get", "replicasets,pods", "-o", "json"))
    return {"state": "verified", "engine_pods": verify(deployment, inventory["items"], release)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--gateway-manifest", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not args.check and args.gateway_manifest is None:
        parser.error("--gateway-manifest is required for rollout planning and application")

    def kube(*command):
        result = subprocess.run(
            ["kubectl", "--context", args.context, "--namespace", args.namespace, *command],
            capture_output=True, text=True, timeout=630,
        )
        if result.returncode:
            raise RuntimeError("ENGINE_AUDIT_KUBECTL_FAILED:" + command[0])
        return result.stdout

    try:
        release = load_release(args.release)
        report = check_live(kube, release) if args.check else rollout(
            kube, release, args.gateway_manifest, apply=args.apply,
        )
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        reason = str(error) if re.fullmatch(r"[A-Z_]+(?::[a-z0-9._-]+)?", str(error)) else type(error).__name__
        print(json.dumps({"state": "failed", "reason": reason}), file=sys.stderr)
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

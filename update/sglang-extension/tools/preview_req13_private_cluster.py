"""Validate the pinned REQ-13 objects with Kubernetes server-side dry-run only."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def kubectl(*args, data=None):
    return subprocess.run(
        ["kubectl", "--kubeconfig=/etc/kubernetes/admin.conf", "--request-timeout=10s", *args],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=18, check=False,
    )


def response(result):
    if result.returncode or len(result.stdout) > 16 * 1024 * 1024:
        raise ValueError("REQ13_CLUSTER_API_UNAVAILABLE")
    return json.loads(result.stdout)


def selects(selector, labels):
    for name, value in selector.get("matchLabels", {}).items():
        if labels.get(name) != value:
            return False
    for expr in selector.get("matchExpressions", ()):
        key, op = expr["key"], expr["operator"]
        values = expr.get("values", ())
        if op == "In" and (key not in labels or labels[key] not in values):
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
        if op not in {"In", "NotIn", "Exists", "DoesNotExist"}:
            raise ValueError("REQ13_CLUSTER_SELECTOR_UNVERIFIED")
    return True


def selected_objects(selection):
    pods = [selection[role] for role in ("gateway", "probe", "external_probe", "control_probe")]
    maps = [selection["boundary_configmap"]] if "boundary_configmap" in selection else []
    return [*maps, *selection["policies"], *pods]


def object_identity(document):
    return (document["kind"], document["metadata"]["namespace"], document["metadata"]["name"])


def admission_matches(selection, receipts):
    expected = [object_identity(item) for item in selected_objects(selection)]
    observed = [(item["kind"], item["namespace"], item["name"]) for item in receipts
                if item["accepted"] is True]
    return len(set(expected)) == len(expected) and len(receipts) == len(expected) and observed == expected


def check(bundle, expected):
    raw = (bundle / "manifest.json").read_bytes()
    if sha(raw) != expected:
        raise ValueError("REQ13_PREVIEW_MANIFEST_CHANGED")
    sealed = json.loads(raw)
    deadline = monotonic() + 125
    while kubectl("get", "--raw=/readyz").returncode:
        if monotonic() >= deadline:
            raise ValueError("REQ13_CLUSTER_READY_TIMEOUT")
        sleep(4)
    ns = "serving-lab"
    base = response(kubectl("-n", ns, "get", "deploy", "serving-engine", "serving-gateway", "-o", "json"))
    observed = {item["metadata"]["name"]: sha(canonical(item["spec"])) for item in base["items"]}
    expected_base = {
        "serving-engine": "978e4a473d66860162ebc5ab833b24c8f01a7fe64788c742015341c9f1cb88c2",
        "serving-gateway": "feb835013cc31e8817a290b63344fb3b66886b75c5d339dae39fd0bd6af90975",
    }
    if observed != expected_base:
        raise ValueError("REQ13_CLUSTER_BASE_SPEC_CHANGED")
    services = response(kubectl("-n", ns, "get", "services", "-o", "json"))
    policies = response(kubectl("-n", ns, "get", "networkpolicies", "-o", "json"))
    cilium = response(kubectl("get", "ciliumnetworkpolicies.cilium.io,ciliumclusterwidenetworkpolicies.cilium.io", "-A", "-o", "json"))
    result = {}
    for side in ("candidate", "baseline"):
        raw = (bundle / f"{side}.json").read_bytes()
        if sha(raw) != sealed["sides"][side]["documents_sha256"]:
            raise ValueError("REQ13_PREVIEW_SIDE_CHANGED")
        value = json.loads(raw)
        pods = [value[role] for role in ("gateway", "probe", "external_probe", "control_probe")]
        pod_labels = [p["metadata"]["labels"] for p in pods]
        if any(service["spec"].get("selector") and any(
                selects({"matchLabels":service["spec"]["selector"]}, labels) for labels in pod_labels)
               for service in services["items"]):
            raise ValueError("REQ13_PREVIEW_SERVICE_SELECTS_TRIAL_POD")
        competing = []
        for policy in policies["items"]:
            spec = policy["spec"]
            if ((spec.get("ingress") and selects(spec["podSelector"], pod_labels[0]))
                    or (spec.get("egress") and any(selects(spec["podSelector"], labels) for labels in pod_labels))):
                competing.append(policy["metadata"]["name"])
        admitted = []
        for item in selected_objects(value):
            req = kubectl("-n", ns, "create", "--dry-run=server", "-f", "-", "-o", "json", data=canonical(item))
            kind, namespace, name = object_identity(item)
            accepted = req.returncode == 0 and object_identity(response(req)) == (kind, namespace, name)
            evidence = {"kind": kind, "namespace": namespace, "name": name, "accepted": accepted}
            if req.returncode:
                evidence.update(error_sha256=sha(req.stderr),
                                error=req.stderr.decode(errors="replace").splitlines()[0][:250] if req.stderr else None)
            admitted.append(evidence)
        result[side] = {"version":sealed["sides"][side]["version"], "admission":admitted,
                        "kubernetes_policy_overlap":competing}
    return {"base_spec_sha256":observed,"kubernetes_networkpolicy_count":len(policies["items"]),
            "cilium_policy_count":len(cilium["items"]),"sides":result,
            "deployed":False,"credential_issued":False,"network_effects_verified":False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("expected_manifest")
    args = parser.parse_args()
    try:
        print(canonical(check(args.bundle, args.expected_manifest)).decode())
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(canonical({"error":str(error) if str(error).startswith("REQ13_") else type(error).__name__,
                         "deployed":False,"credential_issued":False}).decode())
        sys.exit(1)


if __name__ == "__main__":
    main()

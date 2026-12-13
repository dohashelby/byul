"""Compare a live customer Gateway inventory with the generated install contract."""

import argparse
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from datetime import datetime, timezone
from pathlib import Path


GATEWAY = "serving-gateway"


def renderer():
    path = Path(__file__).resolve().parents[1] / "gateway/customer/render.py"
    spec = spec_from_file_location("customer_gateway_render", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.render


def named(items, kind, name):
    matches = [item for item in items if item["kind"] == kind and item["metadata"]["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {kind} named {name}")
    return matches[0]


def controller(item, kind):
    refs = [ref for ref in item["metadata"].get("ownerReferences", []) if ref.get("controller") is True]
    if len(refs) != 1 or refs[0]["kind"] != kind:
        raise ValueError(f"missing {kind} controller")
    return refs[0]


def selects(selector, labels):
    if not all(labels.get(key) == value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        key, operator = expression["key"], expression["operator"]
        values = expression.get("values", [])
        if operator == "In" and (key not in labels or labels[key] not in values):
            return False
        if operator == "NotIn" and key in labels and labels[key] in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def approved_volumes(volumes):
    """Normalize API defaults that do not alter the renderer's mount contract."""
    result = deepcopy(volumes)
    for volume in result:
        for key in ("secret", "configMap", "persistentVolumeClaim"):
            if key not in volume:
                continue
            source = volume[key]
            if key == "configMap" and source.get("defaultMode") == 0o644:
                del source["defaultMode"]
            if source.get("optional") is False:
                del source["optional"]
            if key == "persistentVolumeClaim" and source.get("readOnly") is False:
                del source["readOnly"]
    return sorted(result, key=lambda item: item["name"])


def normalized_mounts(container):
    mounts = [{key: value for key, value in item.items() if (key, value) != ("readOnly", False)}
              for item in container.get("volumeMounts", [])]
    return sorted(mounts, key=lambda item: item["name"])


def same_pod_contract(actual, expected):
    for flag in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"):
        if actual.get(flag, False) is not False:
            return False
    if any(actual.get(role) for role in ("initContainers", "ephemeralContainers")):
        return False
    if actual.get("serviceAccountName", "default") != "default":
        return False
    for field in ("securityContext", "automountServiceAccountToken", "enableServiceLinks", "nodeSelector"):
        if actual.get(field) != expected.get(field):
            return False
    if approved_volumes(actual["volumes"]) != approved_volumes(expected["volumes"]):
        return False
    containers = actual["containers"]
    if len(containers) != 1:
        return False
    wanted = expected["containers"][0]
    observed = containers[0]
    for field in ("name", "image", "args", "command", "securityContext", "envFrom"):
        if observed.get(field) != wanted.get(field):
            return False
    if observed.get("env", []) != wanted.get("env", []) or normalized_mounts(observed) != normalized_mounts(wanted):
        return False
    ports = [{key: value for key, value in port.items() if (key, value) != ("protocol", "TCP")}
             for port in observed.get("ports", [])]
    return ports == wanted["ports"]


def check(settings, inventory):
    if inventory.get("kind") != "List" or not isinstance(inventory.get("items"), list):
        raise ValueError("expected a namespaced Kubernetes List")
    namespace = settings["namespace"]
    items = inventory["items"]
    if any(item["metadata"].get("namespace") != namespace for item in items):
        raise ValueError("inventory contains another namespace")
    expected = renderer()(settings)
    want_deploy = named(expected, "Deployment", GATEWAY)["spec"]
    want_policy = named(expected, "NetworkPolicy", GATEWAY + "-customer-inference")["spec"]
    want_service = named(expected, "Service", GATEWAY + "-inference")["spec"]
    expected_pod = want_deploy["template"]["spec"]

    deployment = named(items, "Deployment", GATEWAY)
    actual_deploy = deployment["spec"]
    active = [item for item in items if item["kind"] == "Pod"
              and item["metadata"].get("labels", {}).get("app") == GATEWAY]
    # Include terminating writers in the count until kubelet has removed them.
    if len(active) != 1 or active[0]["metadata"].get("deletionTimestamp"):
        raise ValueError("expected one active Gateway Pod")
    pod = active[0]
    rs_ref = controller(pod, "ReplicaSet")
    replica_set = named(items, "ReplicaSet", rs_ref["name"])
    deployment_ref = controller(replica_set, "Deployment")
    labels = pod["metadata"]["labels"]
    same_controller = (rs_ref["uid"] == replica_set["metadata"]["uid"]
                       and deployment_ref["uid"] == deployment["metadata"]["uid"]
                       and deployment_ref["name"] == GATEWAY)
    selector = settings["node_selector"]
    intended_node = selector.get("kubernetes.io/hostname")
    ready = any(c["type"] == "Ready" and c["status"] == "True" for c in pod.get("status", {}).get("conditions", []))
    extra_services = [item for item in items if item["kind"] == "Service" and item["spec"].get("selector")
                      and all(labels.get(k) == v for k, v in item["spec"]["selector"].items())]
    svc = named(items, "Service", GATEWAY + "-inference")["spec"]
    service_port = [{k: v for k, v in port.items() if (k, v) != ("protocol", "TCP")} for port in svc["ports"]]
    additional_policies = [item for item in items if item["kind"] == "NetworkPolicy" and item["spec"].get("ingress")
                           and selects(item["spec"]["podSelector"], labels)]
    policy = named(items, "NetworkPolicy", GATEWAY + "-customer-inference")["spec"]
    unchecked = ["effective_process_access", "runtime_image_identity", "other_ingress_or_service_mesh",
                 "cilium_policy_and_flow", "storage_permissions_and_encryption"]
    checks = {
        "controller_owns_single_ready_pod": same_controller and ready and bool(pod["spec"].get("nodeName")),
        "deployment_keeps_single_recreate_writer": (
            actual_deploy["replicas"] == 1 and actual_deploy["strategy"]["type"] == "Recreate"
            and actual_deploy["selector"] == want_deploy["selector"]),
        "admitted_template_has_expected_security": same_pod_contract(actual_deploy["template"]["spec"], expected_pod),
        "admitted_pod_has_expected_security": same_pod_contract(pod["spec"], expected_pod),
        "selected_service_exposes_only_private_https": (
            len(extra_services) == 1 and svc["type"] == "ClusterIP" and svc["selector"] == want_service["selector"]
            and service_port == want_service["ports"] and not svc.get("externalIPs") and not svc.get("loadBalancerIP")),
        "selected_kubernetes_ingress_matches_app_source": len(additional_policies) == 1 and policy == want_policy,
    }
    if intended_node is not None:
        checks["gateway_placement_matches_hostname"] = pod["spec"].get("nodeName") == intended_node
    else:
        unchecked.append("scheduler_node_label_inventory")
    if claim_name := settings["journal"].get("existing_pvc"):
        claim = named(items, "PersistentVolumeClaim", claim_name)
        checks["journal_claim_bound_read_write_once_pod"] = (
            claim["spec"]["accessModes"] == ["ReadWriteOncePod"] and claim["status"]["phase"] == "Bound"
            and bool(claim["spec"].get("volumeName")) and not claim["metadata"].get("deletionTimestamp"))
    return {"checked_at": datetime.now(timezone.utc).isoformat(), "namespace": namespace, "gateway_deployment_uid": deployment["metadata"]["uid"],
            "gateway_pod_uid": pod["metadata"]["uid"], "node": pod["spec"].get("nodeName"),
            "checks": checks, "not_checked": unchecked, "passed": all(checks.values())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True, help="입력 고객 Gateway JSON")
    parser.add_argument("--inventory", type=Path, required=True, help="같은 namespace의 kubectl GET JSON 목록")
    args = parser.parse_args(argv)
    try:
        report = check(json.loads(args.settings.read_bytes()), json.loads(args.inventory.read_bytes()))
    except (OSError, KeyError, TypeError, ValueError):
        print(json.dumps({"passed": False, "reason": "missing_invalid_or_ambiguous_inventory"}))
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

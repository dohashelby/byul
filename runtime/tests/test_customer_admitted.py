import copy
import importlib.util
import json
from pathlib import Path

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
TOOL = DEPLOY / "install" / "check_customer_admitted.py"
spec = importlib.util.spec_from_file_location("check_customer_admitted", TOOL)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def named(inventory, kind, name):
    return audit.named(inventory["items"], kind, name)


@pytest.fixture(params=[False, True], ids=["host-journal", "pvc-journal"])
def admitted(request):
    config = json.loads((DEPLOY / "gateway/customer/customer.example.json").read_text())
    config["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    if request.param:
        config["journal"] = {"existing_pvc": "gateway-journal", "pvc_subpath": "gateway-journal"}
    namespace = config["namespace"]
    config["node_selector"] = {"kubernetes.io/hostname": "worker-a"}
    entities = {"kind": "List", "items": audit.renderer()(config)}
    gateway = named(entities, "Deployment", "serving-gateway")
    gateway["metadata"]["uid"] = "deployment-uid"
    names = {"app": "serving-gateway", "pod-template-hash": "new-world"}
    pod = {
        "kind": "Pod",
        "metadata": {"name": "serving-gateway-new-a", "namespace": namespace, "uid": "pod-uid", "labels": names,
                     "ownerReferences": [{"controller": True, "kind": "ReplicaSet", "name": "serving-gateway-new", "uid": "rs-uid"}]},
        "spec": copy.deepcopy(gateway["spec"]["template"]["spec"]),
        "status": {"conditions": [{"type": "Ready", "status": "True"}]},
    }
    pod["spec"].update(nodeName="worker-a", serviceAccountName="default")
    pod["spec"]["containers"][0]["ports"][0]["protocol"] = "TCP"
    for mount in pod["spec"]["containers"][0]["volumeMounts"]:
        if mount.get("readOnly") is False:
            del mount["readOnly"]
    for volume in pod["spec"]["volumes"]:
        if volume["name"] == "config":
            volume["configMap"]["defaultMode"] = 0o644
    replica = {"kind": "ReplicaSet", "metadata": {"name": "serving-gateway-new", "namespace": namespace, "uid": "rs-uid",
               "ownerReferences": [{"controller": True, "kind": "Deployment", "name": "serving-gateway", "uid": "deployment-uid"}]}}
    entities["items"].extend([replica, pod])
    if request.param:
        entities["items"].append({"kind": "PersistentVolumeClaim", "metadata": {"name": "gateway-journal", "namespace": namespace},
                                  "spec": {"accessModes": ["ReadWriteOncePod"], "volumeName": "bound-volume"},
                                  "status": {"phase": "Bound"}})
    return config, entities


def test_expected_admitted_contract(admitted, tmp_path, capsys):
    settings, inventory = admitted
    config, live = tmp_path / "config.json", tmp_path / "live.json"
    config.write_text(json.dumps(settings))
    live.write_text(json.dumps(inventory))
    assert audit.main(["--settings", str(config), "--inventory", str(live)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["gateway_pod_uid"] == "pod-uid"
    assert report["node"] == "worker-a"
    assert all(report["checks"].values())


@pytest.mark.parametrize("drift", ["privilege", "secret", "sidecar", "token", "owner", "service", "additional_policy", "node"])
def test_detects_admitted_drift(admitted, drift):
    settings, inventory = admitted
    pod = named(inventory, "Pod", "serving-gateway-new-a")
    if drift == "privilege":
        pod["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
    if drift == "secret":
        auth = next(item for item in pod["spec"]["volumes"] if item["name"] == "auth")
        del auth["secret"]["items"]
    if drift == "sidecar":
        pod["spec"]["initContainers"] = [{"name": "extra", "image": "example.invalid/helper"}]
    if drift == "token":
        pod["spec"]["automountServiceAccountToken"] = True
    if drift == "owner":
        pod["metadata"]["ownerReferences"][0]["uid"] = "wrong-replicaset-uid"
    if drift == "service":
        service = named(inventory, "Service", "serving-gateway-inference")
        service["spec"]["externalIPs"] = ["192.0.2.100"]
    if drift == "additional_policy":
        inventory["items"].append({"kind": "NetworkPolicy", "metadata": {"name": "overlap", "namespace": settings["namespace"]},
            "spec": {"podSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": ["serving-gateway"]}]},
                     "ingress": [{}]}})
    if drift == "node":
        pod["spec"]["nodeName"] = "worker-b"
    assert audit.check(settings, inventory)["passed"] is False


def test_short_circuit_invalid_scope_does_not_print_inventory(admitted, tmp_path, capsys):
    cfg, inventory = admitted
    inventory["items"][0]["metadata"]["namespace"] = "other-tenant"
    config, live = tmp_path / "config.json", tmp_path / "live.json"
    config.write_text(json.dumps(cfg))
    live.write_text(json.dumps(inventory))
    assert audit.main(["--settings", str(config), "--inventory", str(live)]) == 1
    assert json.loads(capsys.readouterr().out) == {"passed": False, "reason": "missing_invalid_or_ambiguous_inventory"}

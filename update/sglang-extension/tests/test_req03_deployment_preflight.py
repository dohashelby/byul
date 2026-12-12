from copy import deepcopy
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.req03_deployment_preflight import prepare_req03_deployment
from guard_sglang.req03_owned_startup import held_startup


def _approved(doc):
    raw = canonical_json(doc)
    return {"raw": raw, "sha256": sha256_hex(raw)}


def _fixture():
    image = "fixture/image@sha256:" + "1" * 64
    ingress = {"name": "existing-route", "image": image, "ports": [{"containerPort": 9080}]}
    route = {"namespace": "serving-lab", "external_probe": {"namespace": "probe-lab", "pod": "owned-probe",
                                                          "container": "probe"},
             "gateway_port": 9080, "ingress_container": ingress["name"],
             "ingress_container_sha256": sha256_hex(canonical_json(ingress)), "upstream": "http://127.0.0.1:8080"}
    manifests, holds = {}, {}
    for role, volume in (("engine", "guard-sensor-data"), ("gateway", "runtime-data")):
        args = ["--config", "/etc/engine"] if role == "engine" else ["mvp"]
        mounts = [{"name": volume, "mountPath": "/guard-lifecycle/data"}] if role == "engine" else [
            {"name": volume, "mountPath": "/srv/serving/runtime/data"}]
        container = {"name": role, "image": image, "args": args, "volumeMounts": mounts}
        pod = {"securityContext": {"runAsUser": 10000}, "automountServiceAccountToken": False,
               "serviceAccountName": "gateway", "containers": [container],
               "volumes": [{"name": volume, "persistentVolumeClaim": {"claimName": volume}}]}
        if role == "gateway":
            pod["containers"].append(ingress)
        manifests[role] = {"kind": "Deployment", "metadata": {"name": "serving-" + role, "namespace": "serving-lab"},
                           "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "template": {"spec": pod}}}
        holds[role] = held_startup(role, args)
    return manifests, route, holds, SimpleNamespace(engine=SimpleNamespace(image_digest=image))


def test_preview_retains_existing_ingress_and_adds_only_private_lifecycle_overlay():
    manifests, route, holds, env = _fixture()
    source = deepcopy(manifests)
    rendered, receipt = prepare_req03_deployment({k: _approved(v) for k, v in {**manifests, "route": route}.items()}, holds, env)
    assert manifests == source
    for role in holds:
        pod = rendered[role]["spec"]["template"]["spec"]
        original = source[role]["spec"]["template"]["spec"]
        assert pod["volumes"] == original["volumes"] and pod["containers"][1:] == original["containers"][1:]
        assert pod["containers"][0]["args"] == original["containers"][0]["args"]
        assert receipt["mounts"][role]["subpath"] == "req03-" + role + "-" + holds[role][0]["id"]
    assert receipt["route"] == route and receipt["reachability_verified"] is False


@pytest.mark.parametrize("change", ["missing-ingress", "unapproved-ingress", "foreign-volume", "tampered-doc"])
def test_preflight_refuses_to_add_an_unapproved_route_or_private_storage(change):
    manifests, route, holds, env = _fixture()
    pods = {k: d["spec"]["template"]["spec"] for k, d in manifests.items()}
    if change == "missing-ingress":
        pods["gateway"]["containers"].pop()
    elif change == "unapproved-ingress":
        pods["gateway"]["containers"][1]["args"] = ["changed"]
    elif change == "foreign-volume":
        pods["engine"]["volumes"][0] = {"name": "guard-sensor-data", "emptyDir": {}}
    inputs = {k: _approved(v) for k, v in {**manifests, "route": route}.items()}
    if change == "tampered-doc":
        inputs["engine"]["raw"] += b" "
    with pytest.raises(ValueError, match="APPROVED_"):
        prepare_req03_deployment(inputs, holds, env)

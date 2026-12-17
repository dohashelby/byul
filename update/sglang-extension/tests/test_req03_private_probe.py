"""Private deployment previews for both releases from pinned fixture documents."""

from types import SimpleNamespace
from copy import deepcopy

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang import req03_private_probe as subject


def _pin(value):
    raw = canonical_json(value)
    return {"raw": raw, "sha256": sha256_hex(raw)}


@pytest.mark.parametrize('drift',[None,'selector','broad','probe'])
def test_live_private_probe_binding_refuses_changed_workload_and_parallel_ingress(drift):
    _,raw,_=scope('0.5.23')
    probe=deepcopy(raw['probe'])
    probe['metadata']['uid']='p01'
    gateway={'metadata':{'uid':'g01','labels':{subject._LABEL:'owned-req03',subject._ROLE:'gateway'}}}
    rule={'kind':'NetworkPolicy','metadata':{'name':'scoped','namespace':'serving-lab'},'spec':{
        'podSelector':{'matchLabels':gateway['metadata']['labels']},'policyTypes':['Ingress'],'ingress':[{'ports':[{'port':9080}]}]}}
    actual=deepcopy(rule)
    rules=[actual]
    if drift=='selector':
        actual['spec']['podSelector']={}
    if drift=='broad':
        rules.append({'kind':'NetworkPolicy','metadata':{'name':'broad','namespace':'serving-lab'},
            'spec':{'podSelector':{},'policyTypes':['Ingress'],'ingress':[{}]}})
    if drift=='probe':
        probe['spec']['automountServiceAccountToken']=True
    answers=iter([probe,gateway,{'kind':'List','items':rules}])
    routes=SimpleNamespace(binding={'external_probe':{'namespace':'owned-probe','pod':'approved-probe','pod_uid':'p01'},
               'gateway':{'namespace':'serving-lab','pod':'serving-gateway','pod_uid':'g01'}},
               base=SimpleNamespace(_call=lambda *args:next(answers)))
    documents={'probe':raw['probe'],'gateway_network_policy':rule}
    if drift is None:
        subject.verify_private_probe_binding(routes,documents)
    else:
        with pytest.raises(ValueError,match='CURRENT_PRIVATE_PROBE_UNVERIFIED'):
            subject.verify_private_probe_binding(routes,documents)


def scope(version):
    image = "example.invalid/sglang@sha256:" + ("a" if version == "0.5.22" else "b") * 64
    env = SimpleNamespace(engine=SimpleNamespace(version=version, image_digest=image))
    gateway_labels = {subject._LABEL: "owned-req03", subject._ROLE: "gateway"}
    ingress = {"name": "pinned-ingress", "image": "example.invalid/ingress@sha256:" + "1"*64,
               "ports": [{"containerPort": 9080}]}
    route = {"namespace": "serving-lab", "external_probe": {"namespace": "owned-probe", "pod": "approved-probe",
            "container": "probe"}, "gateway_port": 9080, "upstream": "http://127.0.0.1:8080",
            "ingress_container": ingress["name"], "ingress_container_sha256": sha256_hex(canonical_json(ingress))}
    result, holds = {}, {}
    for role, volume in (("engine", "guard-sensor-data"), ("gateway", "runtime-data")):
        args = ["--example-owned-fixture"]
        container = {"name": role, "image": image, "args": args, "volumeMounts": [
            {"name": volume, "mountPath": "/guard-lifecycle/data" if role == "engine" else "/other"}]}
        pod = {"securityContext": {"runAsUser": 1000}, "serviceAccountName": "gateway",
               "containers": [container] + ([ingress] if role == "gateway" else []),
               "automountServiceAccountToken": False, "volumes": [
               {"name": volume, "persistentVolumeClaim": {"claimName": volume}}]}
        workload_labels = {**gateway_labels, subject._ROLE: role}
        result[role] = {"kind": "Deployment", "metadata": {"name": "serving-" + role, "namespace": "serving-lab"},
                        "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": workload_labels},
                                 "template": {"metadata": {"labels": workload_labels}, "spec": pod}}}
        holds[role] = ({"id": "1"*32, "role": role, "argv_sha256": sha256_hex(canonical_json(args))},
                       b"EXAMPLE protected held program")
    probe = {"kind": "Pod", "apiVersion": "v1", "metadata": {"namespace": "owned-probe", "name": "approved-probe",
             "labels": {subject._LABEL: "owned-req03", subject._ROLE: "probe"}},
             "spec": {"containers": [{"name": "probe", "image": "example.invalid/probe@sha256:" + "2"*64}],
                      "automountServiceAccountToken": False}}
    result.update(route=route, probe=probe, gateway_policies={"kind": "List", "items": []})
    return env, result, holds


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("mode", ["selected", "broad", "other-workload", "host-port", "foreign-probe"])
def test_private_preflight_checks_exact_probe_and_additive_kubernetes_policy(monkeypatch, version, mode):
    env, raw, holds = scope(version)
    ref = SimpleNamespace(ref=lambda: SimpleNamespace(sha256="e"*64))
    monkeypatch.setattr(subject, "prepared_scope", lambda *a, **k: (ref, ref, env))
    if mode in ("broad", "other-workload"):
        selector = {} if mode == "broad" else {"matchExpressions": [
            {"key": subject._ROLE, "operator": "In", "values": ["some-other-workload"]}]}
        raw["gateway_policies"]["items"] = [{"kind": "NetworkPolicy", "metadata": {"namespace": "serving-lab"},
            "spec": {"podSelector": selector, "policyTypes": ["Ingress"], "ingress": [{}]}}]
    elif mode == "host-port":
        ingress = raw["gateway"]["spec"]["template"]["spec"]["containers"][1]
        ingress["ports"][0]["hostPort"] = 9080
        raw["route"]["ingress_container_sha256"] = sha256_hex(canonical_json(ingress))
    elif mode == "foreign-probe":
        raw["probe"]["metadata"]["name"] = "foreign"
    collect = get_provider("sglang").evidence_contract
    store = SimpleNamespace(resolve=lambda _: SimpleNamespace(inputs=SimpleNamespace(
        pack=SimpleNamespace(id="PACK-BASELINE"))))
    options = {"inputs": {key: _pin(body) for key, body in raw.items()}, "holds": holds}
    if mode in ("broad", "host-port", "foreign-probe"):
        with pytest.raises(ValueError, match="SGLANG_REQ03"):
            collect("sglang_owned_req03_private_probe_preparation", store, None, "candidate", **options)
    else:
        rendered, receipt = collect("sglang_owned_req03_private_probe_preparation", store, None, "candidate", **options)
        selector = rendered["gateway_network_policy"]["spec"]["ingress"][0]["from"][0]
        assert selector["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "owned-probe"}
        assert selector["podSelector"]["matchLabels"][subject._ROLE] == "probe"
        assert receipt["version"] == version and not receipt["actual_workload_identity_verified"]
        assert receipt["workflow"]["mounts"]["gateway"]["data_mode"] == "0700"
        assert not receipt["negative_network_probe_verified"] and not receipt["deployed"]

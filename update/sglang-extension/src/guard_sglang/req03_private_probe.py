"""Preview an explicitly selected private REQ-03 Pod-to-Pod ingress."""

from guard.models import canonical_json, sha256_hex

from .field_preparation import prepared_scope
from .req03_deployment_preflight import _IMAGE, _approved_document, prepare_req03_deployment

_LABEL = "guard.sglang.example/req03-scope"
_ROLE = "guard.sglang.example/req03-role"


def prepare_private_probe(store, plan_ref, side, *, inputs, holds):
    """Render the existing held programs and a scoped NetworkPolicy without applying them."""
    if store.resolve(plan_ref).inputs.pack.id == "PACK-SGLANG-ROLE-ENV-S":
        from .catalog import RELEASES
        from .req03_campaign import _selection

        plan, _, policy, _, environments, _ = _selection(store, plan_ref)
        if side not in RELEASES or plan.inputs.execution_recipe_sha256 is None:
            raise ValueError("SGLANG_REQ03_OWNED_PRIVATE_PLAN_NOT_SEALED")
        env = environments[tuple(RELEASES).index(side)]
    else:
        plan, policy, env = prepared_scope(store, plan_ref, side, ("REQ-03",), supported=("REQ-03",))
    if type(inputs) is not dict or set(inputs) != {"engine", "gateway", "route", "probe", "gateway_policies"}:
        raise ValueError("SGLANG_REQ03_PRIVATE_INPUTS_REQUIRED")
    manifests, preview = prepare_req03_deployment({key: inputs[key] for key in ("engine", "gateway", "route")}, holds, env)
    approved_probe = _approved_document(inputs["probe"])
    existing_policies = _approved_document(inputs["gateway_policies"])
    route = preview["route"]
    gateway = manifests["gateway"]
    expected = route["external_probe"]
    try:
        gateway_template = gateway["spec"]["template"]
        labels = gateway_template["metadata"]["labels"]
        run = labels[_LABEL]
        team_labels = {_LABEL: run, _ROLE: "gateway"}
        probe_meta = approved_probe["metadata"]
        probe_spec = approved_probe["spec"]
        probe_labels = probe_meta["labels"]
        selected, = [item for item in probe_spec["containers"] if item["name"] == expected["container"]]
        ingress, = [item for item in gateway_template["spec"]["containers"]
                    if item["name"] == route["ingress_container"]]
        if (type(run) is not str or not run or probe_meta["namespace"] == route["namespace"]
                or any(labels.get(key) != value for key, value in team_labels.items())
                or not _selects(gateway["spec"]["selector"], labels)
                or approved_probe["kind"] != "Pod" or approved_probe["apiVersion"] != "v1"
                or _selects({"matchLabels": team_labels}, manifests["engine"]["spec"]["template"]["metadata"]["labels"])
                or len(probe_spec["containers"]) != 1 or probe_spec.get("initContainers")
                or probe_spec.get("ephemeralContainers")
                or (probe_meta["namespace"], probe_meta["name"]) != (expected["namespace"], expected["pod"])
                or probe_labels.get(_LABEL) != run or probe_labels.get(_ROLE) != "probe"
                or probe_spec.get("hostNetwork", False) is not False
                or probe_spec.get("automountServiceAccountToken") is not False or not _IMAGE.fullmatch(selected["image"])
                or any(port.get("hostPort") or port.get("hostIP") for port in ingress.get("ports", ()))
                or any(port.get("hostPort") or port.get("hostIP") for port in selected.get("ports", ()))):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_REQ03_PRIVATE_GATEWAY_OR_PROBE_UNVERIFIED") from None
    _check_ingress_inventory(existing_policies, route["namespace"], labels)
    network_policy = {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "req03-private-" + sha256_hex(canonical_json(team_labels))[:20], "namespace": route["namespace"]},
        "spec": {"podSelector": {"matchLabels": team_labels}, "policyTypes": ["Ingress"],
                 "ingress": [{"from": [{
                     "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": expected["namespace"]}},
                     "podSelector": {"matchLabels": {_LABEL: run, _ROLE: "probe"}},
                 }], "ports": [{"port": route["gateway_port"], "protocol": "TCP"}]}]},
    }
    documents = {**manifests, "probe": approved_probe, "gateway_network_policy": network_policy}
    return documents, {
        "schema": "guard-sglang-req03-private-deployment-preview/1", "side": side, "version": env.engine.version,
        "plan_sha256": plan.ref().sha256, "policy_sha256": policy.ref().sha256, "workflow": preview,
        "approved_document_sha256": {key: values["sha256"] for key, values in inputs.items()},
        "rendered_sha256": {key: sha256_hex(canonical_json(body)) for key, body in documents.items()},
        "probe_identity": {**expected, "image": selected["image"]}, "engine_image": env.engine.image_digest,
        "ingress_image": ingress["image"], "deployed": False, "negative_network_probe_verified": False,
        "actual_workload_identity_verified": False,
    }


def verify_private_probe_binding(routes, documents):
    """Confirm the applied probe and private policy without modifying either."""
    probe, expected = documents['probe'], documents['gateway_network_policy']
    gateway=routes.binding['gateway']
    chosen=routes.binding['external_probe']
    pdoc=routes.base._call(['--namespace='+chosen['namespace'],'get','pod',chosen['pod'],'-o','json'])
    gwdoc=routes.base._call(['--namespace='+gateway['namespace'],'get','pod',gateway['pod'],'-o','json'])
    policies=routes.base._call(['--namespace='+gateway['namespace'],'get','networkpolicies','-o','json'])
    try:
        spec=pdoc['spec']
        wanted,=probe['spec']['containers']
        live,=spec['containers']
        actual,=[p for p in policies['items'] if p['metadata']['name']==expected['metadata']['name']]
        labels=gwdoc['metadata']['labels']
        if (pdoc['metadata']['uid']!=chosen['pod_uid'] or gwdoc['metadata']['uid']!=gateway['pod_uid']
                or pdoc['metadata']['name']!=probe['metadata']['name'] or chosen['namespace']!=probe['metadata']['namespace']
                or any(pdoc['metadata']['labels'].get(k)!=v for k,v in probe['metadata']['labels'].items())
                or any(live.get(k)!=wanted.get(k) for k in ('name','image'))
                or spec.get('hostNetwork',False) is not False or spec.get('automountServiceAccountToken') is not False
                or spec.get('initContainers') or spec.get('ephemeralContainers')
                or actual['metadata']['namespace']!=gateway['namespace'] or actual['spec']!=expected['spec']
                or not _selects(expected['spec']['podSelector'],labels)):
            raise ValueError
        others={**policies,'items':[item for item in policies['items'] if item is not actual]}
        _check_ingress_inventory(others,gateway['namespace'],labels)
    except (AttributeError,KeyError,TypeError,ValueError):
        raise ValueError('SGLANG_REQ03_CURRENT_PRIVATE_PROBE_UNVERIFIED') from None


def _check_ingress_inventory(document, namespace, labels):
    """Reject another policy that admits ingress to the dedicated Gateway labels."""
    if type(document) is not dict or document.get("kind") not in ("List", "NetworkPolicyList") or type(document.get("items")) is not list:
        raise ValueError("SGLANG_REQ03_NETWORK_POLICY_INVENTORY_UNVERIFIED")
    for item in document["items"]:
        try:
            spec = item["spec"]
            if item["kind"] != "NetworkPolicy" or item["metadata"]["namespace"] != namespace:
                raise ValueError
            if "Ingress" not in spec.get("policyTypes", ["Ingress"]) or not spec.get("ingress"):
                continue
            if _selects(spec["podSelector"], labels):
                raise ValueError
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("SGLANG_REQ03_COMPETING_INGRESS_POLICY") from None


def _selects(selector, labels):
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        key = expression["key"]
        op = expression["operator"]
        values = expression.get("values", [])
        if op not in ("In", "NotIn", "Exists", "DoesNotExist") or type(values) is not list:
            raise ValueError("SGLANG_REQ03_NETWORK_POLICY_SELECTOR_UNVERIFIED")
        if ((op == "In" and (key not in labels or labels[key] not in values))
                or (op == "NotIn" and key in labels and labels[key] in values)
                or (op == "Exists" and key not in labels) or (op == "DoesNotExist" and key in labels)):
            return False
    return True

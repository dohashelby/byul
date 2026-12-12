"""Render a dedicated Seoul REQ-13 Gateway and probes without applying them."""

import argparse
from copy import deepcopy
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from secrets import token_urlsafe

from guard.models import canonical_json, sha256_hex
from guard_sglang.req03_private_probe import _check_ingress_inventory, _selects
from guard_sglang.req13_seoul import ORDER

NS = "serving-lab"
TRIAL = "guard.sglang.example/req13-trial"
ROLE = "guard.sglang.example/req13-role"
WORKER = "byul-env-s-worker"
MODEL = "test-model"
LEASE_SECONDS = 1200
MANIFEST_SHA = "9e31418a49bd62fc4746272204d1e331504e817a51617d604333717dc770ec34"
PRIVATE_INPUTS = {
    "0.5.23": (
        "338dc5d0b601d6ccb4c7a9259472fa3c749d3af0b5a53127463dd14e694d7c64",
        "f636ff2674573972613ac8833ceb39b1cd13bdb40bb7a4c05f4a0c6aae7f4333",
    ),
    "0.5.22": (
        "116eccb9f9fefe5002685ec69fc5621b80cf086cb223e7fa2169ee4a879d71f1",
        "8bc9a2729b5f7cfb2bd9a5d98624ad14b53bf536dd9320c89c07da0b27216757",
    ),
}


def read_pinned(path, pin):
    with path.open("rb") as reader:
        raw = reader.read(262145)
    if not raw or len(raw) > 262144 or sha256_hex(raw) != pin:
        raise ValueError("REQ13_PRIVATE_INPUT_CHANGED")
    return json.loads(raw)


@dataclass(frozen=True)
class TrialCredential:
    reference: str
    token: str = field(repr=False)
    verifier: dict = field(repr=False)


def issue_credential(auth_name, *, trial_token=None):
    """A fresh in-process token for this Gateway only; Kubernetes sees its verifier hash."""
    if type(auth_name) is not str or not re.fullmatch(r"req13-[a-f0-9]{12}-auth", auth_name):
        raise ValueError("REQ13_AUTH_REFERENCE_INVALID")
    token = token_urlsafe(32) if trial_token is None else trial_token
    if type(token) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("REQ13_AUTH_TOKEN_INVALID")
    document = {
        "schema_version": "runtime-auth/1.0",
        "auth_ref": auth_name,
        "principals": [{"principal_id": auth_name.removesuffix("-auth") + "-inference",
                        "roles": ["inference"], "allowed_models": [MODEL],
                        "token_sha256": sha256_hex(token.encode("ascii"))}],
        "route_roles": {"POST /v1/chat/completions": ["inference"],
                        "POST /v1/completions": ["req13-disabled"], "GET /api/*": ["req13-disabled"]},
    }
    return TrialCredential(auth_name, token, {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": auth_name, "namespace": NS}, "data": {"auth.json": canonical_json(document).decode()},
    })


def verify_network_inventory(policies, services, manifests):
    """Check additive policies and Services before making the private Pod reachable."""
    gateway_labels = manifests["gateway"]["metadata"]["labels"]
    all_labels = [manifests[role]["metadata"]["labels"] for role in ("gateway", "probe", "external_probe", "control_probe")]
    _check_ingress_inventory(policies, NS, gateway_labels)
    for item in policies["items"]:
        spec = item["spec"]
        # Kubernetes network policies union their allows, including egress.
        if spec.get("egress") and any(_selects(spec["podSelector"], labels) for labels in all_labels):
            raise ValueError("REQ13_COMPETING_EGRESS_POLICY")
    if services.get("kind") not in {"List", "ServiceList"} or type(services.get("items")) is not list:
        raise ValueError("REQ13_SERVICE_INVENTORY_INVALID")
    for service in services["items"]:
        selector = service["spec"].get("selector")
        if service["metadata"]["namespace"] != NS or service["kind"] != "Service":
            raise ValueError("REQ13_SERVICE_INVENTORY_INVALID")
        if type(selector) is dict and selector and any(_selects({"matchLabels": selector}, labels) for labels in all_labels):
            raise ValueError("REQ13_PRIVATE_POD_SELECTED_BY_SERVICE")


def _replace_arg(args, name, previous, value):
    if args.count(name) != 1 or args[args.index(name) + 1] != previous:
        raise ValueError("REQ13_GATEWAY_ORIGINAL_ARGUMENT_CHANGED")
    args[args.index(name) + 1] = value


def _peer(labels):
    return {"podSelector": {"matchLabels": labels}}


def _tcp(port):
    return {"port": port, "protocol": "TCP"}


def _policy(name, labels, *, ingress, egress=None):
    spec = {"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress"], "ingress": ingress}
    if egress is not None:
        spec["policyTypes"].append("Egress")
        spec["egress"] = egress
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"namespace": NS, "name": name}, "spec": spec}


def render_side(manifest, side, sealed_engine, stored_gateway, stored_probe, *, field_boundary_sources=None,
                field_observer_sources=None):
    pin = manifest["sides"][side]
    if sha256_hex(canonical_json(sealed_engine)) != pin["deployment_sha256"]:
        raise ValueError("REQ13_PRIVATE_ENGINE_SEAL_CHANGED")
    engine = sealed_engine["spec"]["template"]
    engine_container, = [item for item in engine["spec"]["containers"] if item["name"] == "engine"]
    engine_args = engine_container["args"]
    if (engine_container["image"] != pin["image"] or engine_args.count("--served-model-name") != 1
            or engine_args[engine_args.index("--served-model-name") + 1] != MODEL):
        raise ValueError("REQ13_PRIVATE_ENGINE_MODEL_CHANGED")
    run = engine["metadata"]["labels"]["guard.run"]
    name = "req13-" + sha256_hex((manifest["attempt_id"] + "/" + side).encode())[:12]
    auth_name = name + "-auth"
    labels = {role: {TRIAL: name, ROLE: role, "guard.run": run}
              for role in ("gateway", "probe", "external", "control")}
    engine_labels = {"app": "serving-engine", "guard.run": run}
    if not _selects({"matchLabels":engine_labels}, engine["metadata"]["labels"]):
        raise ValueError("REQ13_PRIVATE_ENGINE_LABELS_CHANGED")
    gateway = deepcopy(stored_gateway["spec"]["template"]["spec"])
    server, = [c for c in gateway["containers"] if c["name"] == "gateway"]
    ingress, = [c for c in gateway["containers"] if c["name"] == "req03-private-ingress"]
    if (server["image"] != pin["retained_gateway_image_id"] or ingress["image"] != server["image"]
            or gateway.get("automountServiceAccountToken") is not False or server["args"][:3] != ["mvp", "--backend", "sglang"]
            or server["imagePullPolicy"] != "Never" or gateway.get("hostNetwork", False) is not False
            or not any(p.get("containerPort") == 9080 and not p.get("hostPort") for p in ingress["ports"])):
        raise ValueError("REQ13_PRIVATE_GATEWAY_PIN_INVALID")
    ingress["name"] = "private-ingress"
    gateway["restartPolicy"] = "Never"
    gateway["activeDeadlineSeconds"] = LEASE_SECONDS
    gateway["nodeSelector"] = {"kubernetes.io/hostname": WORKER}
    gateway["enableServiceLinks"] = False
    volumes = {v["name"]: v for v in gateway["volumes"]}
    if set(k for k, v in volumes.items() if "secret" in v) != {"auth"}:
        raise ValueError("REQ13_PRIVATE_GATEWAY_SECRET_MOUNTS_CHANGED")
    runtime_root = pin["roots"]["data"].removesuffix("/data") + "/gateway"
    volumes["runtime-data"]["hostPath"] = {"path": runtime_root, "type": "Directory"}
    volumes["auth"] = {"name":"auth","configMap":{"name":auth_name,"items":[{"key":"auth.json","path":"auth.json"}]}}
    model_volume, = [v for v in engine["spec"]["volumes"] if v["name"] == "model"]
    volumes["model"] = deepcopy(model_volume)
    gateway["volumes"] = list(volumes.values())
    _replace_arg(server["args"], "--policy-bundle", "/etc/serving/bundles/current", pin["retained_gateway_bundle_path"])
    _replace_arg(server["args"], "--target-pod-snapshot", "/srv/serving/observation/target-pods.json",
                 "/srv/serving/runtime/data/req13-target-pods.json")
    boundary_pins = None
    if field_observer_sources is not None and field_boundary_sources is None:
        raise ValueError("REQ13_GATEWAY_OBSERVER_BOUNDARY_REQUIRED")
    if field_boundary_sources is not None:
        names = {"req13_gateway_entry.py", "req13_response_boundary.py"}
        if (type(field_boundary_sources) is not dict or set(field_boundary_sources) != names
                or any(type(raw) is not bytes or not 0 < len(raw) <= 65536
                       for raw in field_boundary_sources.values())
                or server.get("command") is not None
                or any(item.get("mountPath") == "/guard-req13" for item in server.get("volumeMounts", []))):
            raise ValueError("REQ13_GATEWAY_FIELD_BOUNDARY_SOURCE_INVALID")
        boundary_pins = {name: sha256_hex(raw) for name, raw in field_boundary_sources.items()}
        source_name = name + "-boundary"
        server["command"] = ["python3", "-I", "/guard-req13/req13_gateway_entry.py"]
        server.setdefault("volumeMounts", []).append({"name": "req13-boundary", "mountPath": "/guard-req13", "readOnly": True})
        server.setdefault("env", []).append({"name": "REQ13_BOUNDARY_SHA256",
                                                "value": boundary_pins["req13_response_boundary.py"]})
        gateway["volumes"].append({"name": "req13-boundary", "configMap": {"name": source_name,
            "items": [{"key": key, "path": key} for key in sorted(names)]}})
    observer_pins = None
    if field_observer_sources is not None:
        from guard_sglang.req13_gateway_observer_entry import ASSETS, ENTRY

        observer_entry = "req13_gateway_observer_entry.py"
        expected = set(ASSETS) | {observer_entry}
        if (type(field_observer_sources) is not dict or set(field_observer_sources) != expected
                or any(type(raw) is not bytes or not 0 < len(raw) <= 512 * 1024
                       for raw in field_observer_sources.values())
                or sum(map(len, field_observer_sources.values())) > 768 * 1024
                or any(item.get("mountPath") == "/guard-lifecycle" for item in server["volumeMounts"])
                or any(volume["name"] == "req13-observer" for volume in gateway["volumes"])):
            raise ValueError("REQ13_GATEWAY_FIELD_OBSERVER_SOURCE_INVALID")
        observer_pins = {name: sha256_hex(raw) for name, raw in field_observer_sources.items()}
        server["command"] = ["python3", "-I", f"/guard-req13/{observer_entry}"]
        server["readinessProbe"].update(timeoutSeconds=5, periodSeconds=3)
        selection = {"engine_version": pin["version"], "environment_sha256": pin["environment"]["sha256"],
                     "plan_sha256": manifest["plan"]["sha256"], "policy_sha256": manifest["policy"]["sha256"],
                     "attempt_sha256": sha256_hex(manifest["attempt_id"].encode())}
        server["env"].extend([
            {"name": "REQ13_OBSERVER_POD_UID", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.uid"}}},
            {"name": "REQ13_OBSERVER_SELECTION", "value": canonical_json(selection).decode()},
            {"name": "REQ13_OBSERVER_SOURCE_SHA256", "value": canonical_json(
                {key: observer_pins[key] for key in ASSETS} | {ENTRY: boundary_pins[ENTRY]}).decode()},
        ])
        server["volumeMounts"].append({"name": "req13-observer", "mountPath": "/guard-lifecycle", "subPath": "private"})
        gateway["volumes"].append({"name": "req13-observer", "emptyDir": {"sizeLimit": "8Mi"}})
        gateway.setdefault("initContainers", []).append({
            "name": "req13-observer-directory", "image": server["image"], "imagePullPolicy": "Never",
            "securityContext": deepcopy(server["securityContext"]),
            "command": ["python3", "-I", "-S", "-c", "import os; os.mkdir('/observer-store/private', 0o700)"],
            "volumeMounts": [{"name": "req13-observer", "mountPath": "/observer-store"}],
        })
        for volume in gateway["volumes"]:
            if volume["name"] == "req13-boundary":
                volume["configMap"]["items"].extend({"key": key, "path": key} for key in sorted(expected))

    def pod(spec, label, suffix):
        return {"apiVersion":"v1","kind":"Pod",
                "metadata":{"namespace":NS,"name":name + "-" + suffix,"labels":label},"spec":spec}

    def probe(role, image):
        spec = deepcopy(stored_probe["spec"])
        c, = spec["containers"]
        if spec.get("automountServiceAccountToken") is not False or c["imagePullPolicy"] != "Never":
            raise ValueError("REQ13_PRIVATE_PROBE_PIN_INVALID")
        c["image"] = image
        c["command"] = ["python3", "-I", "-S", "-c", f"import time; time.sleep({LEASE_SECONDS})"]
        spec["activeDeadlineSeconds"] = LEASE_SECONDS
        spec["nodeSelector"] = {"kubernetes.io/hostname":WORKER}
        spec["enableServiceLinks"] = False
        return pod(spec, labels[role], role)

    # The external probe may only connect to the trial Gateway. The separate
    # control Pod has no ingress grant and can check the Gateway's deny path.
    selection = {
        "gateway":pod(gateway, labels["gateway"], "gateway"),
        "probe":probe("probe", pin["image"]),
        "external_probe":probe("external", server["image"]),
        "control_probe":probe("control", server["image"]),
    }
    if boundary_pins is not None:
        mount_sources = {**field_boundary_sources, **(field_observer_sources or {})}
        selection["boundary_configmap"] = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": source_name, "namespace": NS},
            "data": {key: mount_sources[key].decode("utf-8") for key in sorted(mount_sources)}}
    # CoreDNS is the only destination apart from the selected engine.
    dns = {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},
           "podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}
    selection["policies"] = [
        _policy(name + "-gateway", labels["gateway"],
                ingress=[{"from":[_peer(labels["external"])],"ports":[_tcp(9080)]}],
                egress=[{"to":[_peer(engine_labels)],"ports":[_tcp(8000)]},
                        {"to":[dns],"ports":[_tcp(53),{"port":53,"protocol":"UDP"}]}]),
        _policy(name + "-external", labels["external"], ingress=[],
                egress=[{"to":[_peer(labels["gateway"])],"ports":[_tcp(9080)]}]),
        _policy(name + "-probe", labels["probe"], ingress=[],
                egress=[{"to":[_peer(engine_labels)],"ports":[_tcp(8000)]}]),
        _policy(name + "-control", labels["control"], ingress=[],
                egress=[{"to":[_peer(labels["gateway"])],"ports":[_tcp(9080)]}]),
        _policy(name + "-engine", engine_labels,
                ingress=[{"from":[_peer(labels["gateway"]),_peer(labels["probe"])],"ports":[_tcp(8000)]}]),
    ]
    return selection, {"version":pin["version"],"credential_reference":auth_name,"gateway_runtime_root":runtime_root,
                       "snapshot_file":"req13-target-pods.json","backend_endpoint":"POST /v1/chat/completions",
                       "model_alias":MODEL,"ttl_seconds":LEASE_SECONDS,
                       "expected_route":"designated external Pod → private TCP 9080 → Gateway loopback TCP 8080",
                       "field_boundary_source_sha256": boundary_pins,
                       **({"field_observer_source_sha256": observer_pins} if observer_pins is not None else {})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sealed", type=Path, required=True)
    parser.add_argument("--manifest-sha256", default=MANIFEST_SHA)
    parser.add_argument("--retained-req03", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    opt = parser.parse_args()
    manifest = read_pinned(opt.sealed / "manifest.json", opt.manifest_sha256)
    prepared = {"schema":"guard-sglang-req13-private-trial-preparation/1","inputs_sha256":opt.manifest_sha256,
                "release_order":list(ORDER),"applied":False,"credential_issued":False,"sides":{}}
    documents = {}
    for side in ORDER:
        pin = manifest["sides"][side]
        version = pin["version"]
        g, p = PRIVATE_INPUTS[version]
        engine = read_pinned(opt.sealed / side / "deployment.json", pin["deployment_sha256"])
        gateway = read_pinned(opt.retained_req03 / f"{version}-req03-gateway-candidate.json", g)
        probe_input = read_pinned(opt.retained_req03 / f"{version}-req03-probe-candidate.json", p)
        documents[side], receipt = render_side(manifest, side, engine, gateway, probe_input)
        prepared["sides"][side] = {**receipt, "input_gateway_sha256":g, "input_probe_sha256":p,
                                   "documents_sha256":sha256_hex(canonical_json(documents[side]))}
    opt.output.mkdir(mode=0o700)
    for side, content in documents.items():
        (opt.output / (side + ".json")).write_bytes(canonical_json(content))
    raw = canonical_json(prepared)
    (opt.output / "manifest.json").write_bytes(raw)
    print(sha256_hex(raw))


if __name__ == "__main__":
    main()

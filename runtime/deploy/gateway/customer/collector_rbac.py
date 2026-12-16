#!/usr/bin/env python3
"""Render scoped collector RBAC/rotator, or issue a bootstrap kubeconfig.

The renderer does not apply permissions. The operator reviews and applies the
JSON List. The bootstrap token is replaced by kubelet-projected tokens before
the host collectors start. No token is printed.
"""

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import time


ROTATOR_NAME = 'byul-collector-token-rotator'


NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\Z")


def checked(value):
    if not NAME.fullmatch(value) or len(value) > 63:
        raise ValueError(f"invalid Kubernetes name: {value!r}")
    return value


def object_(kind, name, namespace=None, **rest):
    api = "v1" if kind == "ServiceAccount" else "rbac.authorization.k8s.io/v1"
    metadata = {"name": name}
    if namespace:
        metadata["namespace"] = namespace
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **rest}


def role(name, namespace, rules, *, cluster=False):
    return object_("ClusterRole" if cluster else "Role", name,
                   None if cluster else namespace, rules=rules)


def binding(name, namespace, sa_namespace, sa_name, *, cluster=False):
    kind = "ClusterRole" if cluster else "Role"
    return object_("ClusterRoleBinding" if cluster else "RoleBinding", name,
                   None if cluster else namespace,
                   subjects=[{"kind": "ServiceAccount", "name": sa_name,
                              "namespace": sa_namespace}],
                   roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name})


def rule(group, resources, verbs, names=None):
    result = {"apiGroups": [group], "resources": resources, "verbs": verbs}
    if names:
        result["resourceNames"] = sorted(set(names))
    return result


def _owner(item, kind):
    owners = [ref for ref in item["metadata"].get("ownerReferences", []) if ref.get("controller") is True]
    if len(owners) == 1 and owners[0]["kind"] == kind:
        return owners[0]["uid"]
    return None


def sensor_names(pods, replicas, service, daemon_uid, deployment_uid):
    """Follow replacement Pods, but never follow a replacement controller."""
    selector = service["spec"].get("selector")
    if not selector or not daemon_uid or not deployment_uid:
        raise ValueError("sensor controller UIDs and a Relay Service selector are required")
    relay_sets = {rs["metadata"]["uid"] for rs in replicas
                  if _owner(rs, "Deployment") == deployment_uid and not rs["metadata"].get("deletionTimestamp")}
    agents, relays = [], []
    for pod in pods:
        meta, status = pod["metadata"], pod.get("status", {})
        if meta.get("deletionTimestamp") or status.get("phase") != "Running":
            continue
        if not any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", [])):
            continue
        if _owner(pod, "DaemonSet") == daemon_uid:
            agents.append(checked(meta["name"]))
        if (_owner(pod, "ReplicaSet") in relay_sets
                and selector.items() <= meta.get("labels", {}).items()):
            relays.append(checked(meta["name"]))
    if not agents or not relays:
        raise ValueError("no Ready Pods for an approved sensor controller")
    return sorted(agents), sorted(relays)


def refresh(args):
    """Render a resourceVersion-bound replacement of the existing sensor Role only."""
    sensor, sa = checked(args.sensor_namespace), checked(args.service_account)
    service = checked(args.hubble_service)
    command = ["kubectl", "--context", args.context, "-n", sensor, "get"]

    def get(*resource):
        return json.loads(read_kubernetes([*command, *resource, "-o", "json"]).stdout)

    current = get("role", sa)
    meta = current["metadata"]
    if meta["namespace"] != sensor or meta["name"] != sa or not meta["resourceVersion"]:
        raise ValueError("unexpected sensor Role identity")
    rules = current["rules"]
    if len(rules) != 4 or rules != [
        rule("", ["pods"], ["get", "list"]),
        rule("", ["pods/exec"], ["create"], rules[1].get("resourceNames")),
        rule("", ["pods/portforward"], ["create"], rules[2].get("resourceNames")),
        rule("", ["services"], ["get"], [service]),
    ] or not all(rules[i].get("resourceNames") for i in (1, 2)):
        raise ValueError("sensor Role differs from approved scope")
    agents, relays = sensor_names(get("pods")["items"], get("replicasets")["items"],
                                  get("service", service), args.tetragon_uid, args.hubble_uid)
    rules[1]["resourceNames"], rules[2]["resourceNames"] = agents, relays
    print(json.dumps(current, indent=2))


def render(args):
    namespace, sensor = checked(args.namespace), checked(args.sensor_namespace)
    sa = checked(args.service_account)
    tetra = [checked(name) for name in args.tetragon_pod]
    relay = [checked(name) for name in args.hubble_pod]
    if not tetra or not relay:
        raise ValueError("current Tetragon and Hubble Relay Pod names are required")
    service = checked(args.hubble_service)
    policy = sa + "-policy-scope"
    items = [
        object_("ServiceAccount", sa, namespace, automountServiceAccountToken=False),
        role(sa, namespace, [rule("", ["pods"], ["get", "list"]),
                             rule("", ["pods/log"], ["get"])]),
        binding(sa, namespace, namespace, sa),
        role(sa, sensor, [rule("", ["pods"], ["get", "list"]),
                          rule("", ["pods/exec"], ["create"], tetra),
                          rule("", ["pods/portforward"], ["create"], relay),
                          rule("", ["services"], ["get"], [service])]),
        binding(sa, sensor, namespace, sa),
        role(policy, None, [rule("cilium.io", ["tracingpoliciesnamespaced"], ["list"]),
                            rule("", ["nodes"], ["list"])], cluster=True),
        binding(policy, None, namespace, sa, cluster=True),
    ]
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}, indent=2))


def relay_binding(args):
    namespace, sa = checked(args.namespace), checked(args.service_account)
    agents = [checked(name) for name in args.agent_pod]
    if not agents:
        raise ValueError("current node agent Pod names are required")
    items = [
        object_("ServiceAccount", sa, namespace, automountServiceAccountToken=False),
        role(sa, namespace, [rule("", ["pods"], ["get", "list"]),
                             rule("", ["pods/exec"], ["create"], agents)]),
        binding(sa, namespace, namespace, sa),
    ]
    return {"apiVersion": "v1", "kind": "List", "items": items}


def render_relay(args):
    print(json.dumps(relay_binding(args), indent=2))


def render_rotator(args):
    """A projected token rotates in the Pod; the mirror updates a scoped host file."""
    namespace, sa, name = checked(args.namespace), checked(args.service_account), checked(args.name)
    if not name.startswith('byul-'):
        raise ValueError('rotator name must belong to BYUL')
    node = args.node
    if len(node) > 253 or any(not NAME.fullmatch(label) for label in node.split('.')):
        raise ValueError('invalid Kubernetes node name')
    if args.uid <= 0 or args.gid <= 0:
        raise ValueError('rotator requires the existing non-root collector UID and GID')
    if not re.fullmatch(r'[^\s@]+@sha256:[a-f0-9]{64}', args.image) or args.image.endswith('0' * 64):
        raise ValueError('rotator requires a customer Python image pinned to a nonzero SHA-256 digest')
    directory = args.host_directory
    relay_directory = Path('/etc/byul/relay-credentials')
    allowed = {Path('/etc/byul/collector-credentials'), Path('/etc/byul/observation-credential'),
               Path('/etc/byul/status-credential'), relay_directory}
    if directory not in allowed:
        raise ValueError('rotator host directory must be the dedicated credential directory')
    relay_uid = 10000
    if args.relay_config is not None:
        from install_relay import settings
        cfg = settings(args.relay_config)
        if sa != "byul-relay" or cfg["namespace"] != namespace or Path(cfg["kubeconfig"]) != relay_directory / "collector.kubeconfig":
            raise ValueError("relay settings differ from rotator target")
        relay_uid = cfg.get("runtime_uid", 10000)
    if (sa == 'byul-relay' or directory == relay_directory) and (
        sa != 'byul-relay' or directory != relay_directory or (args.uid, args.gid) != (relay_uid, relay_uid)
    ):
        raise ValueError('relay token rotation must use only the relay identity and credential directory')
    source = Path(__file__).with_name('collector_token_mirror.py').read_text(encoding='utf-8')
    config = {'apiVersion': 'v1', 'kind': 'ConfigMap',
              'metadata': {'name': name, 'namespace': namespace},
              'data': {'collector_token_mirror.py': source}}
    deployment = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                  'metadata': {'name': name, 'namespace': namespace},
                  'spec': {'replicas': 1, 'strategy': {'type': 'Recreate'},
                           'selector': {'matchLabels': {'app': name}},
                           'template': {'metadata': {'labels': {'app': name}},
                                        'spec': {'serviceAccountName': sa,
                                                 'automountServiceAccountToken': False,
                                                 'nodeSelector': {'kubernetes.io/hostname': node},
                                                 'securityContext': {'runAsUser': args.uid,
                                                                     'runAsGroup': args.gid,
                                                                     'runAsNonRoot': True,
                                                                     'seccompProfile': {'type': 'RuntimeDefault'}},
                                                 'containers': [{
                                                     'name': 'mirror', 'image': args.image,
                                                     'imagePullPolicy': 'IfNotPresent',
                                                     'command': ['python', '/opt/byul/token/collector_token_mirror.py', 'run',
                                                                 '--projected', '/var/run/byul-token/token',
                                                                 '--kubeconfig', '/credential/collector.kubeconfig'],
                                                     'securityContext': {'allowPrivilegeEscalation': False,
                                                                         'readOnlyRootFilesystem': True,
                                                                         'capabilities': {'drop': ['ALL']}},
                                                     'readinessProbe': {'exec': {'command': [
                                                         'python', '/opt/byul/token/collector_token_mirror.py', 'check',
                                                         '--projected', '/var/run/byul-token/token',
                                                         '--kubeconfig', '/credential/collector.kubeconfig']},
                                                         'periodSeconds': 15},
                                                     'volumeMounts': [
                                                         {'name': 'projected-token', 'mountPath': '/var/run/byul-token', 'readOnly': True},
                                                         {'name': 'credential', 'mountPath': '/credential'},
                                                         {'name': 'script', 'mountPath': '/opt/byul/token', 'readOnly': True}],
                                                 }],
                                                 'volumes': [
                                                     {'name': 'projected-token', 'projected': {'defaultMode': 384, 'sources': [
                                                         {'serviceAccountToken': {'path': 'token', 'expirationSeconds': args.expiration_seconds}}]}},
                                                     {'name': 'credential', 'hostPath': {'path': str(directory), 'type': 'Directory'}},
                                                     {'name': 'script', 'configMap': {'name': name, 'defaultMode': 292}}]}}}}
    if not 600 <= args.expiration_seconds <= 3600:
        raise ValueError('projected token expiration must be 600-3600 seconds')
    print(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': [config, deployment]}, indent=2))


def read_kubernetes(parts, *, check=True, deadline=None):
    """Retry transient kubectl reads with a bounded budget; keep auth denials final."""
    if deadline is None:
        deadline = time.monotonic() + 30
    transient = ("connection refused", "connection reset", "i/o timeout", "context deadline exceeded",
                 "serviceunavailable", "service unavailable", "too many requests", "unexpected eof",
                 "the server is currently unable to handle the request")
    while True:
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Kubernetes state read timed out")
            result = subprocess.run(parts, text=True, capture_output=True, check=False, timeout=min(10, remaining))
            if result.returncode == 0 or not any(hint in (result.stderr or "").lower() for hint in transient):
                if check:
                    if result.returncode:
                        raise subprocess.CalledProcessError(result.returncode, parts)
                return result
        except subprocess.TimeoutExpired:
            if deadline - time.monotonic() <= 0:
                raise
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Kubernetes state read timed out")
        time.sleep(min(1, remaining / 2))


def run(*parts):
    # TokenRequest is a write. It is bounded and is issued only once.
    return subprocess.check_output(parts, text=True, timeout=30).strip()


def issue(args):
    namespace, sa, context = (checked(args.namespace), checked(args.service_account), args.context)
    if args.output.exists():
        raise FileExistsError("collector credential already exists; rotate explicitly")
    view = json.loads(read_kubernetes(["kubectl", "--context", context, "config", "view",
                                      "--raw", "--flatten", "--minify", "-o", "json"]).stdout)
    cluster = view["clusters"][0]["cluster"]
    if not cluster.get("server", "").startswith("https://") or not cluster.get("certificate-authority-data"):
        raise ValueError("CA-pinned HTTPS Kubernetes endpoint required")
    token = run("kubectl", "--context", context, "-n", namespace,
                "create", "token", sa, "--duration=4h")
    try:
        parts = token.split(".")
        if len(parts) != 3 or any(not re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in parts):
            raise ValueError("invalid JWT encoding")
        payload = parts[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        remaining = datetime.fromtimestamp(int(claims["exp"]), timezone.utc) - datetime.now(timezone.utc)
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise ValueError("issued token has no verifiable expiration") from error
    if remaining.total_seconds() < 3 * 3600:
        raise ValueError("issued token expires in less than three hours")
    name = context
    doc = {"apiVersion": "v1", "kind": "Config", "preferences": {},
           "clusters": [{"name": name, "cluster": {"server": cluster["server"],
                                                "certificate-authority-data": cluster["certificate-authority-data"]}}],
           "users": [{"name": name, "user": {"token": token}}],
           "contexts": [{"name": name, "context": {"cluster": name, "user": name,
                                                     "namespace": namespace}}],
           "current-context": name}
    args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(doc, output, separators=(",", ":"))
        output.write("\n")
    print(f"collector credential written to {args.output}; token hidden")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    rbac = sub.add_parser("render")
    rbac.add_argument("--namespace", required=True)
    rbac.add_argument("--sensor-namespace", default="kube-system")
    rbac.add_argument("--service-account", default="byul-collector")
    rbac.add_argument("--tetragon-pod", action="append", required=True)
    rbac.add_argument("--hubble-pod", action="append", required=True)
    rbac.add_argument("--hubble-service", default="hubble-relay")
    update = sub.add_parser("refresh-sensors")
    update.add_argument("--context", required=True)
    update.add_argument("--sensor-namespace", required=True)
    update.add_argument("--service-account", default="byul-collector")
    update.add_argument("--hubble-service", default="hubble-relay")
    update.add_argument("--tetragon-uid", required=True)
    update.add_argument("--hubble-uid", required=True)
    relay = sub.add_parser("render-relay")
    relay.add_argument("--namespace", required=True)
    relay.add_argument("--service-account", default="byul-relay")
    relay.add_argument("--agent-pod", action="append", required=True)
    rotator = sub.add_parser('render-rotator')
    rotator.add_argument('--name', default=ROTATOR_NAME)
    rotator.add_argument('--namespace', required=True)
    rotator.add_argument('--service-account', default='byul-collector')
    rotator.add_argument('--relay-config', type=Path)
    rotator.add_argument('--node', required=True)
    rotator.add_argument('--image', required=True)
    rotator.add_argument('--uid', type=int, required=True)
    rotator.add_argument('--gid', type=int, required=True)
    rotator.add_argument('--host-directory', type=Path, required=True)
    rotator.add_argument('--expiration-seconds', type=int, default=3600)
    credential = sub.add_parser("issue")
    credential.add_argument("--namespace", required=True)
    credential.add_argument("--service-account", default="byul-collector")
    credential.add_argument("--context", required=True)
    credential.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    {"render": render, "refresh-sensors": refresh, "render-relay": render_relay,
     "render-rotator": render_rotator, "issue": issue}[args.action](args)


if __name__ == "__main__":
    main()

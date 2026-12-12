#!/usr/bin/env python3
"""Render exact customer collector RBAC, or issue its short-lived kubeconfig.

The renderer does not apply permissions. The operator reviews and applies the
JSON List. The token command writes a private CA-pinned credential without
printing the token.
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
    relay = sub.add_parser("render-relay")
    relay.add_argument("--namespace", required=True)
    relay.add_argument("--service-account", default="byul-relay")
    relay.add_argument("--agent-pod", action="append", required=True)
    credential = sub.add_parser("issue")
    credential.add_argument("--namespace", required=True)
    credential.add_argument("--service-account", default="byul-collector")
    credential.add_argument("--context", required=True)
    credential.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    {"render": render, "render-relay": render_relay, "issue": issue}[args.action](args)


if __name__ == "__main__":
    main()

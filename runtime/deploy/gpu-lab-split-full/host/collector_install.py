#!/usr/bin/env python3
"""Prepare scoped collector RBAC/token, then install the split-full host units.

No administrator kubeconfig is copied to the collector host. The provisioner
phase runs where a separately scoped RBAC/token issuer already exists.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.request import Request, build_opener, urlopen


HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parents[2]
# This installer also runs directly from the runtime checkout on the host.
sys.path.insert(0, str(RUNTIME / "src"))
from serving_runtime.common.checked_file import read_checked_file
from serving_runtime.operations.bundle_tools import NoRedirect, _port_forward

SA = "byul-host-collector"
CONTEXT = "byul-runtime-e1"
NAMESPACE = "serving-lab"
ENGINE_LABEL = "app=serving-engine"
STREAM_UNIT = "byul-tetragon-stream.service"
HEALTH_POLICY = re.compile(r"runtime-tg-health-01(?:-sentinel-v[1-9][0-9]*)?")
DEFAULT_HEALTH_POLICY = "runtime-tg-health-01-sentinel-v2"
OBS = Path("/srv/serving/observation")
ETC = Path("/etc/byul")
OBS_CONFIG = ETC / "observation-credential/collector.kubeconfig"
STATUS_CONFIG = ETC / "status-credential/collector.kubeconfig"
STATE = ETC / "collector-install-state.json"
USER_UNITS = {
    "byul-observation-feed.service": RUNTIME / "deploy/gpu-lab/host/byul-observation-feed.service",
    "byul-tetragon-identities.service": RUNTIME / "deploy/gpu-lab/host/byul-tetragon-identities.service",
    "byul-tetragon-stream.service": RUNTIME / "deploy/gpu-lab/host/byul-tetragon-stream.service",
    "byul-split-full-observation.target": HERE / "byul-split-full-observation.target",
}
STATUS_UNIT = RUNTIME / "deploy/agent/serving-runtime-tetragon-status.service"
MARK = "# managed-by: byul-host-collector\n"
CLI_DIR = Path("/usr/local/bin")
PINNED_CLIS = {
    "cilium": {
        "version": "v0.20.1",
        "url": "https://github.com/cilium/cilium-cli/releases/download/v0.20.1/cilium-linux-amd64.tar.gz",
        "archive_sha256": "24e817dcfcc8a12e325ce7547617bcbcf171c5b0b335bb24d2bb1207ba047f61",
        "binary_sha256": "1409138d78f4215fb342949233ea91dde4847a4923910255e78ac52a0bdf54aa",
    },
    "hubble": {
        "version": "v1.20.2",
        "url": "https://github.com/cilium/hubble/releases/download/v1.20.2/hubble-linux-amd64.tar.gz",
        "archive_sha256": "03f248a50cad11e728bf9383382392c57148fd6a19853ad359fb7598dae29312",
        "binary_sha256": "71e7df27c787b64626eb5f79bd6b10b9627b69eec19ca59be982988d7b0fa369",
    },
}
LEGACY_USER_UNITS = (
    "byul-split-full-observation.target",
    "byul-observation-feed.service",
    "byul-tetragon-identities.service",
    "byul-tetragon-stream.service",
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def install_cli(name: str) -> str:
    pin = PINNED_CLIS[name]
    if CLI_DIR.is_symlink() or not CLI_DIR.is_dir():
        raise ValueError("CLI destination directory is not a regular directory")
    destination = CLI_DIR / name
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise ValueError(f"{name} destination is not a regular file")
    if destination.exists() and file_sha256(destination) == pin["binary_sha256"]:
        if os.geteuid() == 0:
            metadata = destination.stat()
            if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o755:
                os.chown(destination, 0, 0)
                destination.chmod(0o755)
                return "metadata_corrected"
        return "already_verified"
    with tempfile.TemporaryDirectory(prefix=f".byul-{name}-", dir=CLI_DIR) as folder:
        archive_path = Path(folder) / "release.tar.gz"
        with urlopen(Request(pin["url"], headers={"User-Agent": "byul-collector-installer"}), timeout=60) as response, archive_path.open("wb") as output:
            size = 0
            while block := response.read(1024 * 1024):
                size += len(block)
                if size > 100 * 1024 * 1024:
                    raise ValueError(f"{name} archive exceeds size limit")
                output.write(block)
        if file_sha256(archive_path) != pin["archive_sha256"]:
            raise ValueError(f"{name} archive sha256 mismatch")
        candidate = Path(folder) / name
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            if len(members) != 1 or members[0].name != name or not members[0].isfile() or members[0].size > 200 * 1024 * 1024:
                raise ValueError(f"{name} archive has unexpected members")
            source = archive.extractfile(members[0])
            if source is None:
                raise ValueError(f"{name} archive member is unreadable")
            with source, candidate.open("wb") as output:
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
        if file_sha256(candidate) != pin["binary_sha256"]:
            raise ValueError(f"{name} binary sha256 mismatch")
        candidate.chmod(0o755)
        os.replace(candidate, destination)
    return "installed"


def install_tools(dry_run: bool = False) -> None:
    if not dry_run and (os.uname().sysname != "Linux" or os.uname().machine not in {"x86_64", "amd64"}):
        raise ValueError("pinned CLI archives require Linux amd64")
    if not dry_run and os.geteuid() != 0:
        raise PermissionError("CLI installation requires root on the control worker")
    for name, pin in PINNED_CLIS.items():
        if dry_run:
            print(f"would verify/install {name} {pin['version']} from pinned official release")
        else:
            print(f"{name} {pin['version']}: {install_cli(name)}")


def cleanup_legacy_units(dry_run: bool = False) -> None:
    if STATE.exists():
        print("collector install state exists; legacy cleanup skipped")
        return
    if dry_run:
        print("would stop/reset only named BYUL user units and the old Tetragon status service")
        return
    if os.geteuid() != 0:
        raise PermissionError("legacy unit cleanup requires root on the control worker")
    uid = pwd.getpwnam("ubuntu").pw_uid
    run("systemctl", "start", f"user@{uid}.service")
    for unit in LEGACY_USER_UNITS:
        if userctl("show", unit, "--property=LoadState", "--value").strip() == "not-found":
            continue
        userctl("stop", unit)
        # A stopped transient unit may unload before reset-failed.
        if userctl("show", unit, "--property=LoadState", "--value").strip() != "not-found":
            userctl("reset-failed", unit)
    loaded = userctl("list-units", "--all", "--no-legend", "--plain")
    unknown = []
    for line in loaded.splitlines():
        fields = line.split()
        if not fields:
            continue
        unit = fields[1] if fields[0] in {"●", "*"} and len(fields) > 1 else fields[0]
        if unit.startswith("byul-") and any(word in unit for word in ("observation", "tetragon", "hubble")) and unit not in LEGACY_USER_UNITS:
            unknown.append(unit)
    if unknown:
        raise ValueError("unrecognized BYUL collector units remain: " + ", ".join(sorted(unknown)))
    status_unit = "serving-runtime-tetragon-status.service"
    if run("systemctl", "show", status_unit, "--property=LoadState", "--value").strip() != "not-found":
        run("systemctl", "stop", status_unit)
        run("systemctl", "reset-failed", status_unit)


def run(*args: str, input_text: str | None = None) -> str:
    result = subprocess.run(args, input=input_text, text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args[:3])}: {result.stderr[:300]}")
    return result.stdout


def kubectl(config: Path, *args: str) -> str:
    return run("kubectl", "--kubeconfig", str(config), "--context", CONTEXT, *args)


def issuer_kubectl(config: Path, *args: str) -> str:
    # The existing control-node admin kubeconfig keeps its own context name.
    return run("kubectl", "--kubeconfig", str(config), *args)


def no_admin(config: Path) -> None:
    who = json.loads(issuer_kubectl(config, "auth", "whoami", "-o", "json"))["status"]["userInfo"]
    name, groups = who.get("username", ""), set(who.get("groups", []))
    if name in {"kubernetes-admin", "system:admin"} or "system:masters" in groups:
        raise ValueError("administrator identity is forbidden for this procedure")
    if issuer_kubectl(config, "auth", "can-i", "*", "*", "--all-namespaces").strip() != "no":
        raise ValueError("issuer or provisioner has unrestricted cluster authority")


def resource(kind: str, name: str, namespace: str | None = None, **extra: object) -> dict:
    meta: dict[str, str] = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {
        "apiVersion": "v1" if kind == "ServiceAccount" else "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": meta,
        **extra,
    }


def rule(group: str, resources: list[str], verbs: list[str], names: list[str] | None = None) -> dict:
    result: dict[str, object] = {"apiGroups": [group], "resources": resources, "verbs": verbs}
    if names is not None:
        result["resourceNames"] = names
    return result


def binding(name: str, namespace: str | None, role_kind: str) -> dict:
    return resource(
        "ClusterRoleBinding" if namespace is None else "RoleBinding",
        name,
        namespace,
        subjects=[{"kind": "ServiceAccount", "name": SA, "namespace": NAMESPACE}],
        roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": name},
    )


def rbac(tetragon_pods: list[str], relay_pods: list[str]) -> dict:
    if not tetragon_pods or not relay_pods or any(
        not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", name) or len(name) > 63
        for name in tetragon_pods + relay_pods
    ):
        raise ValueError("current Tetragon and Hubble Relay Pod names are required")
    return {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            resource("ServiceAccount", SA, NAMESPACE, automountServiceAccountToken=False),
            resource("Role", SA, NAMESPACE, rules=[
                rule("", ["pods"], ["get", "list"]),
                rule("", ["pods/log"], ["get"]),
                rule("apps", ["deployments"], ["get"],
                     ["byul-observation-token-rotator", "byul-status-token-rotator"]),
            ]),
            binding(SA, NAMESPACE, "Role"),
            resource("Role", SA, "kube-system", rules=[
                rule("", ["pods"], ["get", "list"]),
                rule("", ["pods/exec"], ["create"], sorted(set(tetragon_pods))),
                rule("", ["pods/portforward"], ["create"], sorted(set(relay_pods))),
                rule("", ["services"], ["get"], ["hubble-relay"]),
            ]),
            binding(SA, "kube-system", "Role"),
            # Both stream and status deliberately run `get ... -A` to reject
            # ambiguous policy names. A namespaced Role cannot authorize it.
            resource("ClusterRole", SA + "-policy-scope", rules=[
                rule("cilium.io", ["tracingpoliciesnamespaced"], ["list"]),
                rule("", ["nodes"], ["list"]),
            ]),
            binding(SA + "-policy-scope", None, "ClusterRole"),
        ],
    }


def host_rotator_manifest(node: str, image: str, observation_uid: int,
                          observation_gid: int, status_uid: int, status_gid: int) -> dict:
    tool = RUNTIME / 'deploy/gateway/customer/collector_rbac.py'
    items = []
    for name, directory, uid, gid in (
        ('byul-observation-token-rotator', OBS_CONFIG.parent, observation_uid, observation_gid),
        ('byul-status-token-rotator', STATUS_CONFIG.parent, status_uid, status_gid),
    ):
        raw = subprocess.check_output([
            sys.executable, str(tool), 'render-rotator', '--name', name,
            '--namespace', NAMESPACE, '--service-account', SA,
            '--node', node, '--image', image, '--uid', str(uid), '--gid', str(gid),
            '--host-directory', str(directory),
        ], text=True, timeout=30)
        items.extend(json.loads(raw)['items'])
    return {'apiVersion': 'v1', 'kind': 'List', 'items': items}


def apply_rotators(operator: Path, source: Path, manifest: dict) -> None:
    info = operator.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise PermissionError('rotator installer credential must be a root-owned 0600 regular file')
    no_admin(operator)
    def cluster(path: Path, *, source_context: bool) -> tuple[str, str]:
        options = ['--context', CONTEXT] if source_context else []
        raw = json.loads(run('kubectl', '--kubeconfig', str(path), *options,
                             'config', 'view', '--raw', '--flatten', '--minify', '-o', 'json'))
        row = raw['clusters'][0]['cluster']
        return row['server'], row['certificate-authority-data']
    if cluster(operator, source_context=False) != cluster(source, source_context=True):
        raise ValueError('rotator operator and scoped collector kubeconfigs target different clusters')
    run('kubectl', '--kubeconfig', str(operator), 'apply', '-f', '-',
        input_text=json.dumps(manifest))
    for name in ('byul-observation-token-rotator', 'byul-status-token-rotator'):
        run('kubectl', '--kubeconfig', str(operator), '-n', NAMESPACE,
            'rollout', 'status', 'deployment/' + name, '--timeout=180s')


def token_expiry(token: str) -> datetime:
    try:
        body = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return datetime.fromtimestamp(int(claims["exp"]), timezone.utc)
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise ValueError("issued token has no verifiable expiration") from error


def installed_token_lifetime(path: Path, *, minimum_seconds: int = 120) -> tuple[bool, str]:
    """Check the installed collector token without disclosing its contents."""
    try:
        users = json.loads(read_checked_file(path, max_bytes=256 * 1024, private=True))["users"]
        if len(users) != 1:
            raise ValueError("one collector identity required")
        expiry = token_expiry(users[0]["user"]["token"])
        remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
        if remaining <= 0:
            return False, f"COLLECTOR_CREDENTIAL_EXPIRED; expires={expiry.isoformat()}"
        return remaining >= minimum_seconds, f"expires={expiry.isoformat()}; remaining={int(remaining)}s; required>={minimum_seconds}s"
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, IndexError):
        return False, "missing-or-invalid token expiration"


def write_private(path: Path, content: bytes, uid: int, gid: int) -> None:
    temp = path.with_name("." + path.name + f".{os.getpid()}.new")
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temp, uid, gid)
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def credential_directory(path: Path, uid: int, gid: int) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise PermissionError('credential directory must not be a symlink')
    if not parent.exists():
        parent.mkdir(mode=0o700)
        os.chown(parent, uid, gid)
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (uid, gid):
        raise PermissionError('credential directory owner mismatch')
    parent.chmod(0o700)


def issue(args: argparse.Namespace) -> None:
    config = args.issuer_kubeconfig
    if not args.allow_control_node_admin:
        no_admin(config)
    raw = json.loads(issuer_kubectl(config, "config", "view", "--raw", "--flatten", "--minify", "-o", "json"))
    cluster = raw["clusters"][0]["cluster"]
    if not cluster.get("server", "").startswith("https://") or not cluster.get("certificate-authority-data"):
        raise ValueError("CA-pinned HTTPS cluster is required")
    token = issuer_kubectl(config, "-n", NAMESPACE, "create", "token", SA, "--duration=4h").strip()
    expiry = token_expiry(token)
    if (expiry - datetime.now(timezone.utc)).total_seconds() < args.minimum_lifetime_seconds:
        raise ValueError("API server granted a token shorter than the field end plus two hours")
    doc = {
        "apiVersion": "v1", "kind": "Config", "preferences": {},
        "clusters": [{"name": CONTEXT, "cluster": {"server": cluster["server"], "certificate-authority-data": cluster["certificate-authority-data"]}}],
        "users": [{"name": SA, "user": {"token": token}}],
        "contexts": [{"name": CONTEXT, "context": {"cluster": CONTEXT, "user": SA, "namespace": NAMESPACE}}],
        "current-context": CONTEXT,
    }
    if args.output.exists():
        raise ValueError("output exists; revoke/remove the previous field credential first")
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(args.output, (json.dumps(doc, separators=(",", ":")) + "\n").encode(), os.getuid(), os.getgid())
    print(f"collector kubeconfig created; expires {expiry.isoformat()}; token not printed")


def discover_health_policy(config: Path) -> str:
    policies = json.loads(kubectl(config, "get", "tracingpoliciesnamespaced", "-A", "-o", "json"))["items"]
    names = [
        item["metadata"]["name"] for item in policies
        if item["metadata"].get("namespace") == NAMESPACE and not item["metadata"].get("deletionTimestamp")
        and HEALTH_POLICY.fullmatch(item["metadata"]["name"])
    ]
    if len(names) != 1:
        raise ValueError("COLLECTOR_HEALTH_POLICY_AMBIGUOUS" if names else "COLLECTOR_HEALTH_POLICY_MISSING")
    return names[0]


def current_gateway(config: Path) -> tuple[str, str, str, int]:
    observed = json.loads(kubectl(config, "-n", NAMESPACE, "get", "pods",
                                  "-l", "app=serving-gateway", "-o", "json"))
    ready = [
        (pod["metadata"]["name"], pod["metadata"]["uid"], container["containerID"], container["restartCount"])
        for pod in observed["items"] if pod["status"].get("phase") == "Running"
        and not pod["metadata"].get("deletionTimestamp")
        for container in pod["status"].get("containerStatuses", [])
        if container.get("name") == "gateway" and container.get("ready") is True
        and isinstance(container.get("containerID"), str) and type(container.get("restartCount")) is int
    ]
    if len(ready) != 1:
        raise ValueError("GATEWAY_READY_POD_NOT_UNIQUE")
    return ready[0]


def discover_gateway_binding(config: Path, operator_config: Path, token: str,
                             context: str = CONTEXT) -> tuple[str, str]:
    before = current_gateway(config)
    with _port_forward(context, NAMESPACE, str(operator_config), 8080, resource=f"pod/{before[0]}") as url:
        session = api(url, token, "/api/status").get("observation_session_id")
        if not isinstance(session, str) or not re.fullmatch(r"[a-f0-9]{32}", session):
            raise ValueError("GATEWAY_SESSION_INVALID")
    if current_gateway(config) != before:
        raise ValueError("GATEWAY_SESSION_CHANGED")
    return before[0], session


def render_unit(name: str, gateway_pod: str | None, session: str | None, *,
                engine_process_namespace: str = NAMESPACE, engine_process_label: str = ENGINE_LABEL,
                health_policy: str = DEFAULT_HEALTH_POLICY) -> str:
    if (gateway_pod is None) != (session is None):
        raise ValueError("Gateway Pod and observation session must be supplied together")
    if gateway_pod is not None and (not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", gateway_pod) or len(gateway_pod) > 63):
        raise ValueError("Gateway Pod name is not a Kubernetes DNS label")
    if session is not None and not re.fullmatch(r"[a-f0-9]{32}", session):
        raise ValueError("Gateway observation session must be a UUID hex value")
    text = USER_UNITS[name].read_text()
    if name.endswith(".service"):
        text = text.replace("byul-aws-lab", CONTEXT)
        text = text.replace("Environment=PATH=", f"Environment=KUBECONFIG={OBS_CONFIG}\nEnvironment=PATH=")
        if name == "byul-observation-feed.service":
            text = text.replace(" --phase-timeline\n", " --phase-timeline --hubble-only --include-forwarded\n")
        elif name == "byul-tetragon-identities.service" and gateway_pod is not None:
            text = text.replace(" --watch\n", f" --watch --clock-gateway-pod {gateway_pod} --clock-gateway-session-id {session}\n")
        elif name == STREAM_UNIT:
            if not HEALTH_POLICY.fullmatch(health_policy):
                raise ValueError("invalid health policy")
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", engine_process_namespace):
                raise ValueError("invalid engine process namespace")
            label_name = r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?"
            prefix = r"(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/)?"
            if not re.fullmatch(f"{prefix}{label_name}=(?:{label_name})?", engine_process_label):
                raise ValueError("invalid engine process KEY=VALUE Pod label")
            text = text.replace(
                "--policy runtime-tg-health-01 --output",
                f"--policy {health_policy} --engine-process-events "
                f"--engine-process-namespace {engine_process_namespace} "
                f"--engine-process-label {engine_process_label} --output",
            )
    return MARK + text


def render_status_unit() -> str:
    return MARK + STATUS_UNIT.read_text().replace("/etc/serving-runtime/kubeconfig", str(STATUS_CONFIG)).replace("lab-context", CONTEXT)


def validate_collector_config(path: Path) -> None:
    st = path.stat()
    if stat.S_IMODE(st.st_mode) != 0o600 or not stat.S_ISREG(st.st_mode):
        raise ValueError("source collector kubeconfig must be a regular 0600 file")
    doc = json.loads(path.read_text())
    if len(doc.get("users", [])) != 1 or set(doc["users"][0]["user"]) != {"token"}:
        raise ValueError("source kubeconfig must contain only the short-lived collector token")
    if doc["users"][0]["name"] != SA or doc.get("current-context") != CONTEXT:
        raise ValueError("source kubeconfig identity/context mismatch")
    if (token_expiry(doc["users"][0]["user"]["token"]) - datetime.now(timezone.utc)).total_seconds() < 3 * 3600:
        raise ValueError("collector token does not cover field end plus two hours")
    who = json.loads(kubectl(path, "auth", "whoami", "-o", "json"))["status"]["userInfo"]
    if who["username"] != f"system:serviceaccount:{NAMESPACE}:{SA}":
        raise ValueError("source kubeconfig is not the collector ServiceAccount")


def check_permissions(path: Path) -> None:
    def allowed(verb: str, resource_name: str, namespace: str | None = None, name: str | None = None) -> None:
        resource, _, subresource = resource_name.partition("/")
        target = f"{resource}/{name}" if name else resource
        args = ["auth", "can-i", verb, target]
        args += ["-n", namespace] if namespace else ["--all-namespaces"]
        if subresource:
            args.append(f"--subresource={subresource}")
        if kubectl(path, *args).strip() != "yes":
            raise ValueError(f"collector RBAC lacks {namespace or 'cluster'} {verb} {resource_name} {name or ''}")

    for namespace in (NAMESPACE, "kube-system"):
        allowed("get", "pods", namespace)
        allowed("list", "pods", namespace)
    allowed("get", "pods/log", NAMESPACE)
    for name in ('byul-observation-token-rotator', 'byul-status-token-rotator'):
        allowed('get', 'deployments.apps', NAMESPACE, name)
    allowed("list", "tracingpoliciesnamespaced.cilium.io")
    allowed("list", "nodes")
    allowed("get", "services", "kube-system", "hubble-relay")
    tetra = json.loads(kubectl(path, "-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/name=tetragon", "-o", "json"))
    nodes = json.loads(kubectl(path, "get", "nodes", "-o", "json"))
    ready_nodes = {
        node["metadata"]["name"] for node in nodes.get("items", [])
        if any(c.get("type") == "Ready" and c.get("status") == "True"
               for c in node.get("status", {}).get("conditions", []))
    }
    relay_service = json.loads(kubectl(path, "-n", "kube-system", "get", "service", "hubble-relay", "-o", "json"))
    selector = relay_service.get("spec", {}).get("selector", {})
    if not selector:
        raise ValueError("Hubble Relay Service has no Pod selector")
    label = ",".join(f"{key}={value}" for key, value in sorted(selector.items()))
    relay = json.loads(kubectl(path, "-n", "kube-system", "get", "pods", "-l", label, "-o", "json"))
    tetra_names = [pod["metadata"]["name"] for pod in tetra.get("items", [])
                   if not pod["metadata"].get("deletionTimestamp") and pod.get("spec", {}).get("nodeName") in ready_nodes]
    relay_names = [pod["metadata"]["name"] for pod in relay.get("items", []) if not pod["metadata"].get("deletionTimestamp")]
    if not tetra_names or not relay_names:
        raise ValueError("current Tetragon or Relay Pod is absent")
    for name in tetra_names:
        allowed("create", "pods/exec", "kube-system", name)
    for name in relay_names:
        allowed("create", "pods/portforward", "kube-system", name)


def save_unit(path: Path, content: str, uid: int, gid: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("." + path.name + f".{os.getpid()}.new")
    temp.write_text(content)
    os.chown(temp, uid, gid)
    os.chmod(temp, 0o644)
    os.replace(temp, path)


def userctl(*args: str) -> str:
    uid = pwd.getpwnam("ubuntu").pw_uid
    return run("runuser", "-u", "ubuntu", "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", "systemctl", "--user", *args)


def active_engine_stream(namespace: str, label: str) -> bool:
    """Inspect the live process, since daemon-reload only updates configuration."""
    try:
        pid = int(userctl("show", STREAM_UNIT, "--property=MainPID", "--value").strip())
        if pid <= 0:
            return False
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
        return (
            "tools.tetragon_stream" in argv
            and "--engine-process-events" in argv
            and argv[argv.index("--engine-process-namespace") + 1] == namespace
            and argv[argv.index("--engine-process-label") + 1] == label
        )
    except (RuntimeError, OSError, ValueError, IndexError):
        return False


def restart_user_collectors() -> None:
    userctl("daemon-reload")
    userctl("enable", "--now", "byul-split-full-observation.target", STREAM_UNIT)
    userctl("restart", "byul-observation-feed.service", "byul-tetragon-identities.service", STREAM_UNIT)


def install(args: argparse.Namespace) -> None:
    if args.setup_only and (args.gateway_pod is not None or args.gateway_session is not None):
        raise ValueError("setup-only installation does not bind a Gateway session")
    discover = getattr(args, "discover_gateway_kubeconfig", None)
    if discover is not None and (args.setup_only or args.gateway_pod or args.gateway_session or args.dry_run):
        raise ValueError("Gateway discovery is available for live field installation only")
    if not args.setup_only and discover is None and (args.gateway_pod is None or args.gateway_session is None):
        raise ValueError("field installation needs the current Gateway Pod and session")
    if not args.setup_only and any(getattr(args, name) is None for name in ("gateway_url", "token_file", "evidence_token_file", "environment", "run_id", "started_at")):
        raise ValueError("field installation needs Gateway URL, operator token file and scope")
    health_policy = DEFAULT_HEALTH_POLICY
    if not args.dry_run:
        if os.geteuid() != 0:
            raise PermissionError("install must run as root on the approved control worker")
        if not args.setup_only:
            read_checked_file(args.token_file, max_bytes=8192, private=True)
            read_checked_file(args.evidence_token_file, max_bytes=8192, private=True)
        validate_collector_config(args.source_kubeconfig)
        health_policy = discover_health_policy(args.source_kubeconfig)
        if discover is not None:
            token = read_checked_file(args.token_file, max_bytes=8192, private=True).decode().strip()
            args.gateway_pod, args.gateway_session = discover_gateway_binding(
                args.source_kubeconfig, discover, token,
                getattr(args, "discover_gateway_context", CONTEXT))
    units = {
        name: render_unit(name, args.gateway_pod, args.gateway_session,
                          engine_process_namespace=args.engine_process_namespace,
                          engine_process_label=args.engine_process_label, health_policy=health_policy)
        for name in USER_UNITS
    }
    if args.dry_run:
        for name, rendered in units.items():
            command = next((line for line in rendered.splitlines() if line.startswith("ExecStart=")), "target only")
            print(f"would install {name}: {command}")
        print("would verify pinned CLIs, clean legacy units if needed, and install status unit plus two 0600 collector-owned kubeconfigs")
        print("would start host feed, scoped stream, identities and canonical status")
        print("would run host gate" if args.setup_only else "would run full pre-injection gate")
        return
    for binary in ("kubectl", "systemctl", "runuser"):
        if shutil.which(binary) is None:
            raise ValueError(f"required installed binary missing: {binary}")
    for name, pin in PINNED_CLIS.items():
        path = CLI_DIR / name
        if path.is_symlink() or not path.is_file() or file_sha256(path) != pin["binary_sha256"]:
            raise ValueError(f"{name} is not the pinned official CLI; run install-tools first")
    for path in (RUNTIME / ".venv/bin/python", Path("/var/lib/serving-runtime/baseline.json")):
        if not path.exists():
            raise ValueError(f"required existing runtime artifact missing: {path}")
    ubuntu, agent = pwd.getpwnam("ubuntu"), pwd.getpwnam("runtime-agent")
    if 10010 not in os.getgrouplist("ubuntu", ubuntu.pw_gid):
        raise ValueError("ubuntu user manager must have serving-observe GID 10010")
    if not OBS.is_dir() or OBS.stat().st_uid != ubuntu.pw_uid or OBS.stat().st_gid != 10010 or stat.S_IMODE(OBS.stat().st_mode) != 0o2750:
        raise ValueError("existing observation directory owner/GID/mode differs from approved field layout")
    if ETC.exists() and stat.S_IMODE(ETC.stat().st_mode) != 0o711:
        raise ValueError("existing /etc/byul mode differs from approved 0711; do not alter shared configuration")
    check_permissions(args.source_kubeconfig)
    cleanup_legacy_units()
    previous = json.loads(STATE.read_text()) if STATE.exists() else None
    prior_linger = previous["prior_linger"] if previous else run("loginctl", "show-user", "ubuntu", "-p", "Linger", "--value").strip()
    ETC.mkdir(mode=0o711, parents=True, exist_ok=True)
    os.chmod(ETC, 0o711)  # traverse only; each collector file remains 0600
    STATE.write_text(json.dumps({"schema": "byul-host-collector-install/1", "gateway_pod": args.gateway_pod, "gateway_session": args.gateway_session, "prior_linger": prior_linger}) + "\n")
    os.chmod(STATE, 0o600)
    credential_directory(OBS_CONFIG, ubuntu.pw_uid, ubuntu.pw_gid)
    credential_directory(STATUS_CONFIG, agent.pw_uid, agent.pw_gid)
    write_private(OBS_CONFIG, args.source_kubeconfig.read_bytes(), ubuntu.pw_uid, ubuntu.pw_gid)
    write_private(STATUS_CONFIG, args.source_kubeconfig.read_bytes(), agent.pw_uid, agent.pw_gid)
    manifest = host_rotator_manifest(args.rotator_node, args.rotator_image,
                                     ubuntu.pw_uid, ubuntu.pw_gid, agent.pw_uid, agent.pw_gid)
    apply_rotators(args.rotator_operator_kubeconfig, args.source_kubeconfig, manifest)
    home = Path(ubuntu.pw_dir) / ".config/systemd/user"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(home, ubuntu.pw_uid, ubuntu.pw_gid)
    # Preserve one original copy, once. Re-running install never replaces it.
    backup = ETC / "unit-backup"
    backup.mkdir(mode=0o700, exist_ok=True)
    for name in USER_UNITS:
        destination = home / name
        if destination.exists() and not destination.read_text().startswith(MARK):
            copy = backup / name
            if not copy.exists():
                shutil.copy2(destination, copy)
        save_unit(destination, units[name], ubuntu.pw_uid, ubuntu.pw_gid)
    destination = Path("/etc/systemd/system/serving-runtime-tetragon-status.service")
    if destination.exists() and not destination.read_text().startswith(MARK):
        copy = backup / destination.name
        if not copy.exists():
            shutil.copy2(destination, copy)
    save_unit(destination, render_status_unit(), 0, 0)
    run("loginctl", "enable-linger", "ubuntu")
    run("systemctl", "start", f"user@{ubuntu.pw_uid}.service")
    run("systemctl", "daemon-reload")
    restart_user_collectors()
    run("systemctl", "enable", "--now", "serving-runtime-tetragon-status.service")
    run("systemctl", "restart", "serving-runtime-tetragon-status.service")
    check(args, host_only=args.setup_only)


def api(url: str, token: str, path: str) -> dict:
    req = Request(url.rstrip("/") + path, headers={"Authorization": "Bearer " + token})
    with build_opener(NoRedirect()).open(req, timeout=5) as response:
        if response.status != 200:
            raise ValueError(f"Gateway {path} returned {response.status}")
        return json.loads(response.read(4 * 1024 * 1024))


def fresh(path: Path) -> tuple[bool, str]:
    try:
        if path.is_symlink():
            return False, "symlink"
        data = json.loads(path.read_text())
        stamp = datetime.fromisoformat(data["updated_at"].replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - stamp).total_seconds()
        st = path.stat()
        okay = (
            0 <= age <= 15
            and data.get("state") == "running"
            and data.get("kube_context") == CONTEXT
            and data.get("feed_path") == str(OBS / path.name.replace(".heartbeat.json", ".jsonl"))
            and st.st_gid == 10010
            and stat.S_IMODE(st.st_mode) == 0o640
        )
        return okay, f"{age:.1f}s/{data.get('state')}"
    except (OSError, ValueError, KeyError, TypeError):
        return False, "missing-or-invalid"


def operator_exec_samples(path: Path, operator: dict, events: list, engine_nodes: set, session: str, *,
                          namespace: str = NAMESPACE, label: str = ENGINE_LABEL) -> tuple[int, int]:
    """Find the same 17-4 executable in the raw feed and the scoped Gateway window."""
    start = datetime.fromisoformat(operator["started_at"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(operator["ended_at"].replace("Z", "+00:00"))
    pod_uid = operator["pod_uid"]
    key, _, value = label.partition("=")
    if not start.tzinfo or not end.tzinfo or end < start or not pod_uid or operator["exit_code"] != 0:
        raise ValueError("invalid or failed 17-4 operator exec")
    # Allow for the offset between the control host and the engine node.
    start, end = start - timedelta(seconds=1), end + timedelta(seconds=1)
    stamps = set()
    with path.open("rb") as feed:
        size = feed.seek(0, os.SEEK_END)
        offset = max(0, size - 4 * 1024 * 1024 - 1)
        feed.seek(offset)
        lines = feed.read(size - offset).split(b"\n")
    if offset:
        lines = lines[1:]
    for line in lines[:-1]:
        try:
            row = json.loads(line)
            process = row["process_exec"]["process"]
            pod = process["pod"]
            pid = process["pid"]
            if (process["binary"] not in {"/usr/bin/id", "/bin/id"} or pod["uid"] != pod_uid
                    or pod["namespace"] != namespace or pod["pod_labels"].get(key) != value
                    or type(pid) is not int or pid < 1):
                continue
            observed = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
            if observed.tzinfo and start <= observed <= end:
                stamps.add((observed, process["binary"], pid))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    confirmed = 0
    for event in events:
        actor = event.get("identity")
        if event.get("kind") != "process_exec" or not isinstance(actor, dict):
            continue
        attribution = event.get("request_attribution") or {}
        request = attribution.get("request") or {}
        clock = request.get("clock") or {}
        if (actor.get("state") != "confirmed" or actor.get("pod_uid") != pod_uid
                or actor.get("node") not in engine_nodes or attribution.get("actor_state") != "confirmed"
                or clock.get("state") != "bounded" or clock.get("gateway_observation_session_id") != session
                or request.get("clock_derivation") not in (None, "direct", "bridged")):
            continue
        try:
            observed = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if (observed, event.get("binary"), actor.get("pid")) in stamps:
            confirmed += 1
    return len(stamps), confirmed


def gateway_gate_rows(args, started: datetime, matched_nodes: set, namespace: str, label: str) -> list:
    rows = []
    try:
        token = read_checked_file(args.token_file, max_bytes=8192, private=True).decode().strip()
        if not token:
            raise ValueError("empty token")
    except (OSError, ValueError, AttributeError) as error:
        rows.append(("authenticated Gateway API", False, type(error).__name__))
        token = None

    try:
        evidence_token = read_checked_file(args.evidence_token_file, max_bytes=8192, private=True).decode().strip()
        if not evidence_token or evidence_token == token:
            raise ValueError("separate evidence credential required")
    except (OSError, ValueError, AttributeError, TypeError) as error:
        rows.append(("authenticated Gateway evidence API", False, type(error).__name__))
        evidence_token = None

    def fetch(path: str, *, credential=token) -> dict:
        if credential is not None:
            try:
                document = api(args.gateway_url, credential, path)
                if not isinstance(document, dict):
                    raise ValueError("unexpected response")
                return document
            except (OSError, ValueError, TypeError) as error:
                rows.append((path, False, type(error).__name__))
        return {}

    status = fetch("/api/status")
    session = status.get("observation_session_id")
    rows.append(("current Gateway session", session == args.gateway_session, str(session)))
    collectors = fetch("/api/collectors").get("collectors") or []
    by_source = {c.get("source"): c for c in collectors if isinstance(c, dict)}
    for source in ("observation_feed_hubble", "observation_feed_tetragon", "target_pods"):
        state = by_source.get(source, {}).get("state")
        rows.append((source, state == "ok", str(state)))

    for source in ("hubble", "tetragon"):
        matches = []
        for event in fetch(f"/api/observations/evidence?source={source}", credential=evidence_token).get("observations") or []:
            if (not isinstance(event, dict) or event.get("environment") != args.environment
                    or event.get("run_id") != args.run_id or event.get("data_origin") != "real"):
                continue
            try:
                observed = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if observed.tzinfo and observed >= started:
                matches.append(event)
        if source == "hubble":
            good = [e for e in matches if any(isinstance(e.get(side), dict)
                    and e[side].get("namespace") == namespace and e[side].get("pod") for side in ("src", "dst"))]
            rows.append(("hubble scoped sample", bool(good), f"real scope={args.environment}/{args.run_id}; count={len(good)}"))
            continue
        if args.operator_exec_evidence is None:
            rows.append(("17-4 engine process_exec", False, "waiting for --operator-exec-evidence"))
            continue
        try:
            operator = json.loads(args.operator_exec_evidence.read_text())["operator"]
            feed_count, confirmed = operator_exec_samples(
                OBS / "tetragon.jsonl", operator, matches, matched_nodes, args.gateway_session,
                namespace=namespace, label=label,
            )
        except (OSError, ValueError, KeyError, TypeError) as error:
            rows.append(("17-4 engine process_exec", False, type(error).__name__))
        else:
            rows.append(("17-4 engine process_exec", (feed_count, confirmed) == (1, 1),
                         f"raw feed={feed_count}, Gateway current identity and clock={confirmed}"))
    return rows


def check(args: argparse.Namespace, *, host_only: bool = False) -> None:
    rows: list[tuple[str, bool, str]] = []
    for path in (OBS_CONFIG, STATUS_CONFIG):
        okay, detail = installed_token_lifetime(path)
        rows.append((path.name + " token lifetime", okay, detail))
    for name, path in (("byul-observation-token-rotator", OBS_CONFIG),
                       ("byul-status-token-rotator", STATUS_CONFIG)):
        try:
            deployment = json.loads(kubectl(path, '-n', NAMESPACE, 'get', 'deployment', name, '-o', 'json'))
            desired = deployment['spec'].get('replicas', 1)
            ready = deployment.get('status', {}).get('readyReplicas', 0)
            okay = desired == ready == 1
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            okay, ready = False, 0
        rows.append((name + ' ready', okay, f'ready={ready}/1'))
    namespace = getattr(args, "engine_process_namespace", NAMESPACE)
    label = getattr(args, "engine_process_label", ENGINE_LABEL)
    label_key, _, label_value = label.partition("=")
    if not host_only:
        started = datetime.fromisoformat(args.started_at.replace("Z", "+00:00"))
        if started.tzinfo is None:
            raise ValueError("--started-at needs an explicit timezone")
        started = started.astimezone(timezone.utc)
    if os.geteuid() == 0:
        for unit in ("byul-observation-feed.service", "byul-tetragon-identities.service", "byul-tetragon-stream.service"):
            try:
                state = userctl("is-active", unit).strip()
            except RuntimeError:
                state = "inactive"
            rows.append((unit, state == "active", state))
        try:
            state = run("systemctl", "is-active", "serving-runtime-tetragon-status.service").strip()
        except RuntimeError:
            state = "inactive"
        rows.append(("tetragon status service", state == "active", state))
    else:
        rows.append(("systemd service check", False, "run check as root on control worker"))
    if os.geteuid() == 0:
        rows.append(("engine process stream running", active_engine_stream(namespace, label), f"{namespace}/{label}"))
    heartbeat_deadline = time.monotonic() + 30
    for name in ("hubble", "tetragon"):
        heartbeat = OBS / f"{name}.heartbeat.json"
        ok, detail = fresh(heartbeat)
        while not ok and time.monotonic() < heartbeat_deadline:
            time.sleep(2)
            ok, detail = fresh(heartbeat)
        rows.append((name + " heartbeat", ok, detail))
        source = OBS / f"{name}.jsonl"
        try:
            st = source.stat()
            readable = not source.is_symlink() and st.st_gid == 10010 and stat.S_IMODE(st.st_mode) == 0o640
        except OSError:
            readable = False
        rows.append((name + " Gateway path", readable, f"{source} gid10010 mode0640"))
        if host_only:
            agent = ("runuser", "-u", "runtime-agent", "-G", "serving-observe", "--", "test")
            read_ok = subprocess.run((*agent, "-r", str(source)), capture_output=True, check=False).returncode == 0
            write_denied = subprocess.run((*agent, "-w", str(source)), capture_output=True, check=False).returncode != 0
            rows.append((name + " agent read-only", read_ok and write_denied, "read=yes write=no"))
    if host_only:
        for path, owner in ((OBS_CONFIG, "ubuntu"), (STATUS_CONFIG, "runtime-agent")):
            try:
                st = path.stat()
                okay = not path.is_symlink() and st.st_uid == pwd.getpwnam(owner).pw_uid and stat.S_IMODE(st.st_mode) == 0o600
            except (OSError, KeyError):
                okay = False
            rows.append((path.name + " owner/mode", okay, f"{owner} 0600"))
        for name, stamp_name in (("target-pods.json", "collected_at"), ("tetragon-identities.json", "generated_at"), ("tetragon-status/tetragon-state.json", "generated_at")):
            path = OBS / name
            state = "missing"
            try:
                data = json.loads(path.read_text())
                stamp = datetime.fromisoformat(data[stamp_name].replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("collector timestamp needs timezone")
                age = (datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)).total_seconds()
                state = data.get("state")
                state_ok = state == "ok" or (name == "tetragon-status/tetragon-state.json" and state in {"error", "partial", "not_configured"})
                okay = not path.is_symlink() and state_ok and 0 <= age <= 30
            except (OSError, ValueError, TypeError, KeyError):
                okay = False
            rows.append((name + " current path", okay, f"state={state}; age<=30s"))
        print("BYUL collector setup gate")
        for label, okay, detail in rows:
            print(f"{'PASS' if okay else 'STOP'}  {label:32} {detail}")
        if not all(okay for _, okay, _ in rows):
            raise RuntimeError("collector setup gate failed: keep injection disabled")
        return
    current_targets = []
    for name, stamp_name in (("target-pods.json", "collected_at"), ("tetragon-identities.json", "generated_at"), ("tetragon-status/tetragon-state.json", "generated_at")):
        path = OBS / name
        try:
            document = json.loads(path.read_text())
            if name == "target-pods.json":
                current_targets = document.get("items", [])
            stamp = datetime.fromisoformat(document[stamp_name].replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - stamp).total_seconds()
            okay = 0 <= age <= 30 and document.get("state") == "ok"
            detail = f"{age:.1f}s/{document.get('state')}"
        except (OSError, ValueError, KeyError, TypeError):
            okay, detail = False, "missing-or-invalid"
        rows.append((name, okay, detail))
    matched_nodes: set = set()
    try:
        identity = json.loads(read_checked_file(OBS / "tetragon-identities.json", max_bytes=2 * 1024 * 1024))
        engine_nodes = {
            pod.get("spec", {}).get("nodeName") for pod in current_targets
            if pod.get("metadata", {}).get("namespace", NAMESPACE) == namespace
            and pod.get("metadata", {}).get("labels", {}).get(label_key) == label_value
            and pod.get("status", {}).get("phase") == "Running"
        }
        engine_nodes.discard(None)
        clock_nodes = {
            row.get("node") for row in identity.get("node_coverage", []) if row.get("clock_sample") is True
        }
        matched_nodes = engine_nodes & clock_nodes
        rows.append(("engine node clock sample", bool(matched_nodes), ",".join(sorted(matched_nodes)) or "absent"))
    except (OSError, ValueError, TypeError):
        rows.append(("engine node clock sample", False, "missing-or-invalid"))
    rows.extend(gateway_gate_rows(args, started, matched_nodes, namespace, label))
    print("BYUL collector pre-injection gate")
    for label, okay, detail in rows:
        print(f"{'PASS' if okay else 'STOP'}  {label:32} {detail}")
    if not all(okay for _, okay, _ in rows):
        raise RuntimeError("collector gate failed: do not inject; collect evidence and run recovery")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    tools = sub.add_parser("install-tools")
    tools.add_argument("--dry-run", action="store_true")
    cleanup = sub.add_parser("cleanup-legacy")
    cleanup.add_argument("--dry-run", action="store_true")
    render = sub.add_parser("render-rbac")
    render.add_argument("--tetragon-pod", action="append", required=True)
    render.add_argument("--relay-pod", action="append", required=True)
    token = sub.add_parser("issue")
    token.add_argument("--issuer-kubeconfig", type=Path, required=True)
    token.add_argument("--output", type=Path, required=True)
    token.add_argument("--allow-control-node-admin", action="store_true", help="only for the explicitly approved control-node administrator session; never transfer that kubeconfig")
    token.add_argument("--minimum-lifetime-seconds", type=int, default=10800)
    for name in ("install", "check", "check-host"):
        item = sub.add_parser(name)
        item.add_argument("--engine-process-namespace", default=NAMESPACE)
        item.add_argument("--engine-process-label", default=ENGINE_LABEL)
        if name == "check-host":
            continue
        required = name == "check"
        item.add_argument("--gateway-pod", required=required)
        item.add_argument("--gateway-session", required=required)
        item.add_argument("--gateway-url", required=required)
        for flag in ("--token-file", "--evidence-token-file"):
            item.add_argument(flag, type=Path, required=required)
        item.add_argument("--environment", required=required)
        item.add_argument("--run-id", required=required)
        item.add_argument("--started-at", required=required, help="field start time as RFC3339 with timezone")
        item.add_argument("--operator-exec-evidence", type=Path, help="17-4 overlap.json with operator pod_uid and exec interval")
        if name == "install":
            item.add_argument("--source-kubeconfig", type=Path, required=True)
            item.add_argument('--rotator-node', required=True, help='current Kubernetes name of this control node')
            item.add_argument('--rotator-image', required=True, help='pinned customer Python image digest')
            item.add_argument('--rotator-operator-kubeconfig', type=Path, required=True,
                              help='operator credential used only to apply and wait for the two rotator Pods')
            item.add_argument("--discover-gateway-kubeconfig", type=Path,
                              help="existing operator kubeconfig with permission to forward the current Gateway Pod")
            item.add_argument("--discover-gateway-context", default=CONTEXT,
                              help="context in the operator kubeconfig (default: current runtime context)")
            item.add_argument("--setup-only", action="store_true", help="start host collectors without a GPU/Gateway session")
            item.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.action == "install-tools":
        install_tools(args.dry_run)
    elif args.action == "cleanup-legacy":
        cleanup_legacy_units(args.dry_run)
    elif args.action == "render-rbac":
        print(json.dumps(rbac(args.tetragon_pod, args.relay_pod), indent=2))
    elif args.action == "issue":
        issue(args)
    elif args.action == "install":
        install(args)
    elif args.action == "check-host":
        check(args, host_only=True)
    else:
        check(args)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, PermissionError, OSError, tarfile.TarError) as error:
        print(f"STOP: {error}", file=sys.stderr)
        sys.exit(1)

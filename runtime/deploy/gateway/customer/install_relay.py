#!/usr/bin/env python3
"""Install or remove the customer control-node engine observation relay unit."""

import argparse
from contextlib import redirect_stdout
from io import StringIO
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import threading
import time
from tempfile import TemporaryDirectory

from collector_rbac import issue, read_kubernetes, relay_binding


MARK = "# managed-by: byul-customer-relay/1\n"
UNIT = Path("/etc/systemd/system/byul-customer-relay.service")
REQUIRED = {"python", "runtime_root", "kubeconfig", "context", "namespace", "engine_node",
            "management_dir", "audit_dir", "state_dir", "approved_dir",
            "asset_report_dir", "gpu_dir"}
TIMING = {
    "interval_s": "--interval", "asset_interval_s": "--asset-interval",
    "asset_timeout_s": "--asset-timeout", "gpu_interval_s": "--gpu-interval",
}
STABLE_AGENT_POD = "byul-node-agent-0"
SAFE = re.compile(r"[A-Za-z0-9_./:@=,+-]+\Z")


def settings(path):
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or set(value) - TIMING.keys() - {"agent_pod", "runtime_uid", "reader_gid"} != REQUIRED:
        raise ValueError("relay settings fields differ from template")
    ids = (value.get("runtime_uid", 10000), value.get("reader_gid", 10010))
    if any(type(n) is not int or not 0 < n < 2**31 for n in ids) or ids[0] == ids[1]:
        raise ValueError("relay requires distinct non-root IDs")
    for key, item in value.items():
        if key in TIMING:
            if type(item) not in (int, float) or not 0 < item < threading.TIMEOUT_MAX:
                raise ValueError(f"{key} must be positive and below the platform timeout limit")
            continue
        if key in {"runtime_uid", "reader_gid"}:
            continue
        if not isinstance(item, str) or not SAFE.fullmatch(item):
            raise ValueError(f"unsafe {key}")
        if key.endswith(("_dir", "_root")) or key in ("python", "kubeconfig"):
            if not Path(item).is_absolute() or ".." in Path(item).parts:
                raise ValueError(f"{key} must be an absolute canonical path")
    if "agent_pod" in value and value["agent_pod"] != STABLE_AGENT_POD:
        raise ValueError("agent_pod must be the customer StatefulSet Pod")
    return value


def render(cfg, controller_uid=None):
    uid, reader = cfg.get("runtime_uid", 10000), cfg.get("reader_gid", 10010)
    command = [cfg["python"], "-B", "-m", "tools.node_observation_relay", "run",
               "--context", cfg["context"], "--namespace", cfg["namespace"],
               "--node", cfg["engine_node"], "--expect-uid", str(uid),
               "--management-dir", cfg["management_dir"],
               "--audit-dir", cfg["audit_dir"], "--state-dir", cfg["state_dir"],
               "--asset-manifest", cfg["approved_dir"] + "/asset-manifest.json",
               "--asset-report", cfg["asset_report_dir"] + "/asset-report.json",
               "--gpu-state", cfg["gpu_dir"] + "/gpu-state.json"]
    for key, option in TIMING.items():
        if key in cfg:
            command.extend([option, str(cfg[key])])
    if cfg.get("agent_pod") is not None:
        if not isinstance(controller_uid, str) or not re.fullmatch(r"[a-z0-9-]{1,64}", controller_uid):
            raise ValueError("stable relay requires the verified StatefulSet UID")
        command.extend(("--agent-pod", cfg["agent_pod"], "--agent-controller-uid", controller_uid))
    writable = " ".join(cfg[key] for key in ("management_dir", "audit_dir", "state_dir",
                                            "asset_report_dir", "gpu_dir"))
    return (MARK + "[Unit]\nDescription=BYUL customer control-node relay\n"
            "After=network-online.target\nWants=network-online.target\n"
            f"[Service]\nType=simple\nUser={uid}\nGroup={uid}\nSupplementaryGroups={reader}\nUMask=0027\n"
            f"Environment=KUBECONFIG={cfg['kubeconfig']}\n"
            f"Environment=PYTHONPATH={cfg['runtime_root']}/src\n"
            "Environment=PATH=/usr/local/bin:/usr/bin:/bin\n"
            "Environment=KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false\n"
            f"WorkingDirectory={cfg['runtime_root']}\nExecStart={' '.join(command)}\n"
            "Restart=on-failure\nRestartSec=10\nPrivateTmp=true\n"
            "ProtectSystem=strict\nProtectHome=true\n"
            f"ReadWritePaths={writable}\nReadOnlyPaths={cfg['approved_dir']}\n"
            "NoNewPrivileges=true\n[Install]\nWantedBy=multi-user.target\n")


def verify_relay_identity(uid, reader):
    try:
        user = pwd.getpwuid(uid)
        groups = grp.getgrgid(uid), grp.getgrgid(reader)
    except KeyError as error:
        raise PermissionError("reserved BYUL relay user or group is missing") from error
    if (
        (user.pw_name, user.pw_gid, user.pw_shell) != ("byul-runtime", uid, "/usr/sbin/nologin")
        or tuple(group.gr_name for group in groups) != ("byul-runtime", "byul-observe")
    ):
        raise PermissionError("relay identity conflicts with the reserved BYUL user or group")


def provision_credential(cfg):
    uid = cfg.get("runtime_uid", 10000)
    verify_relay_identity(uid, cfg.get("reader_gid", 10010))
    path = Path(cfg["kubeconfig"])
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != uid:
            raise PermissionError("relay kubeconfig must be a 0600 regular file owned by the relay UID")

    context, namespace = cfg["context"], cfg["namespace"]
    kubectl = ["kubectl", "--context", context, "-n", namespace]
    deadline = time.monotonic() + 30
    configured_pod = cfg.get("agent_pod")
    controller_uid = None
    if configured_pod is not None:
        if configured_pod != STABLE_AGENT_POD:
            raise ValueError("unknown stable agent Pod")
        controller = read_kubernetes(
            [*kubectl, "get", "statefulset", "byul-node-agent", "-o", "json"], deadline=deadline,
        )
        owner = json.loads(controller.stdout)
        controller_uid = owner["metadata"]["uid"]
        if (owner["metadata"].get("name") != "byul-node-agent" or owner["spec"].get("replicas") != 1
                or not re.fullmatch(r"[a-z0-9-]{1,64}", controller_uid)):
            raise ValueError("expected the approved singleton node-agent controller")
    while True:
        result = read_kubernetes(
            [*kubectl, "get", "pods", "-l", "app=byul-node-agent",
             "--field-selector", f"spec.nodeName={cfg['engine_node']}", "-o", "json"],
            deadline=deadline,
        )
        ready = [
            pod["metadata"]["name"] for pod in json.loads(result.stdout)["items"]
            if pod["spec"]["nodeName"] == cfg["engine_node"] and pod["status"]["phase"] == "Running"
            and not pod["metadata"].get("deletionTimestamp")
            and any(c["type"] == "Ready" and c["status"] == "True" for c in pod["status"].get("conditions", []))
        ]
        if configured_pod is not None:
            ready = [
                pod["metadata"]["name"] for pod in json.loads(result.stdout)["items"]
                if pod["metadata"]["name"] == configured_pod and pod["metadata"]["name"] in ready
                and any(ref.get("controller") is True and ref.get("kind") == "StatefulSet"
                        and ref.get("name") == "byul-node-agent" and ref.get("uid") == controller_uid
                        for ref in pod["metadata"].get("ownerReferences", ()))
            ]
        if len(ready) == 1:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("expected exactly one ready engine-node agent")
        time.sleep(min(1, remaining / 2))
    args = argparse.Namespace(namespace=namespace, service_account="byul-relay", agent_pod=ready, context=context)
    manifest = json.dumps(relay_binding(args))
    for options in (["--dry-run=server"], []):
        subprocess.run([*kubectl, "apply", *options, "-f", "-"], input=manifest, text=True, check=True, timeout=30)

    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".byul-relay-", dir=path.parent) as directory:
        args.output = Path(directory) / "credential"
        with redirect_stdout(StringIO()):
            issue(args)
        relay_kubectl = [*kubectl, "--kubeconfig", str(args.output)]
        listing = read_kubernetes([*relay_kubectl, "get", "pods", "-o", "json"])
        pod_names = {pod["metadata"]["name"] for pod in json.loads(listing.stdout)["items"]}
        if ready[0] not in pod_names:
            raise PermissionError("the selected relay Pod changed during installation")
        permissions = [(f"pods/{ready[0]}", "yes"), ("pods", "no")]
        permissions.extend((f"pods/{name}", "no") for name in sorted(pod_names - {ready[0]}))
        for resource, expected in permissions:
            permission = read_kubernetes(
                [*relay_kubectl, "auth", "can-i", "create", resource, "--subresource=exec"],
                check=False,
            )
            if permission.stdout.strip() != expected or permission.returncode != (0 if expected == "yes" else 1):
                raise PermissionError("relay credential does not match the named Pod authorization")
        os.chown(args.output, uid, uid)
        os.replace(args.output, path)
    return controller_uid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "remove"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    cfg = settings(args.config)
    if UNIT.exists() and not UNIT.read_text().startswith(MARK):
        raise PermissionError("unmanaged relay unit exists")
    if args.dry_run:
        print(("would write" if args.action == "install" else "would remove") + f" {UNIT}")
        return
    if args.action == "install":
        controller_uid = provision_credential(cfg)
        UNIT.write_text(render(cfg, controller_uid))
        UNIT.chmod(0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", UNIT.name], check=True)
        subprocess.run(["systemctl", "restart", UNIT.name], check=True)
    elif UNIT.exists():
        subprocess.run(["systemctl", "disable", "--now", UNIT.name], check=True)
        UNIT.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)


if __name__ == "__main__":
    main()

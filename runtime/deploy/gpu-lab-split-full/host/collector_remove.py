#!/usr/bin/env python3
"""Stop the trial collectors, remove their limited credentials and exact RBAC."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import sys

from collector_install import CONTEXT, ETC, MARK, OBS_CONFIG, SA, STATE, STATUS_CONFIG, USER_UNITS, no_admin, run, userctl


def host(dry_run: bool) -> None:
    if dry_run:
        print("would stop/disable BYUL observation target, feed, identities, stream and canonical status")
        print("would restore prior unit files, delete /etc/byul collector kubeconfigs, keep observation evidence")
        return
    if os.geteuid() != 0:
        raise PermissionError("host removal requires root on the approved control worker")
    if not STATE.exists():
        print("collector install state absent; no host files removed")
        return
    state = json.loads(STATE.read_text())
    errors = []
    for operation in (
        lambda: userctl("disable", "--now", "byul-split-full-observation.target", "byul-tetragon-stream.service"),
        lambda: userctl("stop", "byul-observation-feed.service", "byul-tetragon-identities.service"),
        lambda: run("systemctl", "disable", "--now", "serving-runtime-tetragon-status.service"),
    ):
        try:
            operation()
        except RuntimeError as error:
            errors.append(str(error))
    ubuntu = pwd.getpwnam("ubuntu")
    home = Path(ubuntu.pw_dir) / ".config/systemd/user"
    backup = ETC / "unit-backup"
    for name in USER_UNITS:
        destination = home / name
        if destination.exists() and destination.read_text().startswith(MARK):
            destination.unlink()
            original = backup / name
            if original.exists():
                shutil.copy2(original, destination)
                os.chown(destination, ubuntu.pw_uid, ubuntu.pw_gid)
                original.unlink()
    status = Path("/etc/systemd/system/serving-runtime-tetragon-status.service")
    if status.exists() and status.read_text().startswith(MARK):
        status.unlink()
        original = backup / status.name
        if original.exists():
            shutil.copy2(original, status)
            original.unlink()
    for path in (OBS_CONFIG, STATUS_CONFIG):
        path.unlink(missing_ok=True)
    STATE.unlink()
    userctl("daemon-reload")
    run("systemctl", "daemon-reload")
    if state.get("prior_linger") == "no":
        run("loginctl", "disable-linger", "ubuntu")
    if errors:
        raise RuntimeError("credential and unit files removed, but service stop must be checked: " + "; ".join(errors))
    print("host collector units stopped; limited kubeconfigs removed; original units restored but not started")


def rbac(config: Path, dry_run: bool, allow_control_node_admin: bool = False) -> None:
    operations = [
        ("deployment", "byul-observation-token-rotator", "serving-lab"),
        ("deployment", "byul-status-token-rotator", "serving-lab"),
        ("configmap", "byul-observation-token-rotator", "serving-lab"),
        ("configmap", "byul-status-token-rotator", "serving-lab"),
        ("clusterrolebinding", SA + "-policy-scope", None),
        ("clusterrole", SA + "-policy-scope", None),
        ("rolebinding", SA, "kube-system"),
        ("role", SA, "kube-system"),
        ("rolebinding", SA, "serving-lab"),
        ("role", SA, "serving-lab"),
        ("serviceaccount", SA, "serving-lab"),
    ]
    if dry_run:
        for kind, name, namespace in operations:
            print(f"would delete {namespace or 'cluster'}/{kind}/{name}")
        return
    if not allow_control_node_admin:
        no_admin(config)
    for kind, name, namespace in operations:
        command = ["kubectl", "--kubeconfig", str(config)]
        if not allow_control_node_admin:
            command += ["--context", CONTEXT]
        if namespace:
            command += ["-n", namespace]
        run(*command, "delete", kind, name, "--ignore-not-found=true")
    print("exact collector rotators, RBAC and ServiceAccount removed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    host_parser = sub.add_parser("host")
    host_parser.add_argument("--dry-run", action="store_true")
    rbac_parser = sub.add_parser("rbac")
    rbac_parser.add_argument("--provisioner-kubeconfig", type=Path, required=True)
    rbac_parser.add_argument("--dry-run", action="store_true")
    rbac_parser.add_argument("--allow-control-node-admin", action="store_true", help="only for the explicitly approved control-node administrator session")
    args = parser.parse_args()
    if args.action == "host":
        host(args.dry_run)
    else:
        rbac(args.provisioner_kubeconfig, args.dry_run, args.allow_control_node_admin)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, PermissionError) as error:
        print(f"STOP: {error}", file=sys.stderr)
        sys.exit(1)

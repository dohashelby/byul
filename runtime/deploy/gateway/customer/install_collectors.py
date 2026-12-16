#!/usr/bin/env python3
"""Install or remove only BYUL customer host collector systemd user units.

Run as the dedicated collector UID. A customer security operator supplies a
scoped kubeconfig separately; this script never grants Kubernetes privileges.
"""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from collector_rbac import read_kubernetes
# Use the source tree for standalone dry runs, the wheel on installed nodes.
if __name__ == "__main__":
    _here = Path(__file__).resolve().parent
    _src = _here.parents[2] / "src" if _here.name == "customer" and _here.parent.name == "gateway" else _here / "runtime/src"
    if (_src / "serving_runtime/config/config.py").is_file() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from serving_runtime.config.config import snapshot_poll_settings

MARK = "# managed-by: byul-customer-collector/1\n"
UNITS = ("byul-customer-feed.service", "byul-customer-stream.service",
         "byul-customer-identities.service", "byul-customer-engine-receipts.service",
         "byul-customer-tetragon-status.service")
FIELDS = {"python", "runtime_root", "kubeconfig", "context", "namespace",
          "engine_selector", "output_dir", "reader_gid", "policies"}
CLOCK_BINDING = {"gateway_pod", "gateway_session"}
OPTIONAL_FIELDS = {"sensor_namespace", "hubble_service", "hubble_port", "hubble_local_port", "tetragon_selector",
                    "required_policies", "engine_kind", "engine_container", "identity_poll_seconds", "gateway_selector",
                    "tetragon_container", "collector_interval_s", "collector_stale_after_s", "target_snapshot_interval_s"}
# This installer's output directory is on the host. The Gateway reads it here.
GATEWAY_OBSERVATION_DIR = "/srv/serving/observation"
SAFE = re.compile(r"[A-Za-z0-9_./:@=,+-]+\Z")


def settings(path: Path) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or set(doc) - FIELDS - CLOCK_BINDING - OPTIONAL_FIELDS or FIELDS - set(doc):
        raise ValueError("collector settings fields differ from the template")
    if doc.get("engine_kind", "vllm") not in ("vllm", "sglang"):
        raise ValueError("engine_kind must be vllm or sglang")
    interval = doc.get("identity_poll_seconds", 2)
    if type(interval) is not int or not 1 <= interval <= 10:
        raise ValueError("identity_poll_seconds must be an integer from 1 to 10")
    for field in ("engine_container", "tetragon_container"):
        if field not in doc:
            continue
        container = doc[field]
        if not isinstance(container, str) or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", container):
            raise ValueError(f"{field} must be a Kubernetes container name")
    binding = doc.keys() & CLOCK_BINDING
    if "gateway_selector" in doc:
        selector = doc["gateway_selector"]
        if binding or not isinstance(selector, str) or not re.fullmatch(r"[a-zA-Z0-9_.=/,-]{1,253}", selector):
            raise ValueError("gateway_selector must be a label selector without a fixed Pod or session")
    elif binding != CLOCK_BINDING or not isinstance(doc.get("gateway_session"), str) or not re.fullmatch(
        r"[0-9a-f]{32}", doc["gateway_session"],
    ):
        raise ValueError("clock collection requires a Gateway selector or a fixed Pod and observation session")
    for key in (FIELDS - {"reader_gid", "policies"}) | binding:
        if not isinstance(doc[key], str) or not SAFE.fullmatch(doc[key]):
            raise ValueError(f"{key} has unsafe characters")
    if type(doc["reader_gid"]) is not int or doc["reader_gid"] <= 0:
        raise ValueError("reader_gid must be a positive integer")
    # Match the equality selectors accepted by both target and receipt readers.
    labels = {}
    for term in doc["engine_selector"].split(","):
        match = re.fullmatch(
            r"((?:[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)"
            r"==?([A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)", term,
        )
        if not match or match[1] in labels:
            raise ValueError("engine_selector requires unique KEY=VALUE labels")
        labels[match[1]] = match[2]
    doc["engine_selector"] = ",".join(f"{key}={value}" for key, value in labels.items())
    if not isinstance(doc["policies"], list) or not doc["policies"] or any(
        not isinstance(item, str) or not SAFE.fullmatch(item) for item in doc["policies"]
    ):
        raise ValueError("policies must contain names")
    for key in ("python", "runtime_root", "kubeconfig", "output_dir"):
        if not Path(doc[key]).is_absolute() or ".." in Path(doc[key]).parts:
            raise ValueError(f"{key} must be an absolute canonical path")
    if "tetragon_selector" in doc and (
        not isinstance(doc["tetragon_selector"], str)
        or not re.fullmatch(r"[a-zA-Z0-9_.=/,-]{1,253}", doc["tetragon_selector"])
    ):
        raise ValueError("invalid tetragon_selector")
    for key in ("sensor_namespace", "hubble_service"):
        if key in doc and (not isinstance(doc[key], str) or len(doc[key]) > 63
                           or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", doc[key])):
            raise ValueError(f"invalid {key}")
    for key in ("hubble_port", "hubble_local_port"):
        if key in doc and (type(doc[key]) is not int or not 1 <= doc[key] <= 65535):
            raise ValueError(f"invalid {key}")
    required = doc.get("required_policies", [])
    if not isinstance(required, list) or any(
        not isinstance(name, str) or not SAFE.fullmatch(name) for name in required
    ):
        raise ValueError("required_policies must contain names")
    if set(required) - set(doc["policies"]):
        raise ValueError("missing required policy subscriptions")
    snapshot_poll_settings(doc)
    return doc


def unit(command: list[str], cfg: dict, name: str) -> str:
    return (MARK + "[Unit]\nDescription=BYUL customer " + name + "\n"
            "[Service]\nType=simple\n"
            f"WorkingDirectory={cfg['runtime_root']}\n"
            f"Environment=PYTHONPATH={cfg['runtime_root']}/src\n"
            f"Environment=KUBECONFIG={cfg['kubeconfig']}\n"
            "Environment=PATH=/usr/local/bin:/usr/bin:/bin\n"
            "ExecStart=" + " ".join(command) + "\n"
            "Restart=on-failure\nRestartSec=5\n"
            "[Install]\nWantedBy=default.target\n")


def render(cfg: dict) -> dict[str, str]:
    py, root, context, ns = (cfg[key] for key in ("python", "runtime_root", "context", "namespace"))
    output, group = cfg["output_dir"], str(cfg["reader_gid"])
    common = [py, "-B", "-m"]
    interval, poll, stale = snapshot_poll_settings(cfg)
    result = {
        UNITS[0]: unit(common + ["tools.k8s_observation_feed", "--kube-context", context,
                       "--target-namespace", ns, "--target-selector", cfg["engine_selector"],
                       "--target-container", cfg.get("engine_container", "engine"),
                       "--target-interval", str(interval), "--gateway-collector-interval", str(poll), "--gateway-stale-after", str(stale),
                       "--output-dir", output, "--reader-group", group, "--phase-timeline",
                       "--phase-engine", cfg.get("engine_kind", "vllm"),
                       "--hubble-only", "--include-forwarded",
                       "--hubble-heartbeat-feed-path", GATEWAY_OBSERVATION_DIR + "/hubble.jsonl"],
                       cfg, "Hubble and target snapshot feed"),
        UNITS[1]: unit(common + ["tools.tetragon_stream", "--context", context,
                       "--namespace", ns, *sum((["--policy", name] for name in cfg["policies"]), []),
                       "--output", output, "--reader-group", group,
                       "--heartbeat-feed-path", GATEWAY_OBSERVATION_DIR + "/tetragon.jsonl",
                       "--engine-process-events", "--engine-process-namespace", ns,
                       "--engine-process-label", cfg["engine_selector"]], cfg, "Tetragon stream"),
    }
    gateway = (
        ["--clock-gateway-selector", cfg["gateway_selector"]]
        if "gateway_selector" in cfg else
        ["--clock-gateway-pod", cfg["gateway_pod"], "--clock-gateway-session-id", cfg["gateway_session"]]
    )
    result[UNITS[2]] = unit(common + ["tools.tetragon_identities", "--context", context,
                            "--namespace", ns, "--selector", cfg["engine_selector"],
                            "--output", output + "/tetragon-identities.json",
                            "--reader-group", group, "--watch", "--interval", str(cfg.get("identity_poll_seconds", 2)),
                            "--clock-history", "120", *gateway],
                            cfg, "Tetragon identities and clocks")
    receipts = common + ["tools.engine_receipts", "--context", context, "--namespace", ns,
                         "--selector", cfg["engine_selector"]]
    if "engine_container" in cfg:
        receipts.extend(["--container", cfg["engine_container"]])
    receipts.extend(["--output", output + "/engine-receipts/engine-receipts.json", "--watch"])
    result[UNITS[3]] = unit(receipts, cfg, "Engine request receipts")
    snapshot_directory = output + "/tetragon-status"
    snapshot = snapshot_directory + "/tetragon-state.json"
    watch = common + ["tools.tetragon_status", "--watch", "--context", context,
                      "--engine-namespace", ns, "--engine-selector", cfg["engine_selector"],
                      "--output", "%t/byul-customer-tetragon-status/private.json",
                      "--evidence-dir", "%t/byul-customer-tetragon-status/evidence",
                      "--public-output", snapshot, "--reader-group", group]
    for policy in cfg["policies"]:
        watch.extend(["--require-policy", policy])
    template = Path(__file__).with_name(UNITS[4] + ".in").read_text(encoding="utf-8")
    result[UNITS[4]] = MARK + template.format(
        working_directory=root, kubeconfig=cfg["kubeconfig"], snapshot=snapshot,
        command=" ".join(watch), reader_gid=group, snapshot_directory=snapshot_directory,
    )
    if cfg.keys() & {"sensor_namespace", "hubble_service", "hubble_port", "hubble_local_port", "tetragon_selector", "tetragon_container"}:
        for name in (UNITS[0], UNITS[1], UNITS[2], UNITS[4]):
            if name == UNITS[0] and not cfg.keys() & {"sensor_namespace", "hubble_service", "hubble_port", "hubble_local_port", "tetragon_selector"}:
                continue
            env = f"Environment=BYUL_SENSOR_NAMESPACE={cfg.get('sensor_namespace', 'kube-system')}\n"
            if name == UNITS[0]:
                env += f"Environment=BYUL_HUBBLE_SERVICE={cfg.get('hubble_service', 'hubble-relay')}\n"
                env += f"Environment=BYUL_HUBBLE_PORT={cfg.get('hubble_port', 80)}\n"
                if "hubble_local_port" in cfg:
                    env += f"Environment=BYUL_HUBBLE_LOCAL_PORT={cfg['hubble_local_port']}\n"
                env += "Environment=KUBECTL_PORT_FORWARD_WEBSOCKETS=false\n"
            else:
                env += "Environment=KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false\n"
                env += f"Environment=BYUL_TETRAGON_CONTAINER={cfg.get('tetragon_container', 'tetragon')}\n"
                if "tetragon_selector" in cfg:
                    env += f"Environment=BYUL_TETRAGON_SELECTOR={cfg['tetragon_selector']}\n"
            result[name] = result[name].replace("ExecStart=", env + "ExecStart=", 1)
    return result


def verify_policies(cfg: dict) -> None:
    result = read_kubernetes(
        ["kubectl", "--kubeconfig", cfg["kubeconfig"], "--context", cfg["context"],
         "-n", cfg["namespace"], "get", "tracingpoliciesnamespaced", "-o", "json"],
    )
    items = json.loads(result.stdout)["items"]
    names = {policy["metadata"]["name"] for policy in items}
    if set(cfg["policies"]) - names:
        raise ValueError("approved tracing policy is absent from the serving namespace")

    # Runtime renders matchLabels. Ignore unrelated workloads in a shared namespace.
    selector = {}
    for term in cfg["engine_selector"].split(","):
        match = re.fullmatch(r"([^=]+)==?([^=]*)", term.strip())
        if match:
            selector[match[1].strip()] = match[2].strip()
    required = set(cfg.get("required_policies", []))
    for policy in items:
        metadata = policy["metadata"]
        if not metadata.get("annotations", {}).get("serving-runtime.local/rule-id"):
            continue
        labels = policy.get("spec", {}).get("podSelector", {}).get("matchLabels", {})
        if not any(key in selector and selector[key] != value for key, value in labels.items()):
            required.add(metadata["name"])
    missing = required - set(cfg["policies"])
    if missing:
        raise ValueError("missing required policy subscriptions: " + ", ".join(sorted(missing)))


def command(*args: str) -> None:
    subprocess.run(args, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "remove"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    cfg = settings(args.config)
    home = Path.home() / ".config/systemd/user"
    if args.action == "install":
        if not args.dry_run:
            credential = Path(cfg["kubeconfig"])
            if (credential.is_symlink() or credential.stat().st_uid != os.geteuid()
                    or stat.S_IMODE(credential.stat().st_mode) != 0o600):
                raise PermissionError("collector kubeconfig must be owner-only 0600")
            if cfg["reader_gid"] not in os.getgroups():
                raise PermissionError("collector UID lacks the reader group")
            verify_policies(cfg)
            home.mkdir(mode=0o700, parents=True, exist_ok=True)
        units = render(cfg)
        for name, content in units.items():
            path = home / name
            if path.exists() and not path.read_text().startswith(MARK):
                raise FileExistsError(f"unmanaged unit exists: {path}")
            if args.dry_run:
                print(f"would write {path}: {content.split('ExecStart=')[1].splitlines()[0]}")
            else:
                path.write_text(content, encoding="utf-8")
                path.chmod(0o600)
        if not args.dry_run:
            command("systemctl", "--user", "daemon-reload")
            command("systemctl", "--user", "enable", *units)
            command("systemctl", "--user", "restart", *units)
    else:
        for name in UNITS:
            path = home / name
            if not path.exists():
                continue
            if not path.read_text().startswith(MARK):
                raise PermissionError(f"will not remove unmanaged unit: {path}")
            if args.dry_run:
                print(f"would stop and remove {path}")
            else:
                command("systemctl", "--user", "disable", "--now", name)
                path.unlink()
        if not args.dry_run:
            command("systemctl", "--user", "daemon-reload")


if __name__ == "__main__":
    main()

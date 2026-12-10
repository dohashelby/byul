"""Publish the current owned REQ-13 engine to the dedicated Gateway mount."""

import argparse
from hashlib import sha256
import json
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
from threading import Event
from time import monotonic
from urllib.request import ProxyHandler, Request, build_opener

from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod

from prepare_req13_private_trial import LEASE_SECONDS, NS, WORKER


COLLECTOR = Path("/var/lib/byul-env-s/k8s_observation_feed.py")
COLLECTOR_SHA256 = "d356c99a788098288b9cf21ee28a6f9b1cbabab21f0dfb72b7363105c484d96a"
OBSERVER = "system:serviceaccount:serving-lab:observer"
CONTEXT = "byul-aws-lab"
SNAPSHOT = "req13-target-pods.json"
API_LIMIT = 2 * 1024 * 1024
READINESS_RECOVERY_SECONDS = 30


def verify_seoul_worker(expected, *, open_url=None):
    if (type(expected) is not dict or set(expected) != {"accountId", "instanceId", "privateIp", "region"}
            or not isinstance(expected["accountId"], str) or not re.fullmatch(r"[0-9]{12}", expected["accountId"])
            or expected["instanceId"] != "i-0fc051a71be0b592a" or expected["region"] != "ap-northeast-2"
            or not isinstance(expected["privateIp"], str) or not IPv4Address(expected["privateIp"]).is_private):
        raise ValueError("REQ13_FEED_WORKER_SELECTOR_INVALID")
    if open_url is None:
        open_url = build_opener(ProxyHandler({})).open
    endpoint = "http://169.254.169.254/latest"
    request = Request(endpoint + "/api/token", method="PUT",
                      headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    with open_url(request, timeout=4) as response:
        token = response.read(4097)
    if not 0 < len(token) <= 4096:
        raise ValueError("REQ13_FEED_IMDS_TOKEN_INVALID")
    request = Request(endpoint + "/dynamic/instance-identity/document",
                      headers={"X-aws-ec2-metadata-token": token.decode("ascii")})
    with open_url(request, timeout=4) as response:
        actual = strict_json(response.read(16385), limit=16384)
    if not isinstance(actual, dict) or any(actual.get(key) != value for key, value in expected.items()):
        raise ValueError("REQ13_FEED_WORKER_IDENTITY_CHANGED")


def read_private(path, limit):
    if any(item.is_symlink() for item in (path, *path.parents)):
        raise ValueError("REQ13_FEED_INPUT_LINK")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        state = os.fstat(stream.fileno())
        if (not stat.S_ISREG(state.st_mode) or state.st_uid != 0 or stat.S_IMODE(state.st_mode) != 0o600
                or not 0 < state.st_size <= limit):
            raise ValueError("REQ13_FEED_INPUT_UNVERIFIED")
        raw = stream.read(limit + 1)
    if len(raw) != state.st_size:
        raise ValueError("REQ13_FEED_INPUT_CHANGED")
    return raw


class OwnedPodQuery:
    """Publish only Ready snapshots and allow a bounded wait for the same Pod."""

    def __init__(self, run, binding, invoke, *, clock=monotonic):
        self.run = run
        self.binding = binding
        self.invoke = invoke
        self.clock = clock
        self.not_ready_since = None
        self.may_recover = False

    def __call__(self, argv, **kwargs):
        self.may_recover = False
        result = self.invoke(argv, **kwargs)
        if result.returncode:
            return result
        try:
            listing = strict_json(result.stdout.encode(), limit=API_LIMIT)
            pod, = listing["items"]
            namespace = {"uid": self.binding["namespace_uid"]}
            verify_owned_pod(pod, namespace, self.binding, self.run, require_ready=False)
        except (AttributeError, KeyError, TypeError, ValueError):
            return subprocess.CompletedProcess(argv, 1, "", "")

        try:
            verify_owned_pod(pod, namespace, self.binding, self.run)
        except (AttributeError, KeyError, TypeError):
            return subprocess.CompletedProcess(argv, 1, "", "")
        except ValueError:
            now = self.clock()
            if self.not_ready_since is None:
                self.not_ready_since = now
            self.may_recover = now - self.not_ready_since < READINESS_RECOVERY_SECONDS
            return subprocess.CompletedProcess(argv, 1, "", "")

        self.not_ready_since = None
        return result


def open_writer(root, binding, run, observer_config, *, collector=COLLECTOR):
    """Use the pinned Runtime producer and the existing read-only test identity."""
    validate_container_binding(binding)
    if (binding["namespace"] != NS or binding["container"] != "engine" or binding["node"] != WORKER
            or type(run) is not str or re.fullmatch(r"[A-Za-z0-9._-]{1,63}", run) is None):
        raise ValueError("REQ13_FEED_SCOPE_UNVERIFIED")
    read_private(observer_config, 65536)
    environment = {**os.environ, "KUBECONFIG": str(observer_config)}

    def invoke(argv, **kwargs):
        return subprocess.run(argv, env=environment, **kwargs)

    result = invoke(["kubectl", "--context=" + CONTEXT, "auth", "whoami", "-o", "json"],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=True)
    if strict_json(result.stdout.encode(), limit=65536)["status"]["userInfo"]["username"] != OBSERVER:
        raise ValueError("REQ13_FEED_OBSERVER_IDENTITY_CHANGED")
    if any(item.is_symlink() for item in (collector, *collector.parents)):
        raise ValueError("REQ13_FEED_COLLECTOR_LINK")
    with collector.open("rb") as stream:
        raw = stream.read(131073)
    if len(raw) > 131072 or sha256(raw).hexdigest() != COLLECTOR_SHA256:
        raise ValueError("REQ13_FEED_COLLECTOR_CHANGED")
    scope = {"__name__": "req13_owned_target_publisher", "__file__": str(collector)}
    exec(compile(raw, collector, "exec"), scope)
    scope["_reader_gid"] = 10000
    selector = scope["KubernetesSelector"](CONTEXT, NS, (("app", "serving-engine"),), "engine")
    query = OwnedPodQuery(run, binding, invoke)
    writer = scope["TargetPodSnapshotWriter"](root / SNAPSHOT, selector, interval_s=2, runner=query)
    return writer, query


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("binding", type=Path)
    parser.add_argument("observer_config", type=Path)
    parser.add_argument("run")
    parser.add_argument("--seoul-worker-identity")
    args = parser.parse_args()
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("REQ13_FEED_WORKER_PROCESS_UNVERIFIED")
    if args.seoul_worker_identity is None:
        if os.uname().nodename != WORKER:
            raise ValueError("REQ13_FEED_WORKER_HOST_UNVERIFIED")
    else:
        verify_seoul_worker(strict_json(args.seoul_worker_identity.encode(), limit=512))
    root = args.root
    metadata = root.stat(follow_symlinks=False)
    owner_root = args.binding.parent
    owner_stat = owner_root.stat(follow_symlinks=False)
    if (not re.fullmatch(
                r"/srv/serving/guard-env-s/env-s-r48-scope/(candidate|baseline)/req13/"
                r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}/gateway", str(root))
            or any(item.is_symlink() for item in (root, *root.parents))
            or not stat.S_ISDIR(owner_stat.st_mode) or owner_stat.st_uid != 0
            or stat.S_IMODE(owner_stat.st_mode) != 0o700 or args.observer_config.parent != owner_root
            or args.binding.name not in {"candidate-feed-binding.json", "baseline-feed-binding.json"}
            or f"/{args.binding.name.split('-', 1)[0]}/req13/" not in str(root)):
        raise ValueError("REQ13_FEED_MOUNT_UNVERIFIED")
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 10000 or metadata.st_gid != 10000
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise ValueError("REQ13_FEED_MOUNT_METADATA_CHANGED")
    if (root / SNAPSHOT).exists() or (root / SNAPSHOT).is_symlink():
        raise ValueError("REQ13_FEED_SNAPSHOT_ALREADY_PRESENT")
    binding = strict_json(read_private(args.binding, 4096), limit=4096)
    writer, query = open_writer(root, binding, args.run, args.observer_config)
    stop = Event()

    def request_stop(*_):
        stop.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    deadline = monotonic() + LEASE_SECONDS
    acknowledgement = args.binding.with_name(args.binding.name.replace("-binding", "-ready"))
    observed = writer.collect_once()
    if observed["state"] != "ok":
        raise ValueError("REQ13_FEED_CURRENT_ENGINE_UNVERIFIED")
    temporary = acknowledgement.with_suffix(".pending")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump({"pod_uid": binding["pod_uid"], "container_id": binding["container_id"],
                   "snapshot_sha256": sha256(writer.path.read_bytes()).hexdigest(),
                   "collector_sha256": COLLECTOR_SHA256}, stream)
    temporary.replace(acknowledgement)
    while monotonic() < deadline and not stop.wait(writer.interval_s):
        if writer.collect_once()["state"] != "ok" and not query.may_recover:
            raise ValueError("REQ13_FEED_CURRENT_ENGINE_UNVERIFIED")


if __name__ == "__main__":
    main()

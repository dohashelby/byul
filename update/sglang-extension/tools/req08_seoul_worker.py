"""SSM-invoked worker staging and private target snapshots for REQ-08."""

import argparse
import base64
from datetime import datetime, timezone
import gzip
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time

from guard.models import canonical_json
from guard_sglang.req08_node_staging import stage_req08_node
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_bundle import verify_policy_bundle


RUNTIME = Path("/srv/serving/runtime/data")
BASE = Path("/srv/serving/guard-env-s")
OBSERVER = Path("/var/lib/byul-env-s/observer.kubeconfig")
PRODUCER = OBSERVER.with_name("k8s_observation_feed.py")
PRODUCER_PIN = "d356c99a788098288b9cf21ee28a6f9b1cbabab21f0dfb72b7363105c484d96a"
SUBJECT = "system:serviceaccount:serving-lab:observer"
SIDES = ("candidate", "baseline")


def write_json(path, value):
    pending = path.with_suffix(".new")
    with pending.open("xb") as stream:
        stream.write(canonical_json(value))
    pending.replace(path)


def decrypt(root, name):
    return subprocess.check_output([
        "openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", str(root / "transfer.cert"),
        "-inkey", str(root / "transfer.key"), "-in", str(root / name),
    ], stderr=subprocess.DEVNULL, timeout=10)


def configure_observer(root):
    import yaml

    token = decrypt(root, "observer.der").decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        raise ValueError("observer credential shape")
    claims_body = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(claims_body + "=" * (-len(claims_body) % 4)))
    if claims.get("sub") != SUBJECT or claims["exp"] - time.time() < 1800:
        raise ValueError("observer credential cannot cover the trial")
    base = yaml.safe_load(OBSERVER.read_bytes())
    user, = base["users"]
    if set(user["user"]) != {"token"}:
        raise ValueError("existing observer kubeconfig shape")
    user["user"]["token"] = token
    cfg = root / "observer.kubeconfig"
    with cfg.open("x", encoding="utf-8") as stream:
        yaml.safe_dump(base, stream)
    os.environ["KUBECONFIG"] = str(cfg)
    subprocess.run(["kubectl", "--context=byul-aws-lab", "--namespace=serving-lab", "--request-timeout=5s",
                    "get", "pods", "-l", "app=serving-engine", "-o", "name"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, check=True)


def policy():
    bundle = verify_policy_bundle("/srv/serving/bundles/current")
    with bundle.materialized_files() as paths:
        state = load_policy(paths["gateway_policy"])
    if not state.ok or state.policy.profile != "default" or not state.policy.target_id:
        raise ValueError("installed Gateway policy cannot be bound")
    targets = [item for item in bundle.files if item.role == "target"]
    if len(targets) != 1:
        raise ValueError("REQ08_BUNDLE_TARGET_UNAVAILABLE")
    registration = json.loads(targets[0].content)
    engine = registration.get("engine") or {}
    image_digest = engine.get("image_digest")
    if (registration.get("target_id") != state.policy.target_id or engine.get("kind") != "sglang"
            or type(image_digest) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest) is None):
        raise ValueError("REQ08_BUNDLE_TARGET_UNBOUND")
    return {"runtime_policy_sha256": state.sha256, "target_id": state.policy.target_id,
            "bundle_sha256": bundle.sha256, "bundle_target_image_digest": image_digest}


def stage(root, trial, side, role):
    name = f"{side}-{role}"
    with gzip.GzipFile(fileobj=BytesIO(decrypt(root, name + ".der"))) as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("oversized staging packet")
    packet = json.loads(raw)
    prep = packet["preparation"]
    if (packet["side"] != side or packet["role"] != role
            or re.fullmatch(r"req08-[a-f0-9]{8}", trial) is None):
        raise ValueError("staging selection changed")
    if role == "engine":
        base = BASE / trial / side
        base.mkdir(mode=0o755, parents=True, exist_ok=True)
        for folder in ("cache", "profiler-traces"):
            path = base / folder
            path.mkdir(mode=0o700)
            os.chown(path, 2000, 0)
    for group in ("assets", "private"):
        packet[group] = {key: base64.b64decode(value, validate=True) for key, value in packet[group].items()}
    receipt = stage_req08_node(**packet)
    (root / (name + ".der")).unlink()
    return receipt, prep


def serve(root, trial):
    configure_observer(root)
    raw = PRODUCER.read_bytes()
    if sha256(raw).hexdigest() != PRODUCER_PIN:
        raise ValueError("Runtime target collector source pin mismatch")
    scope = {"__name__": "req08_owned_target_publisher", "__file__": str(PRODUCER)}
    exec(compile(raw, PRODUCER, "exec"), scope)
    scope["_reader_gid"] = 10000
    selector = scope["KubernetesSelector"]("byul-aws-lab", "serving-lab", (("app", "serving-engine"),), "engine")
    write_json(root / "worker-ready.json", {"collector_sha256": PRODUCER_PIN, **policy()})
    writers = {}
    ended = False

    def stop(*_):
        nonlocal ended
        ended = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    deadline = time.monotonic() + 4000
    try:
        while not ended and not (root / "finish").exists() and time.monotonic() < deadline:
            for side in SIDES:
                for role in ("engine", "gateway"):
                    name = f"{side}-{role}"
                    if not (root / (name + ".der")).is_file() or (root / (name + ".json")).exists():
                        continue
                    receipt, prep = stage(root, trial, side, role)
                    if role == "gateway":
                        if prep.get("target_snapshot_filename") != "req08-target-pods.json":
                            raise ValueError("Gateway snapshot path does not match owned staging")
                        path = RUNTIME / prep["gateway_data_subpath"] / prep["target_snapshot_filename"]
                        writers[side] = scope["TargetPodSnapshotWriter"](path, selector, interval_s=2)
                        if writers[side].collect_once()["state"] != "ok":
                            raise ValueError("observer could not publish the initial snapshot")
                    write_json(root / (name + ".json"), receipt)
            for side, writer in writers.items():
                value = writer.collect_once()
                with (root / f"{side}-feed.jsonl").open("ab") as stream:
                    stream.write(canonical_json({"state": value["state"], "at": value["collected_at"],
                                                 "sha256": sha256(writer.path.read_bytes()).hexdigest(),
                                                 "pod_uids": [p["metadata"]["uid"] for p in value.get("items", [])]}) + b"\n")
            time.sleep(2)
    finally:
        for name in ("observer.kubeconfig", "observer.der", "transfer.key"):
            (root / name).unlink(missing_ok=True)
        write_json(root / "worker-stopped.json", {"at": datetime.now(timezone.utc).isoformat(),
                                                 "side_count": len(writers), "observer_files_removed": True})


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("trial")
    args = parser.parse_args()
    if (os.geteuid() != 0 or re.fullmatch(r"req08-[a-f0-9]{8}", args.trial) is None
            or args.root != Path("/var/lib") / f"byul-{args.trial}"
            or args.root.is_symlink() or stat.S_IMODE(args.root.stat().st_mode) != 0o700):
        raise ValueError("unapproved worker root")
    serve(args.root, args.trial)


if __name__ == "__main__":
    main()

"""Run the scoped Seoul campaign over AWS Run Command from CloudShell."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import time


REGION = "ap-northeast-2"
CONTROL = "i-06d2d5a51bd35814e"
WORKER = "i-0fc051a71be0b592a"
KEYS = tuple(f"{side}-{role}" for side in ("candidate", "baseline") for role in ("engine", "gateway"))


def aws(*args):
    value = subprocess.run(["aws", "--region", REGION, "--output", "json", "--no-cli-pager", *args],
                           capture_output=True, timeout=35)
    if value.returncode:
        raise RuntimeError(value.stderr.decode(errors="replace").strip()[:260])
    return json.loads(value.stdout) if value.stdout.strip() else None


def send(node, commands, purpose, budget=120):
    info = aws("ssm", "send-command", "--instance-ids", node, "--document-name", "AWS-RunShellScript",
               "--comment", "REQ08 Seoul " + purpose,
               "--parameters", json.dumps({"commands": ["set -eu", "umask 077", *commands],
                                          "executionTimeout": [str(budget)]}))
    return info["Command"]["CommandId"]


def invocation(node, command):
    try:
        return aws("ssm", "get-command-invocation", "--instance-id", node, "--command-id", command)
    except RuntimeError as error:
        if "InvocationDoesNotExist" in str(error):
            return {"Status": "Pending"}
        raise


def wait(node, command, budget):
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        frame = invocation(node, command)
        if frame["Status"] not in ("Pending", "InProgress", "Delayed"):
            return frame
        time.sleep(2)
    raise TimeoutError(f"SSM {command} exceeded the stage budget")


def checked(node, commands, purpose, budget=120):
    command = send(node, commands, purpose, budget)
    frame = wait(node, command, budget + 35)
    if frame["Status"] != "Success":
        error = frame["StandardErrorContent"].splitlines()
        raise RuntimeError(f"{purpose} {node} {command} {frame['Status']}: " + " ".join(error[-3:])[:350])
    return frame["StandardOutputContent"]


def put(node, destination, raw, *, purpose):
    """Write verified bytes via bounded SSM arguments and an exclusive scratch directory."""
    target = shlex.quote(destination)
    fragments = [raw[start:start + 21600] for start in range(0, len(raw), 21600)]
    groups = list(enumerate(fragments))

    def transfer(item):
        index, block = item
        encoded = base64.b64encode(block).decode()
        parts = [encoded[start:start + 2700] for start in range(0, len(encoded), 2700)]
        temporary = f"{target}.part{index:05d}"
        lines = [f": > {temporary}.b64"]
        lines.extend(f"printf '%s' {part} >> {temporary}.b64" for part in parts)
        lines.extend([f"base64 -d {temporary}.b64 > {temporary}", f"rm -- {temporary}.b64"])
        checked(node, lines, purpose)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(transfer, groups))
    checked(node, [f"cat {target}.part[0-9][0-9][0-9][0-9][0-9] > {target}.tmp",
                   f"printf '%s  %s\n' {sha256(raw).hexdigest()} {target}.tmp | sha256sum -c -",
                   f"test ! -e {target}", f"mv {target}.tmp {target}",
                   f"rm -- {target}.part[0-9][0-9][0-9][0-9][0-9]"], purpose + " seal")


def get(node, source, *, purpose, limit=16 * 1024 * 1024):
    target = shlex.quote(source)
    identity = checked(node, [f"stat -c %s {target}", f"sha256sum {target}"], purpose + " pin").splitlines()
    size, digest = int(identity[0]), identity[1].split()[0]
    if not 0 < size <= limit:
        raise ValueError("SSM capture length outside the scoped limit")

    def capture(index):
        raw = checked(node, [f"dd if={target} bs=12000 skip={index} count=1 status=none | base64 -w0"], purpose)
        return base64.b64decode(raw.strip(), validate=True)

    with ThreadPoolExecutor(max_workers=8) as pool:
        out = b"".join(pool.map(capture, range((size + 11999) // 12000)))
    if len(out) != size or sha256(out).hexdigest() != digest:
        raise ValueError("SSM source bytes changed during capture")
    return out


def stop_instances():
    aws("ec2", "stop-instances", "--instance-ids", CONTROL, WORKER)
    deadline = time.monotonic() + 780
    while time.monotonic() < deadline:
        rows = aws("ec2", "describe-instances", "--instance-ids", CONTROL, WORKER)
        states = {item["InstanceId"]: item["State"]["Name"] for reservation in rows["Reservations"]
                  for item in reservation["Instances"]}
        if states == {CONTROL: "stopped", WORKER: "stopped"}:
            return states
        time.sleep(12)
    raise TimeoutError("normal shutdown incomplete")


def run(trial, package, result, *, reuse=None, gateway_overlay=None, node_overlay=None,
        launch_overlay=None, controller_overlay=None):
    root = "/var/lib/byul-" + trial
    result.mkdir(mode=0o700)
    status = {"trial": trial, "controller_command": None, "worker_command": None, "stage_acks": []}
    active = []
    try:
        for node in (CONTROL, WORKER):
            checked(node, [f"mkdir -m 700 {root}"], "reserve private workspace")
        source = package.read_bytes()
        def transfer_package(node):
            if reuse is None:
                put(node, root + "/package.tar.gz", source, purpose="ship pinned package")
                return
            previous = "/var/lib/byul-" + reuse + "/package.tar.gz"
            checked(node, [f"test ! -L {previous}", f"cp -- {previous} {root}/package.tar.gz",
                           f"echo '{sha256(source).hexdigest()}  {root}/package.tar.gz' | sha256sum -c -"],
                    "reuse exact installed package")

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(transfer_package, (CONTROL, WORKER)))
        for node in (CONTROL, WORKER):
            checked(node, [f"cd {root}", "tar -xzf package.tar.gz", "test -f req08_seoul_controller.py",
                           "mkdir deps", "python3 unpack_wheels.py",
                           "PYTHONPATH=deps:src:extension:runtime python3 -c 'import pydantic,typer,yaml,guard_sglang'"],
                    "install verified isolated package", 120)
        if gateway_overlay is not None:
            destination = root + "/extension/guard_sglang/req08_gateway_deployment.py"
            raw = gateway_overlay.read_bytes()
            put(CONTROL, destination + ".verified", raw, purpose="stage corrected Gateway overlay")
            checked(CONTROL, [f"mv {destination}.verified {destination}"], "install corrected Gateway overlay")
            status["gateway_overlay_sha256"] = sha256(raw).hexdigest()
        if node_overlay is not None:
            raw = node_overlay.read_bytes()
            if not 0 < len(raw) <= 16384:
                raise ValueError("selected node stage overlay size invalid")
            for node in (CONTROL, WORKER):
                destination = root + "/extension/guard_sglang/req08_node_staging.py"
                put(node, destination + ".verified", raw, purpose="stage selected node mountpoint fix")
                checked(node, [f"mv {destination}.verified {destination}",
                               f"echo '{sha256(raw).hexdigest()}  {destination}' | sha256sum -c -"],
                        "install selected node mountpoint fix")
            status["node_overlay_sha256"] = sha256(raw).hexdigest()
        for label, source_path, destination in (
            ("launch", launch_overlay, root + "/extension/guard_sglang/req08_gateway_launch.py"),
            ("controller", controller_overlay, root + "/req08_seoul_controller.py"),
        ):
            if source_path is None:
                continue
            raw = source_path.read_bytes()
            if not 0 < len(raw) <= 65536:
                raise ValueError("selected diagnostic overlay size invalid")
            put(CONTROL, destination + ".verified", raw, purpose="stage selected " + label + " overlay")
            checked(CONTROL, [f"mv {destination}.verified {destination}",
                              f"echo '{sha256(raw).hexdigest()}  {destination}' | sha256sum -c -"],
                    "install selected " + label + " overlay")
            status[label + "_overlay_sha256"] = sha256(raw).hexdigest()
        gpu_preflight = checked(CONTROL, [
            "export KUBECONFIG=/etc/kubernetes/admin.conf",
            "for count in $(seq 1 48); do "
            "alloc=$(kubectl --request-timeout=4s get node byul-env-s-worker "
            "-o 'jsonpath={.status.allocatable.nvidia\\.com/gpu}' 2>/dev/null) || alloc=; "
            "ready=$(kubectl --request-timeout=4s get node byul-env-s-worker "
            "-o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}' 2>/dev/null) || ready=; "
            "if [ \"$alloc\" = 1 ] && [ \"$ready\" = True ]; then echo 'byul-env-s-worker GPU=1 Ready=True'; exit 0; fi; "
            "sleep 5; done; echo 'L4 registration did not finish' >&2; exit 1",
        ], "wait for Kubernetes L4 registration", 460)
        (result / "gpu-registration.txt").write_text(gpu_preflight)
        cert = checked(WORKER, [f"cd {root}", "openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 "
                               "-subj /CN=REQ08-local-stage -keyout transfer.key -out transfer.cert 2>/dev/null",
                               "base64 -w0 transfer.cert"], "prepare private staging certificate")
        put(CONTROL, root + "/transfer.cert", base64.b64decode(cert.strip(), validate=True), purpose="pin worker certificate")
        credential = checked(CONTROL, [f"cd {root}", "export KUBECONFIG=/etc/kubernetes/admin.conf",
                                       "kubectl -n serving-lab auth can-i list pods --as=system:serviceaccount:serving-lab:observer >/dev/null",
                                       "kubectl -n serving-lab create token observer --duration=70m | "
                                       "openssl cms -encrypt -binary -aes256 -outform DER transfer.cert | base64 -w0"],
                             "refresh scoped observer")
        put(WORKER, root + "/observer.der", base64.b64decode(credential.strip(), validate=True), purpose="move encrypted observer credential")
        prefix = f"cd {root}; export PYTHONPATH={root}/deps:{root}/src:{root}/extension:{root}/runtime; "
        worker_command = send(WORKER, [prefix + f"exec python3 req08_seoul_worker.py {root} {trial}"], "continuous target publisher", 4050)
        active.append((WORKER, worker_command))
        status["worker_command"] = worker_command
        worker_ready = None
        for _ in range(12):
            report = invocation(WORKER, worker_command)
            if report["Status"] in {"Failed", "Cancelled", "TimedOut"}:
                raise RuntimeError("worker observer startup: " + report["StandardErrorContent"][-450:])
            worker_ready = checked(WORKER, [f"test ! -f {root}/worker-ready.json || cat {root}/worker-ready.json"], "read source policy and observer receipt")
            if worker_ready.strip():
                break
            time.sleep(2)
        if not worker_ready or not worker_ready.strip():
            raise RuntimeError("worker observer readiness missing")
        put(CONTROL, root + "/worker-ready.json", worker_ready.encode(), purpose="bind active worker policy receipt")
        campaign = send(CONTROL, [prefix + f"exec python3 req08_seoul_controller.py {root} {trial}"], "actual two-release campaign", 3850)
        active.append((CONTROL, campaign))
        status["controller_command"] = campaign
        print(json.dumps(status), flush=True)
        remaining = list(KEYS)
        until = time.monotonic() + 3860
        while time.monotonic() < until:
            current = invocation(CONTROL, campaign)
            if current["Status"] not in ("Pending", "InProgress", "Delayed"):
                (result / "controller-invocation.json").write_text(json.dumps(current, indent=2))
                status["campaign_status"] = current["Status"]
                break
            if remaining:
                name = remaining[0]
                available = checked(CONTROL, [f"test ! -s {root}/{name}.der || echo ready"], "check selected stage packet")
                if available.strip() == "ready":
                    cipher = get(CONTROL, f"{root}/{name}.der", purpose="read encrypted staging", limit=512 * 1024)
                    put(WORKER, f"{root}/{name}.der", cipher, purpose="move encrypted staging")
                    ack = checked(WORKER, [f"for i in $(seq 1 25); do if test -s {root}/{name}.json; "
                                           f"then cat {root}/{name}.json; exit 0; fi; sleep 2; done; exit 1"],
                                  "verify owned stage acknowledgement", 65)
                    put(CONTROL, f"{root}/{name}.json", ack.encode(), purpose="return owned stage acknowledgement")
                    remaining.pop(0)
                    status["stage_acks"].append(name)
                    print(json.dumps(status), flush=True)
            time.sleep(3 if remaining else 8)
        checked(CONTROL, [f"cd {root}", "test ! -d evidence || tar -czf controller-evidence.tar.gz evidence"], "seal controller evidence")
        if checked(CONTROL, [f"test ! -s {root}/controller-evidence.tar.gz || echo ready"], "check controller evidence").strip():
            (result / "controller-evidence.tar.gz").write_bytes(get(CONTROL, root + "/controller-evidence.tar.gz", purpose="export controller evidence"))
    finally:
        for node, command in active[::-1]:
            if node == WORKER:
                try:
                    checked(WORKER, [f"touch {root}/finish"], "stop private observer")
                except Exception as error:
                    status["worker_finish_error"] = type(error).__name__
            try:
                frame = wait(node, command, 160)
                (result / f"{'controller' if node == CONTROL else 'worker'}-invocation.json").write_text(json.dumps(frame, indent=2))
            except Exception as error:
                status["command_end_error"] = type(error).__name__
        try:
            if active:
                checked(WORKER, [f"cd {root}", "test -f worker-stopped.json", "tar -czf worker-evidence.tar.gz worker-ready.json worker-stopped.json *-feed.jsonl 2>/dev/null || "
                                 "tar -czf worker-evidence.tar.gz worker-ready.json worker-stopped.json"], "seal private target evidence")
                (result / "worker-evidence.tar.gz").write_bytes(get(WORKER, root + "/worker-evidence.tar.gz", purpose="export private target evidence"))
        finally:
            try:
                status["ec2_final"] = stop_instances()
            finally:
                (result / "relay-status.json").write_text(json.dumps(status, indent=2))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trial")
    parser.add_argument("package", type=Path)
    parser.add_argument("result", type=Path)
    parser.add_argument("--reuse")
    parser.add_argument("--gateway-overlay", type=Path)
    parser.add_argument("--node-overlay", type=Path)
    parser.add_argument("--launch-overlay", type=Path)
    parser.add_argument("--controller-overlay", type=Path)
    args = parser.parse_args()
    if (re.fullmatch(r"req08-[a-f0-9]{8}", args.trial) is None or args.reuse is not None
            and (re.fullmatch(r"req08-[a-f0-9]{8}", args.reuse) is None or args.reuse == args.trial)):
        raise ValueError("invalid selected trial name")

    def abort(*_):
        raise InterruptedError("stop requested")

    signal.signal(signal.SIGTERM, abort)
    signal.signal(signal.SIGINT, abort)
    run(args.trial, args.package, args.result, reuse=args.reuse,
        gateway_overlay=args.gateway_overlay, node_overlay=args.node_overlay,
        launch_overlay=args.launch_overlay, controller_overlay=args.controller_overlay)


if __name__ == "__main__":
    main()

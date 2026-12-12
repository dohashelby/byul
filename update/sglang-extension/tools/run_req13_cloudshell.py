"""Run the dedicated Seoul REQ-13 package and collect its owned evidence."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import tarfile
from time import monotonic, sleep

from req08_seoul_relay import CONTROL, WORKER, aws, checked, get, put, stop_instances
from req13_gateway_policy_preflight import verify_normal_policy_projection
from req13_seoul_exchange import exchange


ACCOUNT = "834058543745"
NODES = {CONTROL, WORKER}


def states():
    value = aws("ec2", "describe-instances", "--instance-ids", CONTROL, WORKER)
    return {i["InstanceId"]: i["State"]["Name"] for r in value["Reservations"] for i in r["Instances"]}


def progress(stage, **details):
    print(json.dumps({"req13_stage": stage, **details}, sort_keys=True), flush=True)


def wait_ssm():
    deadline = monotonic() + 420
    selection = "Key=InstanceIds,Values=" + CONTROL + "," + WORKER
    while monotonic() < deadline:
        result = aws("ssm", "describe-instance-information", "--filters", selection)
        if {i["InstanceId"] for i in result["InstanceInformationList"] if i["PingStatus"] == "Online"} == NODES:
            return
        sleep(5)
    raise TimeoutError("REQ13_OWNED_NODES_SSM_NOT_ONLINE")


def verify_manifests(raw, expected_prepared, attempt):
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        def document(name):
            entry = archive.getmember(name)
            if not entry.isfile() or not 0 < entry.size <= 262144:
                raise ValueError("REQ13_CLOUD_INPUT_MEMBER_INVALID")
            with archive.extractfile(entry) as stream:
                return stream.read()

        prepared = document("prepared/manifest.json")
        sealed = document("sealed/manifest.json")
    sealed_sha256 = sha256(sealed).hexdigest()
    if (sha256(prepared).hexdigest() != expected_prepared
            or json.loads(prepared)["inputs_sha256"] != sealed_sha256
            or json.loads(sealed)["attempt_id"] != attempt):
        raise ValueError("REQ13_CLOUD_INPUT_BINDING_CHANGED")
    return sealed_sha256


def run(package, expected, prepared, attempt, result, *, policy_projection, expected_bundles):
    if (not re.fullmatch("[0-9a-f]{64}", expected) or not re.fullmatch("[0-9a-f]{64}", prepared)
            or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt)
            or not 0 < package.stat().st_size <= 20 * 1024 * 1024):
        raise ValueError("REQ13_CLOUD_PACKAGE_SCOPE_INVALID")
    raw = package.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError("REQ13_CLOUD_PACKAGE_HASH_CHANGED")
    sealed = verify_manifests(raw, prepared, attempt)
    # The SGLang-selected collector creates the normal request without
    # temperature. Pin the retained bundle before any EC2 start or deployment.
    verify_normal_policy_projection(json.loads(policy_projection.read_bytes()),
                                    json.loads(expected_bundles.read_bytes()))
    if aws("sts", "get-caller-identity")["Account"] != ACCOUNT or states() != dict.fromkeys(NODES, "stopped"):
        raise ValueError("REQ13_CLOUD_NODE_OWNERSHIP_UNVERIFIED")
    result.mkdir(mode=0o700)
    root = "/var/lib/byul-req13-" + expected[:12]
    status = {"package_sha256": expected, "attempt": attempt, "controller_result": None, "protection": "selected-testbed"}
    try:
        progress("start_existing_nodes")
        aws("ec2", "start-instances", "--instance-ids", CONTROL, WORKER)
        wait_ssm()
        progress("ssm_online")
        checked(CONTROL, [
            "export KUBECONFIG=/etc/kubernetes/admin.conf",
            r'''for n in $(seq 1 48); do
            x=$(kubectl --request-timeout=4s get node byul-env-s-worker -o 'jsonpath={.status.allocatable.nvidia\.com/gpu}' 2>/dev/null) || x=
            r=$(kubectl --request-timeout=4s get node byul-env-s-worker -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) || r=
            if [ "$x" = 1 ] && [ "$r" = True ]; then printf 'ready\n'; exit 0; fi
            sleep 5
            done
            exit 1''',
        ], "REQ13 verify selected L4 registration", 450)
        status["kubernetes_one_l4_ready"] = True
        progress("kubernetes_one_l4_ready")
        for node in (CONTROL, WORKER):
            progress("transfer_package", node=node)
            checked(node, [f"mkdir -m 700 {root}"], "REQ13 reserve private trial")
            put(node, root + "/package.tar.gz", raw, purpose="REQ13 transfer verified inputs")
            checked(node, [f"cd {root}", "tar -xzf package.tar.gz", "mkdir -m 700 exchange",
                           "python3 verify_package.py", "test -d deps && test -d tools"],
                    "REQ13 verify exact installed assets", 150)
        progress("run_selected_pair")
        command, frame, feeds = exchange(root, attempt, prepared, sealed)
        (result / "controller-invocation.json").write_text(json.dumps(frame, indent=2))
        status.update(controller_command=command, controller_result=frame["Status"], feeds=feeds)
        progress("controller_finished", command=command, status=frame["Status"])
    finally:
        try:
            if status.get("kubernetes_one_l4_ready"):
                present = checked(CONTROL, [f"test ! -d {root}/evidence || printf ready"], "REQ13 check evidence")
                if present.strip() == "ready":
                    checked(CONTROL, [
                        f"cd {root}", "tar -czf evidence.tar.gz evidence sealed/store",
                    ], "REQ13 seal owned Guard originals", 100)
                    raw_result = get(CONTROL, root + "/evidence.tar.gz", purpose="REQ13 export selected originals")
                    (result / "evidence.tar.gz").write_bytes(raw_result)
                    status["originals_sha256"] = sha256(raw_result).hexdigest()
                    progress("originals_exported", sha256=status["originals_sha256"])
        finally:
            try:
                status["final_nodes"] = stop_instances()
                progress("nodes_stopped", nodes=status["final_nodes"])
            finally:
                (result / "status.json").write_text(json.dumps(status, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("package_sha256")
    parser.add_argument("prepared_sha256")
    parser.add_argument("attempt")
    parser.add_argument("result", type=Path)
    parser.add_argument("--policy-projection", required=True, type=Path)
    parser.add_argument("--expected-bundles", required=True, type=Path)
    args = parser.parse_args()
    run(args.package, args.package_sha256, args.prepared_sha256, args.attempt, args.result,
        policy_projection=args.policy_projection, expected_bundles=args.expected_bundles)


if __name__ == "__main__":
    main()

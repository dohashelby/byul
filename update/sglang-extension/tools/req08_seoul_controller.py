"""Run the existing two-release REQ-08 campaign in the owned Seoul testbed."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

import yaml

from guard.models import Ref, canonical_json, sha256_hex
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from guard.store import Store
from guard_sglang.req08_campaign import Req08OwnedDeployments, Req08SideDeployment, execute_req08_env_s_campaign
from guard_sglang.req08_field import _scope
from guard_sglang.req08_gateway_deployment import Req08GatewayPostcheckFailed
from guard_sglang.req08_kubernetes_deployment import Req08KubernetesDeployments
from guard_sglang.req08_run import prepare_req08_run
from guard_sglang.req08_timing import ENGINE_READY_TIMEOUT_S


NS = "serving-lab"
NS_UID = "9e541703-6e03-431d-addd-619697d40de9"
WORKER = "byul-env-s-worker"
MODEL = "66285546d2b821cf421d4f5eb2576359d3770cd3"
GATEWAY_IMAGE = "docker.io/library/serving-gateway@sha256:fb20705b05ec83218682d1256f6d126435a90992d8fe53ca50458dfee2bfa33f"
SIDES = ("candidate", "baseline")


def write_json(path, value):
    pending = path.with_suffix(".new")
    with pending.open("xb") as stream:
        stream.write(canonical_json(value))
    pending.replace(path)


def verify_bundle_image_coverage(expectation, side_images):
    """Bind each selected image to its own verified, preserved bundle receipt."""
    bundles = expectation.get("bundles")
    if type(bundles) is not dict or set(bundles) != set(SIDES) or set(side_images) != set(SIDES):
        raise ValueError("REQ08_BUNDLE_TARGET_RECEIPT_UNBOUND")
    chosen = {}
    for side in SIDES:
        image, receipt = side_images[side], bundles[side]
        if (type(image) is not str or re.search(r"@sha256:[0-9a-f]{64}$", image) is None
                or type(receipt) is not dict
                or set(receipt) != {"bundle_id", "bundle_sha256", "target_sha256", "image_digest",
                                    "runtime_policy_sha256", "target_id"}
                or type(receipt["bundle_id"]) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9-]{1,126}-(?:candidate|baseline)", receipt["bundle_id"]) is None
                or not receipt["bundle_id"].endswith("-" + side)
                or any(type(receipt[k]) is not str or re.fullmatch(r"[a-f0-9]{64}", receipt[k]) is None
                       for k in ("bundle_sha256", "target_sha256", "runtime_policy_sha256"))
                or type(receipt["target_id"]) is not str or not receipt["target_id"]
                or receipt["image_digest"] != image.rsplit("@", 1)[-1]):
            raise ValueError("REQ08_SELECTED_IMAGE_UNBOUND")
        chosen[side] = {**receipt, "gateway_bundle_path": "/etc/serving/bundles/" + receipt["bundle_id"]}
    if chosen["candidate"]["bundle_id"] == chosen["baseline"]["bundle_id"]:
        raise ValueError("REQ08_VERSIONED_BUNDLE_REQUIRED")
    return chosen


def kubectl(*args, value=None, timeout=18, allow_missing=False, allow_empty=False):
    result = subprocess.run(["kubectl", "--namespace=" + NS, *args], capture_output=True, timeout=timeout,
                            input=canonical_json(value) if value is not None else None)
    if result.returncode or not result.stdout:
        if allow_missing and ((not result.returncode and not result.stdout) or b"(NotFound)" in result.stderr):
            return None
        if allow_empty and not result.returncode and not result.stdout:
            return None
        raise ValueError("KUBECTL_" + args[0].upper() + "_FAILED")
    return json.loads(result.stdout) if result.stdout.lstrip().startswith((b"{", b"[")) else result.stdout.decode().strip()


def render(root, trial, side):
    workload_root = root / "workloads"
    entry = json.loads((workload_root / "workloads.json").read_bytes())["sides"][side]
    source = (workload_root / f"{side}-engine.deployment.yaml").read_bytes()
    if sha256_hex(source) != entry["deployment_sha256"]:
        raise ValueError("archived engine input changed")
    workload = yaml.safe_load(source)
    template = workload["spec"]["template"]
    previous_run = entry["run_id"]
    run = f"{trial}-{side}"
    template["metadata"]["labels"]["guard.run"] = run
    pod = template["spec"]
    engine, = [row for row in pod["containers"] if row["name"] == "engine"]
    if engine["resources"]["limits"]["nvidia.com/gpu"] != "1" or engine["args"][engine["args"].index("--tensor-parallel-size") + 1] != "1":
        raise ValueError("engine selection is not L4 TP=1")
    engine["startupProbe"]["failureThreshold"] = ENGINE_READY_TIMEOUT_S // engine["startupProbe"]["periodSeconds"]
    # REQ-08 uses the same engine only. The unrelated management listener writes to a shared journal.
    pod["containers"] = [engine]
    pod["volumes"] = [row for row in pod["volumes"] if row["name"] in {item["name"] for item in engine["volumeMounts"]}]
    for volume in pod["volumes"]:
        if volume["name"] in {"guard-sensor-assets", "guard-sensor-data", "cache", "guard-profiler-traces"}:
            old = f"/srv/serving/guard-env-s/{previous_run.removesuffix('-' + side)}/{side}/"
            if not volume["hostPath"]["path"].startswith(old):
                raise ValueError("unexpected archived private volume")
            volume["hostPath"]["path"] = volume["hostPath"]["path"].replace(old, f"/srv/serving/guard-env-s/{trial}/{side}/", 1)
        if volume["name"] == "model" and volume["hostPath"]["path"] != "/srv/serving/models/" + MODEL:
            raise ValueError("model revision mismatch")
    raw = canonical_json(workload)
    return raw, {**entry, "deployment_sha256": sha256_hex(raw), "run_id": run}, engine


def probe_documents(run, image):
    labels = {"app": "engine-test-probe", "guard.run": run}
    engine = {"app": "serving-engine", "guard.run": run}
    pod = {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": run + "-probe", "namespace": NS, "labels": labels},
        "spec": {
            "serviceAccountName": "probe", "automountServiceAccountToken": False, "enableServiceLinks": False,
            "restartPolicy": "Never", "nodeSelector": {"kubernetes.io/hostname": WORKER},
            "securityContext": {"runAsUser": 2000, "runAsGroup": 0, "runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "probe", "image": image, "imagePullPolicy": "Never", "command": ["sleep", "1800"],
                            "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
                            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}],
        },
    }
    for direction, source, peer, direction_key in (("Ingress", engine, labels, "from"), ("Egress", labels, engine, "to")):
        yield {
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": run + "-" + direction.lower(), "namespace": NS},
            "spec": {"podSelector": {"matchLabels": source}, "policyTypes": [direction],
                     direction.lower(): [{direction_key: [{"podSelector": {"matchLabels": peer}}],
                                           "ports": [{"port": 8000, "protocol": "TCP"}]}]},
        }
    yield pod


def delete_created(obj):
    kind = obj["kind"].lower()
    name = obj["metadata"]["name"]
    current = kubectl("get", kind, name, "--ignore-not-found", "-o", "json", allow_missing=True)
    if current is None:
        return
    if current["metadata"]["uid"] != obj["metadata"]["uid"]:
        raise ValueError("test object replaced before cleanup")
    kubectl("delete", kind, name, "--ignore-not-found", "--wait=false", timeout=18, allow_empty=True)
    if kind == "pod":
        try:
            kubectl("wait", "--for=delete", "pod/" + name, "--timeout=90s", timeout=98)
        except ValueError:
            if kubectl("get", kind, name, "--ignore-not-found", "-o", "json", allow_missing=True) is not None:
                raise
    if kubectl("get", kind, name, "--ignore-not-found", "-o", "json", allow_missing=True) is not None:
        raise ValueError("test object cleanup unconfirmed")


_GATEWAY_STATUS_FIELDS = {
    "gateway_status", "engine_healthy", "policy_active", "record_store_ok", "target_hold_absent",
    "target_hold_code", "target_unmatched_fields", "target_verification", "target_collector", "auth_ok", "cache_ready",
}


def _safe_gateway_status(value):
    if type(value) is not dict or set(value) != _GATEWAY_STATUS_FIELDS:
        return False
    if any(type(value[key]) is not bool for key in (
            "engine_healthy", "policy_active", "record_store_ok", "target_hold_absent", "auth_ok", "cache_ready")):
        return False
    if (value["gateway_status"] not in {"ok", "degraded", "unknown"}
            or value["target_verification"] not in {"ok", "blocked", "unavailable", "unknown"}
            or value["target_collector"] not in {"ok", "stale", "error", "not_collected", "unknown"}
            or value["target_hold_code"] not in {
                "TARGET_MISMATCH", "TARGET_UNAVAILABLE", "TARGET_UNVERIFIED", "unknown"}):
        return False
    fields = value["target_unmatched_fields"]
    return (type(fields) is list and len(fields) <= 12 and all(
        type(row) is dict and set(row) == {"field", "state"}
        and type(row["field"]) is str and re.fullmatch(r"[a-z][a-z0-9_.]{0,79}", row["field"])
        and row["state"] in {"mismatch", "unknown"} for row in fields))


def gateway_failure_original(root, side, selected, error, *, call=subprocess.run, get=kubectl):
    """Retain bounded Gateway failure facts before the selected Pod is removed."""
    expected = selected["req08_gateway"]["binding"]
    result = {"schema": "guard-sglang-req08-gateway-failure/1", "side": side,
              "selected_pod": expected["pod"], "selected_uid": expected["pod_uid"],
              "selected_container_id": expected["container_id"],
              "selected_restart_count": expected["restart_count"],
              "primary_error": type(error).__name__, "postcheck_error": None,
              "pod": None, "logs": {}}
    if isinstance(error, Req08GatewayPostcheckFailed):
        result["primary_error"] = type(error.original_error).__name__
        result["postcheck_error"] = type(error.postcheck_error).__name__
    try:
        pod = get("get", "pod", expected["pod"], "-o", "json", timeout=12)
        status = pod.get("status") or {}
        states = [row for row in status.get("containerStatuses", [])
                  if row.get("name") == expected["container"]]
        state = states[0] if len(states) == 1 else {}
        current = state.get("state") or {}
        last = state.get("lastState") or {}
        result["pod"] = {
            "uid": (pod.get("metadata") or {}).get("uid"),
            "uid_matches_selected": (pod.get("metadata") or {}).get("uid") == expected["pod_uid"],
            "deleting": (pod.get("metadata") or {}).get("deletionTimestamp") is not None,
            "phase": status.get("phase"), "ready": state.get("ready") is True,
            "container_id_matches_selected": state.get("containerID") == expected["container_id"],
            "restart_count": state.get("restartCount"),
            "running": "running" in current,
            "waiting_reason": (current.get("waiting") or {}).get("reason"),
            "terminated_reason": (current.get("terminated") or {}).get("reason"),
            "terminated_exit_code": (current.get("terminated") or {}).get("exitCode"),
            "last_terminated_reason": (last.get("terminated") or {}).get("reason"),
            "last_terminated_exit_code": (last.get("terminated") or {}).get("exitCode"),
        }
    except Exception:
        result["pod"] = {"read": "unavailable"}
    for previous in (False, True):
        label = "previous" if previous else "current"
        try:
            argv = ["kubectl", "--namespace=" + NS, "logs", "pod/" + expected["pod"],
                    "--container=" + expected["container"], "--tail=100", "--limit-bytes=8192"]
            if previous:
                argv.append("--previous")
            read = call(argv, capture_output=True, timeout=12)
            body = read.stdout[:8192]
            markers = []
            for line in body.splitlines():
                if b"SGLANG_REQ08_GATEWAY_STATUS:" in line:
                    encoded = line.split(b"SGLANG_REQ08_GATEWAY_STATUS:", 1)[1]
                    try:
                        value = json.loads(encoded)
                        if _safe_gateway_status(value):
                            markers.append({"kind": "readiness", "value": value})
                    except (UnicodeDecodeError, ValueError):
                        pass
                if b"SGLANG_REQ08_GATEWAY_START_UNAVAILABLE:" in line:
                    encoded = line.split(b"SGLANG_REQ08_GATEWAY_START_UNAVAILABLE:", 1)[1]
                    if re.fullmatch(rb"[a-z]+:[A-Z0-9_]{3,100}", encoded):
                        markers.append({"kind": "startup", "code": encoded.decode("ascii")})
            result["logs"][label] = {"read_ok": read.returncode == 0,
                                     "captured_bytes": len(body), "sha256": sha256(body).hexdigest(),
                                     "markers": markers[-4:]}
        except Exception:
            result["logs"][label] = {"read_ok": False, "markers": []}
    write_json(root / "evidence" / f"{side}-gateway-failure.json", result)
    return result


def probe_binding(obj, run):
    name = obj["metadata"]["name"]
    kubectl("wait", "pod/" + name, "--for=condition=Ready", "--timeout=120s", timeout=128)
    doc = kubectl("get", "pod", name, "-o", "json")
    state, = doc["status"]["containerStatuses"]
    if (doc["metadata"]["uid"] != obj["metadata"]["uid"] or doc["spec"]["nodeName"] != WORKER
            or doc["spec"]["serviceAccountName"] != "probe" or doc["spec"]["automountServiceAccountToken"] is not False):
        raise ValueError("independent probe was not bound")
    bound = {"namespace": NS, "namespace_uid": NS_UID, "pod": name, "pod_uid": doc["metadata"]["uid"],
             "container": "probe", "container_id": state["containerID"], "image": doc["spec"]["containers"][0]["image"],
             "image_id": state["imageID"], "restart_count": state["restartCount"], "node": WORKER,
             "pod_ip": doc["status"]["podIP"], "started_at": state["state"]["running"]["startedAt"]}
    validate_container_binding(bound)
    verify_owned_pod(doc, {"uid": NS_UID}, bound, run)
    return bound


def stage_remote(root, **packet):
    key = packet["side"] + "-" + packet["role"]
    for group in ("assets", "private"):
        packet[group] = {name: base64.b64encode(data).decode() for name, data in packet[group].items()}
    output = root / (key + ".new")
    subprocess.run(["openssl", "cms", "-encrypt", "-binary", "-aes256", "-outform", "DER",
                    "-out", str(output), str(root / "transfer.cert")], input=gzip.compress(canonical_json(packet)),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True)
    output.rename(root / (key + ".der"))
    end = time.monotonic() + 180
    acknowledgement = root / (key + ".json")
    while time.monotonic() < end:
        if acknowledgement.is_file():
            return json.loads(acknowledgement.read_bytes())
        time.sleep(1)
    raise ValueError("SSM worker staging acknowledgement unavailable")


def run(root, trial):
    names = kubectl("get", "namespace", NS, "-o", "json")
    if names["metadata"]["uid"] != NS_UID:
        raise ValueError("namespace is outside the approved testbed")
    context = kubectl("config", "current-context")
    nodes = kubectl("get", "node", WORKER, "-o", "json")
    if nodes["status"]["allocatable"].get("nvidia.com/gpu") != "1":
        raise ValueError("Kubernetes did not register exactly one GPU")
    orig = {role: kubectl("get", "deployment", "serving-" + role, "-o", "json") for role in ("engine", "gateway")}
    if orig["engine"]["spec"]["replicas"] != 0 or orig["gateway"]["spec"]["replicas"] != 1:
        raise ValueError("another deployment may own this testbed")
    gateway_raw = canonical_json({key: orig["gateway"][key] for key in ("apiVersion", "kind", "spec")} |
                                 {"metadata": {"name": "serving-gateway", "namespace": NS}})
    gateway, = orig["gateway"]["spec"]["template"]["spec"]["containers"]
    if gateway["image"] != GATEWAY_IMAGE or gateway["args"][gateway["args"].index("--environment") + 1] != "aws-lab":
        raise ValueError("Gateway deployed image or environment changed")
    expectation = json.loads((root / "worker-ready.json").read_bytes())
    receipt_dir = root / "evidence"
    receipt_dir.mkdir(mode=0o700)
    write_json(receipt_dir / "original-state.json", {
        role: {"uid": item["metadata"]["uid"], "spec_sha256": sha256_hex(canonical_json(item["spec"]))}
        for role, item in orig.items()
    })
    store = Store(root / "store")
    plan, = [row for row in store.iter_kind("PLAN") if row.inputs.execution_recipe_sha256 is None
             and row.mode.value == "update" and {item.check_id for item in row.items if item.selected} == {"REQ-08"}]
    plan_ref = Ref.model_validate(prepare_req08_run(store.root, plan.ref())["plan"])
    seeds, workload, inputs = {}, {}, {}
    for side in SIDES:
        raw, entry, engine = render(root, trial, side)
        _, _, env, _ = _scope(store, plan_ref, side)
        workload[side] = (entry["run_id"], engine["image"])
        seeds[side] = {
            "schema": "guard-kubernetes-request-binding-target/1", "environment_ref": env.ref().model_dump(mode="json"),
            "observed_version": env.engine.version, "lab": True, "topology": "kubernetes-owned-direct", "engine_kind": "sglang",
            "origins": {"trusted": {"network": "kubernetes-probe"}},
            "model_mapping": {"repository_id": env.model.id, "revision": env.model.revision, "api_model": "test-model"},
            "engine": {"image_digest": env.engine.image_digest},
            "kubernetes": {"context": context, "run_id": entry["run_id"]},
        }
        inputs[side] = Req08SideDeployment(
            raw, entry, gateway_raw, sha256_hex(gateway_raw),
            {"environment": "aws-lab", "run_id": entry["run_id"], "model_alias": "test-model",
             **{key: expectation["bundles"][side][key] for key in ("target_id", "runtime_policy_sha256")}},
            2112, "", "", isolated_example_auth=True, isolated_target_feed=True,
        )

    bundle_coverage = verify_bundle_image_coverage(expectation, {side: workload[side][1] for side in SIDES})
    write_json(receipt_dir / "bundle-image-coverage.json", bundle_coverage)
    inputs = {side: Req08SideDeployment(**{**vars(inputs[side]), "gateway_bundle": bundle_coverage[side]})
              for side in SIDES}

    def preserve(*, side, kind, raw):
        if re.fullmatch(r"[A-Za-z0-9._-]{1,140}", kind) is None:
            raise ValueError("unexpected evidence name")
        with (receipt_dir / f"{side}-{kind}.bin").open("xb") as stream:
            stream.write(raw)

    driver = Req08KubernetesDeployments(context=context, namespace_uid=NS_UID, seeds=seeds,
                                       stage_node=lambda **packet: stage_remote(root, **packet), preserve=preserve)

    @contextmanager
    def activate(*, side, **selected):
        run_id, image = workload[side]
        cleanup_errors = []

        def cleanup_owned(obj):
            try:
                delete_created(obj)
            except Exception as error:
                try:
                    remaining = kubectl("get", obj["kind"].lower(), obj["metadata"]["name"],
                                        "--ignore-not-found", "-o", "json", allow_missing=True)
                    state = ("absent" if remaining is None else "same_uid" if
                             remaining["metadata"]["uid"] == obj["metadata"]["uid"] else "changed_uid")
                except Exception:
                    state = "read_unavailable"
                cleanup_errors.append({"kind": obj["kind"], "name": obj["metadata"]["name"],
                                       "error": type(error).__name__, "post_state": state})

        try:
            with ExitStack() as cleanup:
                for document in probe_documents(run_id, image):
                    obj = kubectl("create", "-f", "-", "-o", "json", value=document)
                    cleanup.callback(cleanup_owned, obj)
                seeds[side]["kubernetes"]["probe"] = probe_binding(obj, run_id)
                preserve(side=side, kind="probe-binding", raw=canonical_json(seeds[side]["kubernetes"]["probe"]))
                with driver.activate(side=side, **selected) as current:
                    if current["kubernetes"]["engine"]["node"] != WORKER or current["req08_gateway"]["binding"]["node"] != WORKER:
                        raise ValueError("selected workloads did not land on the scoped L4")
                    preserve(side=side, kind="selected-target", raw=canonical_json(current))
                    try:
                        yield current
                    except Exception as error:
                        try:
                            gateway_failure_original(root, side, current, error)
                        except Exception:
                            pass  # The original failure remains primary if evidence capture is unavailable.
                        raise
        except Exception:
            if cleanup_errors:
                write_json(receipt_dir / f"{side}-cleanup-failures.json", cleanup_errors)
            raise
        if cleanup_errors:
            write_json(receipt_dir / f"{side}-cleanup-failures.json", cleanup_errors)
            raise ValueError("SGLANG_REQ08_TEST_OBJECT_CLEANUP_FAILED")
        for role, original in orig.items():
            live = kubectl("get", "deployment", "serving-" + role, "-o", "json")
            if live["metadata"]["uid"] != original["metadata"]["uid"] or live["spec"] != original["spec"]:
                raise ValueError("deployment restoration did not match the starting state")

    hooks = Req08OwnedDeployments(driver.stage_node, activate, driver.wait_ready, preserve)
    try:
        result = execute_req08_env_s_campaign(store.root, plan_ref, attempt_id="ATTEMPT-" + trial, sides=inputs, deployer=hooks)
        write_json(receipt_dir / "guard-report.json", result)
        for group in ("evidence", "results"):
            for reference in result[group]:
                record = store.resolve(Ref.model_validate(reference))
                write_json(receipt_dir / (reference["id"] + ".json"), record.model_dump(mode="json"))
    finally:
        restored = {}
        for role, original in orig.items():
            live = kubectl("get", "deployment", "serving-" + role, "-o", "json")
            restored[role] = live["metadata"]["uid"] == original["metadata"]["uid"] and live["spec"] == original["spec"]
        write_json(receipt_dir / "restoration.json", restored)
    if not all(restored.values()):
        raise ValueError("deployment restoration could not be confirmed")


def main():
    os.umask(0o077)
    os.environ["KUBECONFIG"] = "/etc/kubernetes/admin.conf"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("trial")
    args = parser.parse_args()
    if (os.geteuid() != 0 or re.fullmatch(r"req08-[a-f0-9]{8}", args.trial) is None
            or args.root != Path("/var/lib") / f"byul-{args.trial}" or args.root.is_symlink()):
        raise ValueError("unapproved controller root")

    def abort(*_):
        raise InterruptedError("selected campaign interrupted")

    signal.signal(signal.SIGTERM, abort)
    signal.signal(signal.SIGINT, abort)
    run(args.root, args.trial)


if __name__ == "__main__":
    main()

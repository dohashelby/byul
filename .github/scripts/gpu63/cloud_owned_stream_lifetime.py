"""Run the existing LIF-04 audit with independently linked owned observations."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import hashlib
import json
import shutil
import time
import traceback
import uuid

import sequential63 as audit
import stock_capture as stock
from guard.adapters import vllm_release_observation_sensor as release_sensor
from guard.adapters import vllm_stream_buffer_sensor as stream_sensor
from guard.collectors.lifecycle import load_prepared, prepare_assets
from guard.models import load_pack, utcnow
from guard.runtime.kubernetes_http import BINDING_PROBE_SHA256

from owned_stream_poll import write_atomic
from owned_stream_result import build_report


SUPPLEMENT = {
    "owned_tcp_diag.py": "owned_tcp_diag.py",
    "owned_stream_poll.py": "owned_stream_poll.py",
    "owned_stream_observer.py": "owned_stream_observer.py",
    "owned_stream_probe_observer.py": "owned_stream_probe_observer.py",
    "owned_stream_usercustomize.py": "usercustomize.py",
}
SOURCE_FILES = ("cloud_owned_stream_lifetime.py", "owned_stream_result.py", "owned_lifetime_assessment.py", *SUPPLEMENT)


def source_build():
    directory = Path(__file__).resolve().parent
    return {
        basename: hashlib.sha256((directory / basename).read_bytes()).hexdigest()
        for basename in SOURCE_FILES
    }


def bind_volume(pod_spec, role, label, host_path, at, *, read_only):
    pod_spec.setdefault("volumes", []).append({"name": label, "hostPath": {"path": str(host_path), "type": "Directory"}})
    (container,) = [c for c in pod_spec["containers"] if c["name"] == role]
    container.setdefault("volumeMounts", []).append({"name": label, "mountPath": at, "readOnly": read_only})


def install_assets(root, stage, side, metadata):
    profile = release_sensor.STREAM_PROFILE if side == "baseline" else stream_sensor.PROFILE
    assets = root / "assets"
    prepared = prepare_assets(assets, stage / "main-tree", profile=profile)
    manifest = assets / "manifest.json"
    if load_prepared(manifest) != prepared:
        raise ValueError("supplied native lifecycle manifest changed")
    pod_assets = root / "pod-assets"
    shutil.copytree(assets, pod_assets)
    pod_assets.chmod(0o755)
    (pod_assets / "data").mkdir(mode=0o755)
    for path in pod_assets.iterdir():
        if path.is_file():
            os.chown(path, 2000, 0)
            path.chmod(0o600 if path.name == "request-binding-key.json" else 0o444)
    native = root / "native-data"
    native.mkdir(mode=0o755)
    session_dir = native / prepared["session"]
    session_dir.mkdir(mode=0o700)
    os.chown(session_dir, 2000, 0)
    metadata.update(prepared_profile=profile, prepared_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest())
    return manifest, pod_assets, native, prepared


def install_supplement(root, engine, probe, build):
    mounted = root / "owned-source"
    mounted.mkdir(mode=0o755)
    package = Path(__file__).resolve().parent
    for original, destination in SUPPLEMENT.items():
        source = (package / original).read_bytes()
        if hashlib.sha256(source).hexdigest() != build[original]:
            raise ValueError("B source changed while staging the executed build")
        path = mounted / destination
        path.write_bytes(source)
        path.chmod(0o444)
    engine_dir, probe_dir = root / "owned-engine", root / "owned-probe"
    for path in (engine_dir, probe_dir):
        path.mkdir(mode=0o700)
        os.chown(path, 2000, 0)
    for role, spec in (("engine", engine), ("probe", probe)):
        bind_volume(spec, role, "owned-observer", mounted, "/guard-owned-stream", read_only=True)
        bind_volume(spec, role, "owned-engine-data", engine_dir, "/guard-owned-engine", read_only=(role == "probe"))
        bind_volume(spec, role, "owned-probe-data", probe_dir, "/guard-owned-probe", read_only=(role == "engine"))
        (container,) = [c for c in spec["containers"] if c["name"] == role]
        environment = container.setdefault("env", [])
        environment.append({"name": "BYUL_OWNED_STREAM_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}})
        environment.append({"name": "BYUL_OWNED_STREAM_ROLE", "value": role})
        if role == "engine":
            environment.append({"name": "PYTHONPATH", "value": "/guard-lifecycle:/guard-owned-stream"})
        else:
            environment.append({"name": "PYTHONPATH", "value": "/guard-owned-stream"})
    return mounted, engine_dir, probe_dir


def kernel_collectors(root, mounted, kubeconfig, namespace, live, execute, followup_ms):
    ready = [root / f"owned-{role}" / "poll-ready.json" for role in ("engine", "probe")]
    halt = mounted / "HALT"
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [
            pool.submit(stock.kube, kubeconfig, "-n", namespace, "exec", live[role]["metadata"]["name"], "-c",
                        role, "--", "python3", "-I", "-S", "-B", "/guard-owned-stream/owned_stream_poll.py",
                        role, limit=16384, timeout=180)
            for role in ("engine", "probe")
        ]
        try:
            until = time.monotonic() + 15
            while not all(path.is_file() for path in ready):
                for future in jobs:
                    if future.done():
                        future.result()
                        raise ValueError("exact socket collector exited before readiness")
                if time.monotonic() >= until:
                    raise TimeoutError("owned socket collectors did not become ready")
                time.sleep(0.025)
            result = execute()
            # Both Pods remain live for the finite post-deadline follow-up.
            time.sleep(followup_ms / 1000 + 0.65)
            return result
        finally:
            halt.touch(exist_ok=True)
            for future in jobs:
                future.result()


def run():
    side = os.environ["BYUL_SIDE"]
    if side not in ("baseline", "candidate") or os.environ.get("BYUL_CHECK", "LIF-04") != "LIF-04":
        raise ValueError("owned stream runner only supports the approved LIF-04 releases")
    stage = Path(os.environ["BYUL_STAGE"])
    model = Path(os.environ["BYUL_VERIFIED_RESIDENT_MODEL"])
    k = Path("/etc/kubernetes/admin.conf")
    os.environ["KUBECONFIG"] = str(k)
    root = Path("/srv/byul-a") / ("lif04-live-" + uuid.uuid4().hex[:12])
    root.mkdir(mode=0o700)
    export = root / "export"
    export.mkdir(mode=0o700)
    namespace = root.name
    print("run root", root, flush=True)
    metadata = {"side": side, "check": "LIF-04", "build": source_build()}
    owned = {}
    phase = "verify approved images and model"
    try:
        approved, releases = stock.preflight(stage / "model-reference.json")
        release = releases[side]
        metadata.update(version=release["version"], image=release["image"], model=stock.MODEL,
                        model_revision=stock.REVISION, model_inventory_sha256=stock.MODEL_INVENTORY)
        stock.require_model(root, model, approved)
        context, devices = stock.verify_host(k, releases)
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        if pack.checks["LIF-04"].revision != 6:
            raise ValueError("unexpected original check revision")
        policy = audit.policy(pack, utcnow() + timedelta(minutes=35), requested=["LIF-04"])
        budget = policy.values["LIF-04"]["buffer_release_deadline_ms"]
        if budget != 5000:
            raise ValueError("unexpected original LIF-04 budget")
        stock.save(export, "declared-policy.json", policy.model_dump(mode="json"))
        metadata["declared_policy_file_sha256"] = hashlib.sha256((export/"declared-policy.json").read_bytes()).hexdigest()
        metadata["lif04_policy_values_sha256"] = hashlib.sha256(json.dumps(
            policy.values["LIF-04"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        phase = "prepare product and supplemental assets"
        manifest, pod_assets, native, prepared = install_assets(root, stage, side, metadata)
        meta, deploy, probe_spec, cache = stock.render_side(root, namespace, release, model)
        cache.mkdir(mode=0o700, parents=True)
        os.chown(cache, 2000, 0)
        (cache / "home").mkdir(mode=0o700)
        os.chown(cache / "home", 2000, 0)
        engine_spec = deploy["spec"]["template"]["spec"]
        engine_spec["runtimeClassName"] = "nvidia"
        launch_args = list(engine_spec["containers"][0]["args"])
        bind_volume(engine_spec, "engine", "native-assets", pod_assets, "/guard-lifecycle", read_only=True)
        bind_volume(engine_spec, "engine", "native-data", native, "/guard-lifecycle/data", read_only=False)
        engine_spec["containers"][0]["env"].append({"name": "GUARD_LIFECYCLE_CONFIG", "value": "/guard-lifecycle/settings.json"})
        mounted, _, _ = install_supplement(root, engine_spec, probe_spec["spec"], metadata["build"])
        if launch_args != engine_spec["containers"][0]["args"]:
            raise ValueError("observer modified launch arguments")
        metadata["serving_args_sha256"] = hashlib.sha256(json.dumps(launch_args,separators=(",", ":")).encode()).hexdigest()
        ns = stock.create(k, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace,
            "labels": {"byul.lab/owned": "true", stock.LABEL: namespace, "guard.run": namespace}}})
        ns_uid = ns["metadata"]["uid"]
        owned[namespace] = ns_uid
        stock.default_service_account(k, namespace, ns_uid, wait=True)
        for key, net_spec in stock.fixed_network_policies(namespace, serving=True).items():
            stock.add_network_policy(k, namespace, key, net_spec)
        stock.verify_network(k, namespace, serving=True)
        phase = "start owned engine"
        print(phase, flush=True)
        stock.create(k, deploy)
        stock.create(k, probe_spec)
        stock.kube(k, "-n", namespace, "rollout", "status", "deployment/serving-engine", "--timeout=420s", timeout=425)
        probe_name = probe_spec["metadata"]["name"]
        stock.kube(k, "-n", namespace, "wait", "--for=condition=Ready", f"pod/{probe_name}", "--timeout=50s", timeout=55)

        def snapshot():
            active_ns = stock.owned_namespace(k, namespace, ns_uid)
            pods = stock.read(k, "-n", namespace, "get", "pods")["items"]
            if len(pods) != 2:
                raise ValueError("owned Pods changed during the audit")
            engine, = [p for p in pods if p["metadata"]["labels"].get("app") == "serving-engine"]
            probe, = [p for p in pods if p["metadata"]["name"] == probe_name]
            active = {"engine": engine, "probe": probe}
            by_role = {role: stock.inputs._binding(pod, active_ns, role, stock.ROLE_LABELS[role])
                       for role, pod in active.items()}
            for role, pod in active.items():
                verified = stock.verify_owned_pod(pod, active_ns["metadata"], by_role[role], namespace)
                if verified["restart_count"] != 0 or verified["image_reference"] != release["image"]:
                    raise ValueError("owned Pod identity or image changed")
            return active_ns, active, by_role

        phase = "bind observed generation"
        ns, pods, binding = snapshot()
        engine, probe = pods["engine"], pods["probe"]
        runtime = engine["spec"].get("runtimeClassName")
        if runtime != "nvidia" or engine["spec"]["nodeName"] != probe["spec"]["nodeName"]:
            raise ValueError("owned Pods do not share the approved GPU node")
        metadata.update(pod_uid=engine["metadata"]["uid"], probe_pod_uid=probe["metadata"]["uid"],
                        namespace_uid=ns_uid, image_id=engine["status"]["containerStatuses"][0]["imageID"],
                        runtime_class_name=runtime, observer_session=prepared["session"])
        remote = ("-n", namespace, "exec", engine["metadata"]["name"], "-c", "engine", "--")
        device, gpu, driver = stock.gpu_rows(stock.kube(k, *remote, *stock.GPU_QUERY, limit=2048))[0]
        version = stock.kube(k, *remote, "python3", "-I", "-S", "-B", "-c", stock.VERSION_PROGRAM, limit=128).decode().strip()
        if device not in devices or version != release["version"]:
            raise ValueError("running image or GPU binding differs")
        env = stock.inputs.environment(meta, inventory=stock.MODEL_INVENTORY, gpu_model=gpu, driver=driver,
                                       observed_engine_version=version, external_platform="Linux x86_64")
        env = env.model_copy(update={"runtime": env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})}).seal()
        stock.verify_network(k, namespace, serving=True)
        meta["lab_namespace_owner_label_required"] = True
        target = stock.inputs.target(env, meta, ns, engine, probe, context=context, observed_engine_version=version)
        captured = {"environment": env, "environment_path": stock.save(export, "environment.json", env.model_dump(mode="json")),
                    "target_path": stock.save(export, "target.json", target)}
        config = {"session": prepared["session"], "namespace_uid": ns_uid, "engine_pod_uid": metadata["pod_uid"],
                  "probe_pod_uid": metadata["probe_pod_uid"], "engine_ip": engine["status"]["podIP"],
                  "probe_ip": probe["status"]["podIP"], "budget_ms": budget,
                  "followup_ms": 85000, "reviewed_probe_source_sha256": BINDING_PROBE_SHA256,
                  "probe_observer_sha256": metadata["build"]["owned_stream_probe_observer.py"],
                  "reviewed_uvicorn_sources": stream_sensor.SOURCE_ADDITIONS}
        write_atomic(mounted/"session.json", config)
        original_configuration = audit.configuration

        def configuration(*args, **kwargs):
            answer = original_configuration(*args, **kwargs)
            answer[pack.checks["LIF-04"].executor]["prepared"] = str(manifest)
            return answer

        def execute():
            if snapshot()[2] != binding:
                raise ValueError("owned Pod binding changed before fixed requests")
            audit.configuration = configuration
            try:
                return audit.run_side(root, export, side, captured, pack, policy)
            finally:
                audit.configuration = original_configuration

        phase = "stock audit and exact socket collection"
        print(phase, flush=True)
        metadata["summary"] = kernel_collectors(root, mounted, k, namespace, pods, execute, config["followup_ms"])
        phase = "verify and link product evidence"
        if snapshot()[2] != binding:
            raise ValueError("owned Pod binding changed before observation export")
        supplemental = build_report(root, config, metadata)
        metadata["supplemental_observation_file_sha256"] = hashlib.sha256((export/"owned-stream-lifetime.json").read_bytes()).hexdigest()
        metadata["product_verification"] = supplemental["product"]
        metadata["observed_cases"] = len(supplemental["cases"])
    except Exception as error:
        metadata["failure"] = {"type": type(error).__name__, "phase": phase, "message": str(error)[:250],
                               "frames": [f"{Path(x.filename).name}:{x.lineno}" for x in traceback.extract_tb(error.__traceback__)]}
    finally:
        metadata["cleanup"] = stock.cleanup_namespaces(k, owned) if owned else {}
        metadata["finished_at"] = utcnow().isoformat()
        stock.save(export, "live-result.json", metadata)
        print(json.dumps(metadata, ensure_ascii=False), flush=True)
    if owned and set(metadata["cleanup"].values()) != {"owned_namespace_removed"}:
        raise RuntimeError("owned namespace cleanup failed")
    if "failure" in metadata:
        raise RuntimeError("owned stream collection or verification left an open observation")


if __name__ == "__main__":
    run()

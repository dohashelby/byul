"""Prepare read-only input handoff for the BYUL original-scope priorities 14–22."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tomllib
from urllib.parse import urlsplit


PRIORITIES = {
    "LIF-04": (14, "RUN_BINDING_UNAVAILABLE", ("prepared",), ()),
    "LIF-03": (15, "RUN_BINDING_UNAVAILABLE", ("prepared",), ()),
    "LIF-10": (16, "EXECUTOR_FAILURE", ("prepared",), ()),
    "REQ-12": (17, "EXECUTOR_FAILURE", ("prepared",), ()),
    "LIF-14": (18, "RUN_BINDING_UNAVAILABLE", ("prepared",), ()),
    "LIF-12": (19, "RUN_BINDING_CONFIG_INVALID", ("retry_scope",), ("record_producer", "record_session")),
    "OBS-01": (20, "RUN_BINDING_CONFIG_INVALID", (), ("record_producer", "record_session", "test_actors")),
    "OBS-06": (21, "RUN_BINDING_CONFIG_INVALID", ("subjects",), ("record_producer", "record_session")),
    "OBS-02": (22, "RUN_BINDING_CONFIG_INVALID", ("identity_target", "identity_prepared", "profiler_target", "profiler_prepared"),
               ("record_producer", "record_session")),
}
NORMAL = {"LIF-04": "normal_stream_only", "LIF-03": "normal_request_latency_only",
          "OBS-02": "normal_serving_readiness_only"}
SNAPSHOTS = {"LIF-12": "retry_record_snapshot_only", "OBS-01": "record_snapshot_only"}
EXECUTORS = {"LIF-04": "stream_buffer", "LIF-03": "stream_buffer", "LIF-10": "request_termination",
             "REQ-12": "request_termination", "LIF-14": "profiler_observation", "LIF-12": "request_termination",
             "OBS-01": "required_event_record", "OBS-06": "record_access", "OBS-02": "observation_state"}
CLOUD_MISSING = {
    "LIF-04": ("backpressure_and_buffer_lifecycle_capture",),
    "LIF-03": ("concurrent_request_and_resource_budget_capture",),
    "LIF-10": ("instrumented_boot_bound_native_termination_session", "request_correlated_worker_resource_release"),
    "REQ-12": ("instrumented_boot_bound_native_request_attempt_session", "prior_and_followup_attempt_output_attribution"),
    "LIF-14": ("instrumented_owned_profiler_runtime", "backend_stop_and_trace_finalization_capture"),
    "LIF-12": ("same_run_retry_scope_policy_and_producer_binding", "original_same_run_retry_events"),
    "OBS-01": ("declared_policy_event_and_actor_bindings", "same_run_authoritative_producer_events"),
    "OBS-06": ("current_policy_bound_subject_plan_and_producer_session", "record_access_export_storage_provenance"),
    "OBS-02": ("identity_and_profiler_boot_sessions", "failure_shutdown_and_worker_readiness_capture"),
}
SHA = re.compile(r"[a-f0-9]{64}")
KUBE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _document(raw):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("CLOUD_PREPARATION_JSON_DUPLICATE_KEY")
        return result

    value = json.loads(raw, object_pairs_hook=pairs)
    if type(value) is not dict:
        raise ValueError("CLOUD_PREPARATION_JSON_NOT_OBJECT")
    _canonical(value)
    return value


def _read(path, limit):
    path = path.absolute()
    if path.resolve(strict=True) != path:
        raise ValueError("CLOUD_PREPARATION_SYMLINK_INPUT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError("CLOUD_PREPARATION_FILE_UNAVAILABLE")
        raw = stream.read(limit + 1)
        after = os.fstat(fd)
    identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    if not len(raw) == before.st_size <= limit or identity(before) != identity(after) or identity(after) != identity(path.lstat()):
        raise ValueError("CLOUD_PREPARATION_FILE_CHANGED")
    return raw


def _target_inputs(directory):
    files = {name: _read(directory / name, 262144) for name in (
        "environment.json", "target.json", "normal-scope-capabilities.json", "startup-owner.json",
    )}
    env, target, caps, owner = (_document(raw) for raw in files.values())
    target_file_sha = _sha(files["target.json"])
    env_digest = _sha(_canonical({key: value for key, value in env.items() if key != "content_sha256"}))
    environment_ref = {"id": env["id"], "kind": "ENV", "revision": env["revision"], "sha256": env_digest}
    engine = env["engine"]
    binding = target["kubernetes"]
    if (env["kind"] != "ENV" or env["content_sha256"] != env_digest
            or target["schema"] != "guard-kubernetes-request-binding-target/1" or target["lab"] is not False
            or target.get("synthetic") is True or env.get("data_origin") == "EXAMPLE"
            or any(row["environment_ref"] != environment_ref for row in (target, caps, owner))
            or caps["schema"] != "byul-owned-main-normal-capabilities/1"
            or caps["target_sha256"] != target_file_sha or owner["target_file_sha256"] != target_file_sha
            or owner["same_owner_before_after"] is not True
            or engine["name"] != "vllm" or engine["version"] not in {"0.30.0", "0.31.0"}
            or engine["version"] != target["observed_version"] or engine["version"] != owner["version"]
            or any(type(env["runtime"].get(key)) is not int or env["runtime"][key] != 1
                   for key in ("tp_size", "pp_size", "dp_size"))
            or any(binding[who]["image"] != engine["image_digest"] for who in ("engine", "probe"))
            or binding["engine"]["namespace"] != binding["probe"]["namespace"]
            or binding["engine"]["namespace_uid"] != binding["probe"]["namespace_uid"]):
        raise ValueError("CLOUD_PREPARATION_STOCK_BINDING_UNVERIFIED")
    return env, target, caps, {name: _sha(data) for name, data in files.items()}


def _kube_read(kubeconfig, context, args, runner):
    command = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context, "--request-timeout=10s", *args, "-o", "json"]
    result = runner(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=15, check=False)
    if result.returncode or not 0 < len(result.stdout) <= 1024 * 1024:
        raise ValueError("CLOUD_PREPARATION_KUBERNETES_READ_UNAVAILABLE")
    return _document(result.stdout), _sha(result.stdout)


def _read_pod(pod, binding, run, *, port=None):
    meta, spec, status = (pod[key] for key in ("metadata", "spec", "status"))
    name = binding["container"]
    container, = [row for row in spec["containers"] if row.get("name") == name]
    state, = [row for row in status["containerStatuses"] if row.get("name") == name]
    expected = {"name": binding["pod"], "namespace": binding["namespace"], "uid": binding["pod_uid"]}
    if (pod["kind"] != "Pod" or any(meta.get(key) != value for key, value in expected.items())
            or meta.get("deletionTimestamp") or meta["labels"].get("guard.run") != run
            or spec["nodeName"] != binding["node"] or status["podIP"] != binding["pod_ip"]
            or any(spec.get(key, False) is not False for key in ("hostPID", "hostNetwork", "hostIPC"))
            or status["phase"] != "Running" or container["image"] != binding["image"]
            or state["containerID"] != binding["container_id"] or state["imageID"] != binding["image_id"]
            or state["restartCount"] != binding["restart_count"] or state["state"]["running"]["startedAt"] != binding["started_at"]):
        raise ValueError("CLOUD_PREPARATION_LIVE_OWNER_CHANGED")
    ready, = [row for row in status["conditions"] if row.get("type") == "Ready"]
    durations = ("initialDelaySeconds", "timeoutSeconds", "periodSeconds", "successThreshold", "failureThreshold")
    readiness = container.get("readinessProbe", {})
    http = readiness.get("httpGet", {})
    probe = None
    selected_port = http.get("port")
    if isinstance(selected_port, str):
        named = [row.get("containerPort") for row in container.get("ports", [])
                 if row.get("name") == selected_port and row.get("protocol", "TCP") == "TCP"]
        selected_port = named[0] if len(named) == 1 else None
    timing = {key: readiness[key] for key in durations if key in readiness}
    if (http.get("path") == "/health" and http.get("scheme", "HTTP") == "HTTP"
            and not {"exec", "tcpSocket", "grpc"} & readiness.keys()
            and not http.get("host") and not http.get("httpHeaders")
            and type(selected_port) is int and selected_port == port
            and all(type(value) is int and value >= (0 if key == "initialDelaySeconds" else 1)
                    for key, value in timing.items())):
        probe = {"path": "/health", "scheme": "HTTP", "port": selected_port, "timing": timing}
    return {"pod_uid": meta["uid"], "container_id_sha256": _sha(state["containerID"].encode()),
            "pod_ready": ready.get("status") == "True", "container_ready": state.get("ready") is True,
            "last_transition_time": ready.get("lastTransitionTime"), "started_at": binding["started_at"],
            "restart_count": state["restartCount"], "readiness_probe": probe}


def _live(target, kubeconfig, runner):
    kube = target["kubernetes"]
    context, run = kube["context"], kube["run_id"]
    engine = kube["engine"]
    endpoint = urlsplit(target["engine"]["trusted_url"])
    names = [run, engine["namespace"], engine["pod"], kube["probe"]["pod"]]
    if (any(type(name) is not str or not KUBE_NAME.fullmatch(name) for name in names)
            or type(context) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@/-]*", context)
            or endpoint.scheme != "http" or endpoint.hostname != engine["pod_ip"] or endpoint.port is None):
        raise ValueError("CLOUD_PREPARATION_KUBERNETES_NAME_UNVERIFIED")
    observations = []
    for _ in range(2):
        namespace, ns_sha = _kube_read(kubeconfig, context, ["get", "namespace", engine["namespace"]], runner)
        meta = namespace["metadata"]
        if (namespace["kind"] != "Namespace" or meta["name"] != engine["namespace"]
                or meta["uid"] != engine["namespace_uid"] or meta.get("deletionTimestamp")):
            raise ValueError("CLOUD_PREPARATION_LIVE_OWNER_CHANGED")
        facts = {}
        hashes = {"namespace": ns_sha}
        for name in ("engine", "probe"):
            binding = kube[name]
            pod, hashes[name] = _kube_read(kubeconfig, context, ["--namespace", engine["namespace"], "get", "pod", binding["pod"]], runner)
            facts[name] = _read_pod(pod, binding, run, port=endpoint.port if name == "engine" else None)
        observations.append({"observed_at": datetime.now(timezone.utc).isoformat(), "api_response_sha256": hashes, "pods": facts})
    return {"observations": observations, "stable_projection": observations[0]["pods"] == observations[1]["pods"]}


def _existing_config(path, target_path, target_sha, target, env):
    """Inventory current local inputs explicitly nominated in an existing config."""
    source = tomllib.loads(_read(path, 1048576).decode())
    selections = {}
    for check_id, (_, _, files, binds) in PRIORITIES.items():
        override = source.get("check_config", {}).get(check_id, {})
        cfg = {**source.get(EXECUTORS[check_id], {}), **override}
        run = source.get("run_binding", {}).get(check_id, {})
        if not override and not run and not any(key in cfg for key in files):
            continue
        row = {"present_files": {}, "missing": [], "product_validation_pending": True}
        selections[check_id] = row
        for key in (*files, *binds):
            value = (run if key in binds else cfg).get(key)
            if key == "record_session":
                if type(value) is str and re.fullmatch(r"[a-f0-9]{32}", value):
                    row["record_session_sha256"] = _sha(value.encode())
                    continue
            elif key == "test_actors":
                if (type(value) is dict and set(value) == {"allowed", "denied"}
                        and all(type(digest) is str and SHA.fullmatch(digest) for digest in value.values())
                        and value["allowed"] != value["denied"]):
                    row["test_actor_fingerprints_present"] = True
                    continue
            elif type(value) is str and value:
                file = (path.parent / value).absolute()
                try:
                    raw = _read(file, 16 * 1024 * 1024 if key == "record_producer" else 262144)
                    row["present_files"][key] = {"path": str(file), "sha256": _sha(raw)}
                    continue
                except (OSError, ValueError):
                    pass
            row["missing"].append(key)
        configured_target = cfg.get("target")
        row["target_matches_capture"] = False
        if type(configured_target) is str and configured_target:
            try:
                raw = _read((path.parent / configured_target).absolute(), 262144)
                row["target_matches_capture"] = _sha(_canonical(_document(raw))) == target_sha
            except (OSError, ValueError):
                pass
        mode = SNAPSHOTS.get(check_id)
        if mode and cfg.get(mode) is True and row["target_matches_capture"] and not row["missing"]:
            if check_id == "LIF-12":
                scope_file = row["present_files"]["retry_scope"]
                try:
                    scope_raw = _read(Path(scope_file["path"]), 262144)
                    scope = _document(scope_raw)
                    expected = {"schema": "guard-automatic-retry-scope/1", "run_id": target["kubernetes"]["run_id"],
                                "model_revision": env["model"]["revision"],
                                "model_inventory_sha256": env["model"]["inventory_sha256"],
                                "image_digest": env["engine"]["image_digest"].rsplit("@", 1)[1],
                                "producer_source_sha256": row["present_files"]["record_producer"]["sha256"]}
                    if _sha(scope_raw) != scope_file["sha256"] or any(scope.get(key) != value for key, value in expected.items()):
                        raise ValueError
                except (OSError, ValueError, KeyError, TypeError):
                    row["missing"].append("retry_scope_current_target_binding")
                    continue
            row["supplementary_snapshot_config"] = {"target": str(target_path), mode: True,
                **{key: row["present_files"][key]["path"] for key in files}}
            row["supplementary_snapshot_run_binding"] = {
                key: run[key] if key in {"record_session", "test_actors"} else row["present_files"][key]["path"]
                for key in binds}
    return selections


def prepare(directory, *, kubeconfig=None, existing_config=None, runner=subprocess.run):
    directory = directory.absolute()
    env, target, caps, hashes = _target_inputs(directory)
    target_path = directory / "target.json"
    target_sha = _sha(_canonical(target))
    checks = {}
    options = {}
    result = {"schema": "byul-cloud-preparation-inputs/1", "environment_ref": target["environment_ref"],
              "engine_version": target["observed_version"], "target_sha256": target_sha, "input_file_sha256": hashes,
              "checks": checks, "supplementary_normal_check_config": options, "live_readiness": None, "live_gap": None}
    for check_id, (rank, code, files, binds) in PRIORITIES.items():
        checks[check_id] = {"rank": rank, "original_code": code, "original_missing_files": list(files),
                            "original_missing_run_binding": list(binds), "unobserved_original_scope": list(CLOUD_MISSING[check_id])}
        mode = NORMAL.get(check_id)
        fact = caps["checks"].get(check_id, {})
        if mode and fact == {"mode": mode, "input_scope_ready": True, "blocker": None}:
            options[check_id] = {"target": str(target_path), mode: True}
    if existing_config is not None:
        result["existing_config_inputs"] = _existing_config(existing_config, target_path, target_sha, target, env)
    if kubeconfig is not None:
        try:
            result["live_readiness"] = _live(target, kubeconfig.absolute(), runner)
        except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
            result["live_gap"] = "CLOUD_PREPARATION_LIVE_READINESS_UNVERIFIED"
        else:
            if not result["live_readiness"]["stable_projection"]:
                result["live_gap"] = "CLOUD_PREPARATION_LIVE_READINESS_CHANGED"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", required=True, type=Path)
    parser.add_argument("--kubeconfig", type=Path)
    parser.add_argument("--existing-config", type=Path)
    args = parser.parse_args()
    try:
        result = prepare(args.capture_dir, kubeconfig=args.kubeconfig, existing_config=args.existing_config)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"schema": "byul-cloud-preparation-inputs/1", "input_error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

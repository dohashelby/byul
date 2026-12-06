"""Opt-in Environment S REQ-08 overlay on the already rendered engine workload."""

import base64
import os
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
import yaml

from .native_a.sglang_reuse_a_input_preparation import candidate_session
from .native_c.sglang_profiler_preparation import candidate_assets
from .native_c.sglang_serving_sources import source_profile
from .req08_field import _scope, prepare_req08_observation, prepare_req08_worker_assets


ROOT = "/guard-lifecycle"
START_FILE = "req08-start.json"
_STARTUP_MODULES = (
    "sglang.srt.server_args", "sglang.srt.entrypoints.engine",
    "sglang.launch_server", "sglang.srt.entrypoints.http_server",
)
_CONTEXT = {"pid", "start_ticks", "uid", "boot_sha256", "pid_namespace", "time_namespace", "time_offsets_sha256"}


def _entry(source_sha, statement):
    return (f"""import hashlib, os, sys, types
from pathlib import Path
try:
    root = Path({ROOT!r})
    source = root / 'req08-start-agent.py'
    raw = source.read_bytes()
    if len(raw) > 262144 or source.is_symlink() or root.is_symlink() or hashlib.sha256(raw).hexdigest() != {source_sha!r}:
        raise RuntimeError('SGLANG_REQ08_START_AGENT_CHANGED')
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    agent = types.ModuleType('_sglang_req08_start_agent')
    exec(compile(raw, str(source), 'exec', dont_inherit=True), vars(agent))
    {statement}
except Exception:
    os.write(2, b'SGLANG_REQ08_STARTUP_UNAVAILABLE\\n')
    os._exit(78)
""").encode()


def _deployment(raw, entry, env, *, startup_hash):
    if (type(raw) is not bytes or not 0 < len(raw) <= 65536 or type(entry) is not dict
            or entry.get("deployment_sha256") != sha256_hex(raw) or entry.get("version") != env.engine.version):
        raise ValueError("SGLANG_REQ08_DEPLOYMENT_INPUT_UNBOUND")
    workload = yaml.safe_load(raw)
    try:
        template = workload["spec"]["template"]
        pod = template["spec"]
        engine, = [container for container in pod["containers"] if container["name"] == "engine"]
        mounts = {mount["mountPath"]: mount for mount in engine["volumeMounts"]}
        args = engine["args"]
        command = engine["command"]
        original_commands = (["python3", "/guard-lifecycle/launch.py"],
                             ["python3", "-I", "-m", "sglang.launch_server"])
        if command == ["python3", "/guard-lifecycle/combined-launch.py"]:
            # The older Environment S renderer also emits this command. Its
            # receipt must identify both originals before replacing the entry.
            for name in ("combined-launch.py", "combined-bootstrap.py"):
                pin = entry["assets"][name]
                if (type(pin) is not dict or set(pin) != {"bytes", "sha256"}
                        or type(pin["bytes"]) is not int or not 0 < pin["bytes"] <= 262144
                        or type(pin["sha256"]) is not str or re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]) is None):
                    raise ValueError
        elif command not in original_commands:
            raise ValueError
        if (workload["kind"] != "Deployment" or workload["metadata"] != {"name": "serving-engine", "namespace": "serving-lab"}
                or workload["spec"]["replicas"] != 1 or workload["spec"]["strategy"] != {"type": "Recreate"}
                or template["metadata"]["labels"]["guard.run"] != entry["run_id"]
                or pod["automountServiceAccountToken"] is not False or pod["runtimeClassName"] != "nvidia"
                or pod["securityContext"]["runAsUser"] != entry["engine_uid"]
                or engine["image"] != env.engine.image_digest or engine["image"] != entry["image"]
                or "--served-model-name" not in args or "--config" not in args
                or [args[args.index(name) + 1] for name in
                    ("--tensor-parallel-size", "--pipeline-parallel-size", "--data-parallel-size")] != ["1", "1", "1"]
                or engine["readinessProbe"]["httpGet"] != {"path": "/ready", "port": "http"}
                or mounts[ROOT] != {"name": "guard-sensor-assets", "mountPath": ROOT, "readOnly": True}
                or mounts[ROOT + "/data"] != {"name": "guard-sensor-data", "mountPath": ROOT + "/data"}):
            raise ValueError
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        raise ValueError("SGLANG_REQ08_DEPLOYMENT_INPUT_UNBOUND") from None
    engine["command"] = ["python3", ROOT + "/req08-launch.py", startup_hash]
    engine["env"] = [item for item in engine["env"] if item["name"] != "PYTHONPATH"]
    engine["env"].append({"name": "PYTHONPATH", "value": ROOT + "/req08-entry:" + ROOT})
    for name in ("owned_a_case_permits", "owned_a_membership"):
        if ROOT + "/" + name in mounts:
            raise ValueError("SGLANG_REQ08_DEPLOYMENT_MOUNT_CONFLICT")
        engine["volumeMounts"].append({"name": "guard-sensor-data", "mountPath": ROOT + "/" + name, "subPath": name})
    return workload


def prepare_req08_env_s_deployment(store, plan_ref, side, *, rendered_deployment, workload_entry):
    """Return an explicit selected overlay plus the files for the existing node staging step."""
    plan, policy, env, _ = _scope(store, plan_ref, side)
    if {row.check_id for row in plan.items if row.selected} != {"REQ-08"} or policy.data_origin.value != "EXAMPLE":
        raise ValueError("SGLANG_REQ08_DEPLOYMENT_PLAN_UNBOUND")
    assets, private, session = candidate_session(env.engine.version, slot="req08")
    installer = "owned_a/req08_worker_install.py"
    assets[installer] = Path(__file__).with_name("req08_worker_install.py").read_bytes()
    worker_assets = {name: sha256_hex(raw) for name, raw in assets.items()}
    original_assets, _ = candidate_assets(env.engine.version)
    assets["guard_private_args_base.py"] = original_assets["guard_private_args_base.py"]
    sources = source_profile(env.engine.version)["sources"]
    assets[START_FILE] = canonical_json({
        "schema": "guard-sglang-req08-start-input/1", "session": session["session"], "version": env.engine.version,
        "context_source_sha256": worker_assets["guard_lifecycle_base.py"],
        "startup_sources": {module: sources[module.replace(".", "/") + ".py"]["sha256"] for module in _STARTUP_MODULES},
        "privacy_sha256": sha256_hex(assets["guard_private_args_base.py"]), "worker_assets": worker_assets,
    })
    agent = Path(__file__).with_name("req08_start_agent.py").read_bytes()
    assets["req08-start-agent.py"] = agent
    assets["req08-launch.py"] = _entry(sha256_hex(agent), "agent.launch(sys.argv[1], sys.argv[2:])")
    assets["req08-entry/sitecustomize.py"] = _entry(sha256_hex(agent), "agent.install_child()")
    startup_hash = sha256_hex(assets[START_FILE])
    deployment = _deployment(rendered_deployment, workload_entry, env, startup_hash=startup_hash)
    return deployment, assets, private, {
        "schema": "guard-sglang-req08-env-s-startup/1", "side": side,
        "plan": plan.ref().model_dump(mode="json"), "environment": env.ref().model_dump(mode="json"),
        "run_id": workload_entry["run_id"], "source_workload_sha256": sha256_hex(rendered_deployment),
        "deployment_sha256": sha256_hex(canonical_json(deployment)), "startup_sha256": startup_hash,
        "asset_sha256": {name: sha256_hex(raw) for name, raw in assets.items()},
        "session": session, "stage_data_directories": [
            session["session"], "req08-startup-" + session["session"], "owned_a_case_permits", "owned_a_membership",
        ],
    }


def bind_req08_startup(store, plan_ref, side, *, target, preparation, private, standby_raw,
                       source_manifest_sha256, attempt_id, window_ns):
    """Finalize the initial mount using the selected process's observed standby context."""
    plan, _, env, _ = _scope(store, plan_ref, side)
    if (preparation["side"] != side or preparation["plan"] != plan.ref().model_dump(mode="json")
            or preparation["environment"] != env.ref().model_dump(mode="json")):
        raise ValueError("SGLANG_REQ08_STARTUP_SELECTION_CHANGED")
    current = strict_json(standby_raw, limit=16384)
    session = preparation["session"]
    context = current.get("context") if type(current) is dict else None
    if (type(context) is not dict or set(context) != _CONTEXT
            or current.get("schema") != "guard-sglang-req08-start-standby/1"
            or current.get("start_sha256") != preparation["startup_sha256"]
            or current.get("version") != env.engine.version or current.get("session") != session["session"]
            or type(current.get("monotonic_ns")) is not int or current["monotonic_ns"] <= 0):
        raise ValueError("SGLANG_REQ08_STARTUP_STANDBY_INVALID")
    routes = KubernetesHTTP(target, env, profile=REQUEST_BINDING_PROFILE, duration=1)
    if routes.binding["run_id"] != preparation["run_id"] or target.get("lab") is not True:
        raise ValueError("SGLANG_REQ08_STARTUP_TARGET_CHANGED")
    _, _, observer = prepare_req08_observation(
        store, plan_ref, side, target_sha256=routes.target_sha256,
        binding_sha256=sha256_hex(canonical_json(routes.binding)), source_manifest_sha256=source_manifest_sha256,
        context_sha256=sha256_hex(canonical_json(context)), attempt_id=attempt_id, window_ns=window_ns,
        staged_session=session, staged_private=private,
    )
    worker, receipt = prepare_req08_worker_assets(store, plan_ref, side, observer)
    if any(sha256_hex(raw) != preparation["asset_sha256"][name] for name, raw in worker.items()
           if name != receipt["settings"]):
        raise ValueError("SGLANG_REQ08_STARTUP_ASSET_CHANGED")
    return observer, worker[receipt["settings"]], receipt


def write_req08_env_s_bundle(directory, deployment, assets, private, preparation):
    """Keep the new deployment, data-mount recipe and session inputs isolated."""
    directory.mkdir(mode=0o700)
    files = {"engine.deployment.json": canonical_json(deployment), "preparation.json": canonical_json(preparation)}
    for section, bundle in (("assets", assets), ("private", private)):
        files.update({f"{section}/{name}": raw for name, raw in bundle.items()})
    for name, raw in files.items():
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(raw)
    return preparation


class Req08StartupControl:
    """Release the exact standby process and gate the product trial on its installed receipt."""

    def __init__(self, store, plan_ref, side, target, preparation, *, runner=None):
        _, _, env, _ = _scope(store, plan_ref, side)
        self.store, self.plan_ref, self.side, self.target = store, plan_ref, side, target
        self.preparation = preparation
        self.env, self.runner = env, runner
        self.transport = KubernetesHTTP(target, env, profile=REQUEST_BINDING_PROFILE, duration=300, runner=runner)
        if self.transport.binding["run_id"] != preparation["run_id"] or target.get("lab") is not True:
            raise ValueError("SGLANG_REQ08_STARTUP_TARGET_CHANGED")
        self.source = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
        self.release_receipt = None
        self.verified_installation = None

    def _request(self, operation, **inputs):
        require_ready = operation == "installed"
        transport = KubernetesHTTP(self.target, self.env, profile=REQUEST_BINDING_PROFILE, duration=30, runner=self.runner)
        if transport.binding != self.transport.binding or transport.target_sha256 != self.transport.target_sha256:
            raise KubernetesBindingError()
        transport._verify(require_ready=require_ready)
        pod = transport.binding["engine"]
        payload = canonical_json({
            "session": self.preparation["session"]["session"], "operation": operation,
            "startup_sha256": self.preparation["startup_sha256"], **inputs,
        })
        try:
            response = transport._call([
                "--namespace=" + pod["namespace"], "exec", "-i", pod["pod"],
                "--container=" + pod["container"], "--", "python3", "-I", "-S", "-c", self.source,
            ], payload=payload, cap=256 * 1024, budget=15)
        finally:
            transport._verify(require_ready=require_ready)
        return response

    def release(self, *, private, source_manifest_sha256, attempt_id, window_ns, preserve):
        standby = base64.b64decode(self._request("standby")["original"], validate=True)
        observer, settings, metadata = bind_req08_startup(
            self.store, self.plan_ref, self.side, target=self.target, preparation=self.preparation,
            private=private, standby_raw=standby, source_manifest_sha256=source_manifest_sha256,
            attempt_id=attempt_id, window_ns=window_ns,
        )
        standby_sha = sha256_hex(standby)
        result = self._request("release", standby_sha256=standby_sha, settings=base64.b64encode(settings).decode("ascii"))
        if result != {"standby_sha256": standby_sha, "settings_sha256": metadata["settings_sha256"]}:
            raise KubernetesBindingError()
        self.release_receipt = (observer, settings, strict_json(standby, limit=16384))
        preserve("standby", standby)
        return observer

    def standby_monotonic(self):
        raw = base64.b64decode(self._request("standby")["original"], validate=True)
        value = strict_json(raw, limit=16384)
        stamp = value.get("monotonic_ns")
        if (value.get("schema") != "guard-sglang-req08-start-standby/1"
                or value.get("start_sha256") != self.preparation["startup_sha256"]
                or type(stamp) is not int or stamp <= 0):
            raise ValueError("SGLANG_REQ08_STARTUP_STANDBY_INVALID")
        return stamp

    def authorize(self, routes, gateway_ready_sha256, *, permit_ready, preserve):
        self.verified_installation = None
        if (self.release_receipt is None or not callable(permit_ready)
                or routes.target_sha256 != self.transport.target_sha256
                or routes.base.binding != self.transport.binding):
            return False
        observer, settings, standby = self.release_receipt
        raw = base64.b64decode(self._request("installed")["original"], validate=True)
        installed = strict_json(raw, limit=16384)
        selected = strict_json(settings, limit=128 * 1024)
        if (installed.get("schema") != "guard-sglang-req08-start-installed/1"
                or installed.get("context") != standby["context"] or installed.get("session") != observer["session"]
                or installed.get("version") != observer["version"]
                or installed.get("worker_settings_sha256") != sha256_hex(settings)
                or installed.get("http_source_sha256") != selected["http_source_sha256"]
                or installed.get("tokenizer_sources_sha256") != sha256_hex(canonical_json(selected["tokenizer_sources"]))
                or type(installed.get("observed_monotonic_ns")) is not int
                or installed["observed_monotonic_ns"] < standby["monotonic_ns"]
                or permit_ready(routes, observer, gateway_ready_sha256) is not True):
            return False
        preserve("installed", raw)
        self.verified_installation = (sha256_hex(raw), selected["tokenizer_sources"])
        return True

    def qualify_tokenizer(self, *, request, client_receipt):
        if (self.verified_installation is None or client_receipt.get("operation") != "tokenizer"
                or client_receipt.get("status") != 200
                or client_receipt.get("target_sha256") != self.transport.target_sha256):
            return None
        installed_sha, sources = self.verified_installation
        if (request.get("required_installed_sources") != sources
                or client_receipt.get("request_body_sha256") != sha256_hex(canonical_json(request["body"]))):
            return None
        return sha256_hex(canonical_json({
            "source_installation_sha256": installed_sha, "http_receipt": client_receipt, "scope_sha256": request["scope_sha256"],
        }))

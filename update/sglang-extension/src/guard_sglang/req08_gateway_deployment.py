"""Render and control the opt-in REQ-08 variant of the owned Gateway deployment."""

import base64
import math
from pathlib import Path, PurePosixPath
import re
import time

import yaml
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError

from .native_a.sglang_reuse_a_field_review import gateway_source_candidates
from .native_a.sglang_reuse_a_source_bundle import identity_source_bundle
from .req08_example_auth import FILENAME as EXAMPLE_AUTH_FILE, Req08ExampleAuth
from .req08_field import _scope, bound_req08_observation
from .req08_timing import GATEWAY_STANDBY_TIMEOUT_S


_ROOT = "/guard-req08"
_DATA = "/srv/serving/runtime/data"
_TARGET_SNAPSHOT = "req08-target-pods.json"
_EXPECTED = {"environment", "run_id", "target_id", "runtime_policy_sha256", "principal_sha256", "model_alias"}
_HASH = re.compile(r"[a-f0-9]{64}")


class Req08GatewayPostcheckFailed(RuntimeError):
    """Keep the failed exec and the later binding failure as separate facts."""

    def __init__(self, operation, original, postcheck):
        self.operation = operation
        self.original_error = original
        self.postcheck_error = postcheck
        super().__init__("SGLANG_REQ08_GATEWAY_POSTCHECK_FAILED")


def _gateway_entry(pins):
    return (r"""import hashlib, os, re, sys
from pathlib import Path
root = Path('/guard-req08')
phase = 'pins'
try:
    for name, expected in __PINS__.items():
        path = root / name
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise ValueError
        with path.open('rb') as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError
    phase = 'import'
    sys.path.insert(0, str(root))
    from req08_gateway_launch import main
    phase = 'launch'
    main(sys.argv[1], sys.argv[2:])
except Exception as error:
    # Preserve a bounded machine-readable failure stage without paths or input values.
    code = str(error)
    if not re.fullmatch(r'(?:SGLANG_|REQ08_)[A-Z0-9_]{3,100}', code):
        code = type(error).__name__.upper()
    os.write(2, ('SGLANG_REQ08_GATEWAY_START_UNAVAILABLE:' + phase + ':' + code + '\n').encode())
    sys.exit(78)
""".replace("__PINS__", repr(pins))).encode()


def _isolate_example_auth(pod, gateway, mounts, args, session, auth):
    if (type(auth) is not Req08ExampleAuth or auth.session != session or len(auth.config) > 65536
            or args.count("--auth-config") != 1 or "subPath" in mounts[_DATA]):
        raise ValueError("SGLANG_REQ08_EXAMPLE_GATEWAY_UNBOUND")
    position = args.index("--auth-config") + 1
    if position >= len(args):
        raise ValueError("SGLANG_REQ08_EXAMPLE_GATEWAY_UNBOUND")
    original_auth_path = PurePosixPath(args[position])
    auth_mounts = [mount for path, mount in mounts.items()
                   if original_auth_path.is_relative_to(PurePosixPath(path))]
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    if (len(auth_mounts) != 1 or "secret" not in volumes.get(auth_mounts[0]["name"], {})
            or original_auth_path.name != "auth.json"):
        raise ValueError("SGLANG_REQ08_EXAMPLE_GATEWAY_UNBOUND")
    old_mount, = auth_mounts
    gateway["volumeMounts"].remove(old_mount)
    if not any(mount["name"] == old_mount["name"] for container in pod["containers"]
               for mount in container.get("volumeMounts", [])):
        pod["volumes"].remove(volumes[old_mount["name"]])
    args[position] = _ROOT + "/" + EXAMPLE_AUTH_FILE
    data = "req08-data-" + session
    mounts[_DATA]["subPath"] = data
    return {"gateway_data_subpath": data, "example_auth_sha256": sha256_hex(auth.config)}


def prepare_req08_gateway_deployment(store, plan_ref, side, engine_preparation, *, raw, approved_sha256,
                                     example_auth=None, isolated_target_feed=False, bundle_selection=None):
    """Keep the original Gateway image, flags, namespace and private runtime data volume."""
    plan, _, env, _ = _scope(store, plan_ref, side)
    engine_session = engine_preparation["session"]
    if (engine_preparation["side"] != side or engine_preparation["plan"] != plan.ref().model_dump(mode="json")
            or engine_session["version"] != env.engine.version or engine_session["slot"] != "req08"
            or type(raw) is not bytes or not 0 < len(raw) <= 131072 or sha256_hex(raw) != approved_sha256):
        raise ValueError("SGLANG_REQ08_GATEWAY_DEPLOYMENT_UNBOUND")
    workload = yaml.safe_load(raw)
    try:
        pod = workload["spec"]["template"]["spec"]
        gateway, = [item for item in pod["containers"] if item["name"] == "gateway"]
        mounts = {item["mountPath"]: item for item in gateway["volumeMounts"]}
        args = gateway["args"]
        if (workload["kind"] != "Deployment" or workload["metadata"]["name"] != "serving-gateway"
                or workload["metadata"]["namespace"] != "serving-lab" or workload["spec"]["replicas"] != 1
                or workload["spec"]["strategy"]["type"] != "Recreate"
                or pod["serviceAccountName"] != "gateway" or pod["automountServiceAccountToken"] is not False
                or pod["securityContext"]["runAsUser"] != 10000
                or gateway.get("command") not in (None, ["python", "-m", "serving_runtime"])
                or mounts[_DATA]["name"] != "runtime-data" or mounts[_DATA].get("readOnly") is True
                or _ROOT in mounts or args[0] != "mvp" or args[args.index("--backend") + 1] != "sglang"
                or args[args.index("--data-dir") + 1] != _DATA or "--policy-bundle" not in args):
            raise ValueError
    except (TypeError, KeyError, ValueError, IndexError, AttributeError):
        raise ValueError("SGLANG_REQ08_GATEWAY_DEPLOYMENT_UNBOUND") from None
    if bundle_selection is not None:
        if (type(bundle_selection) is not dict
                or set(bundle_selection) != {"bundle_id", "bundle_sha256", "target_sha256", "image_digest",
                                             "runtime_policy_sha256", "target_id", "gateway_bundle_path"}
                or any(type(value) is not str for value in bundle_selection.values())
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,126}-" + side, bundle_selection["bundle_id"])
                or bundle_selection["gateway_bundle_path"] != "/etc/serving/bundles/" + bundle_selection["bundle_id"]
                or bundle_selection["image_digest"] != env.engine.image_digest.rsplit("@", 1)[-1]
                or any(not _HASH.fullmatch(bundle_selection[key]) for key in
                       ("bundle_sha256", "target_sha256", "runtime_policy_sha256"))
                or args.count("--policy-bundle") != 1
                or args.index("--policy-bundle") + 1 >= len(args)
                or args[args.index("--policy-bundle") + 1] != "/etc/serving/bundles/current"
                or "/etc/serving/bundles" not in mounts):
            raise ValueError("SGLANG_REQ08_VERSIONED_BUNDLE_UNBOUND")
        args[args.index("--policy-bundle") + 1] = bundle_selection["gateway_bundle_path"]
    session = engine_session["session"]
    isolation = {} if example_auth is None else _isolate_example_auth(pod, gateway, mounts, args, session, example_auth)
    if isolated_target_feed:
        if not isolation or args.count("--target-pod-snapshot") != 1 or args.count("--run-id") > 1:
            raise ValueError("SGLANG_REQ08_ISOLATED_TARGET_FEED_UNBOUND")
        snapshot_argument = args.index("--target-pod-snapshot") + 1
        if args[snapshot_argument:snapshot_argument + 1] != ["/srv/serving/observation/target-pods.json"]:
            raise ValueError("SGLANG_REQ08_ISOLATED_TARGET_FEED_UNBOUND")
        args[snapshot_argument] = _DATA + "/" + _TARGET_SNAPSHOT
        trial_run = engine_preparation["run_id"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", trial_run):
            raise ValueError("SGLANG_REQ08_ISOLATED_TARGET_FEED_UNBOUND")
        if "--run-id" in args:
            index = args.index("--run-id") + 1
            if index >= len(args) or args[index].startswith("--"):
                raise ValueError("SGLANG_REQ08_ISOLATED_TARGET_FEED_UNBOUND")
            args[index] = trial_run
        else:
            args.extend(["--run-id", trial_run])
        isolation["target_snapshot_filename"] = _TARGET_SNAPSHOT
    assets = identity_source_bundle(include_sealed=False)["assets"]
    root = Path(__file__).parent
    for filename in ("sglang_reuse_a_gateway_case_binding.py", "sglang_reuse_a_gateway_permits.py",
                     "sglang_reuse_a_gateway_image_sources.py", "sglang_reuse_a_live_target.py"):
        assets["owned_a/" + filename] = (root / "native_a" / filename).read_bytes()
    image_catalog = "sglang_reuse_a_strict_gateway_fb20705b_sources.json"
    assets["owned_a/assets/" + image_catalog] = (root / "native_a" / "assets" / image_catalog).read_bytes()
    for filename in ("req08_gateway_launch.py", "req08_start_agent.py", "req08_start_control.py", "req08_permit_wire.py"):
        assets[filename] = (root / filename).read_bytes()
    gateway_image = gateway["image"]
    image_sources = gateway_source_candidates(gateway_image=gateway_image, version=env.engine.version)
    meta = {
        "schema": "guard-sglang-req08-gateway-start/1", "session": session, "version": env.engine.version,
        "argv_sha256": sha256_hex(canonical_json(args)), "gateway_image": gateway_image,
        "runtime_sources": image_sources["sources"],
        "key_sha256": engine_session["private_files"]["input-path-req08-key.json"]["sha256"],
        "standby_timeout_s": GATEWAY_STANDBY_TIMEOUT_S,
        **isolation,
    }
    if bundle_selection is not None:
        meta.update({"bundle_id": bundle_selection["bundle_id"],
                     "bundle_sha256": bundle_selection["bundle_sha256"],
                     "bundle_target_sha256": bundle_selection["target_sha256"],
                     "bundle_target_image_digest": bundle_selection["image_digest"]})
    assets["gateway-start.json"] = canonical_json(meta)
    pins = {name: sha256_hex(body) for name, body in assets.items()}
    entry = "launch-req08-gateway.py"
    assets[entry] = _gateway_entry(pins)
    subpath = "req08-assets-" + session
    gateway["command"] = ["python3", "-S", f"{_ROOT}/{entry}", pins["gateway-start.json"]]
    gateway["volumeMounts"].append({"name": "runtime-data", "mountPath": _ROOT, "subPath": subpath, "readOnly": True})
    return workload, assets, {
        "schema": "guard-sglang-req08-gateway-deployment/1", "side": side, "session": session, "version": env.engine.version,
        "plan": engine_preparation["plan"], "start_sha256": pins["gateway-start.json"], "source_deployment_sha256": approved_sha256,
        "deployment_sha256": sha256_hex(canonical_json(workload)), "gateway_assets_subpath": subpath,
        "gateway_startup_subpath": "req08-startup-" + session,
        "runtime_sources_sha256": sha256_hex(canonical_json(meta["runtime_sources"])),
        "asset_sha256": {name: sha256_hex(body) for name, body in assets.items()},
        "key_sha256": meta["key_sha256"],
        **isolation,
    }


class Req08GatewayControl:
    """Obtain startup and installed receipts from the current selected Gateway Pod."""

    def __init__(self, routes, prepared):
        self.routes, self.prepared = routes, prepared
        self.source = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
        self.config_sha256 = None

    def _request(self, operation, **specific):
        ready = operation == "installed"
        self.routes._verify(require_ready=ready)
        pod = self.routes.binding["gateway"]
        payload = canonical_json({
            "role": "gateway", "operation": operation, "session": self.prepared["session"],
            "startup_sha256": self.prepared["start_sha256"], **specific,
        })
        try:
            result = self.routes.base._call([
                "--namespace=" + pod["namespace"], "exec", "-i", pod["pod"], "--container=" + pod["container"],
                "--", "python3", "-I", "-S", "-c", self.source,
            ], payload=payload, cap=256 * 1024, budget=15)
        except KubernetesBindingError as original:
            try:
                self.routes._verify(require_ready=ready)
            except (KubernetesBindingError, ValueError) as changed:
                raise Req08GatewayPostcheckFailed(operation, original, changed) from original
            raise
        else:
            self.routes._verify(require_ready=ready)
            return result

    def release(self, store, plan_ref, side, observer, *, expected, preserve):
        env, scopes = bound_req08_observation(store, plan_ref, side, observer)
        if (self.config_sha256 is not None or self.prepared["side"] != side or self.prepared["session"] != observer["session"]
                or self.prepared["version"] != env.engine.version or self.prepared["plan"] != plan_ref.model_dump(mode="json")
                or any(scope["target_sha256"] != self.routes.target_sha256 for scope in scopes.values())
                or type(expected) is not dict or set(expected) != _EXPECTED
                or any(type(v) is not str or not v for v in expected.values())
                or expected["model_alias"] != self.routes.api_model
                or any(not _HASH.fullmatch(expected[name]) for name in ("runtime_policy_sha256", "principal_sha256"))):
            raise ValueError("SGLANG_REQ08_GATEWAY_RELEASE_INVALID")
        standby_raw = base64.b64decode(self._request("standby")["original"], validate=True)
        standby = strict_json(standby_raw, limit=16384)
        if (standby["schema"] != "guard-sglang-req08-gateway-standby/1" or standby["session"] != observer["session"]
                or standby["version"] != env.engine.version or standby["start_sha256"] != self.prepared["start_sha256"]):
            raise ValueError("SGLANG_REQ08_GATEWAY_STANDBY_CHANGED")
        engine = self.routes.binding["engine"]
        config = canonical_json({
            "schema": "guard-sglang-req08-gateway-release/1", "session": observer["session"], "version": env.engine.version,
            "scopes": scopes, "start_sha256": self.prepared["start_sha256"], "expected": expected,
            "standby_sha256": sha256_hex(standby_raw),
            "engine_target": {"pod_uid": engine["pod_uid"], "container_id": engine["container_id"],
                              "restart_count": engine["restart_count"]},
        })
        acknowledgement = self._request("release", standby_sha256=sha256_hex(standby_raw),
                                        settings=base64.b64encode(config).decode())
        config_sha = sha256_hex(config)
        if acknowledgement != {"settings_sha256": config_sha, "standby_sha256": sha256_hex(standby_raw)}:
            raise KubernetesBindingError()
        self.config_sha256 = config_sha
        self.standby_context = standby["context"]
        self.expected = {k: v for k, v in expected.items() if k != "model_alias"}
        preserve("gateway-standby", standby_raw)

    def installed(self):
        if self.config_sha256 is None:
            raise ValueError("SGLANG_REQ08_GATEWAY_NOT_RELEASED")
        raw = base64.b64decode(self._await_installed()["original"], validate=True)
        value = strict_json(raw, limit=16384)
        issuer = value["expected"]
        confirmation = value["target_confirmation"]
        max_age, source = confirmation["max_age_s"], confirmation["source"]
        if (raw != canonical_json(value) or value["schema"] != "guard-sglang-req08-gateway-installed/1"
                or value["release_sha256"] != self.config_sha256
                or value["session"] != self.prepared["session"] or value["version"] != self.prepared["version"]
                or value["context"] != self.standby_context
                or value["runtime_sources_sha256"] != self.prepared["runtime_sources_sha256"]
                or source not in {"host_snapshot", "kubernetes_api"}
                or type(max_age) not in (int, float) or not math.isfinite(max_age) or max_age <= 0
                or confirmation["runtime_setting"] != "collector_stale_after_s"
                or confirmation["configuration_sha256"] != sha256_hex(canonical_json({
                    "source": source, "max_age_s": max_age, "runtime_sources_sha256": value["runtime_sources_sha256"],
                }))
                or not re.fullmatch(r"[0-9a-f]{32}", issuer["observation_session_id"])
                or issuer["target_sha256"] != sha256_hex(canonical_json(value["target"]))
                or any(issuer.get(k) != v for k, v in self.expected.items())):
            raise ValueError("SGLANG_REQ08_GATEWAY_INSTALLATION_CHANGED")
        return value, raw

    def _await_installed(self, *, budget_s=45, clock=time.monotonic, pause=time.sleep):
        """Allow the selected Gateway to seal its receipt after Pod readiness.

        A transient missing receipt or kubectl exec failure is retried only within
        this bounded startup window. The original receipt and target checks in
        installed() still run after a successful read.
        """
        deadline = clock() + budget_s
        while True:
            try:
                return self._request("installed")
            except KubernetesBindingError:
                remaining = deadline - clock()
                if remaining <= 0:
                    raise
                pause(min(0.5, remaining))

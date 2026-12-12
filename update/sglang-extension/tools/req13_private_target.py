"""Build the Guard target from the selected Ready engine and dedicated Pods."""

from base64 import b64decode
from copy import deepcopy
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes
from guard.runtime.kubernetes_binding import verify_owned_pod, validate_container_binding
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, RESPONSE_CONTENT_PROFILE
from guard.runtime.kubernetes_routes import EXTERNAL, KubernetesRoutesHTTP
from guard_sglang.native_c.response_installation import SOURCE_FILES
from guard_sglang.native_c.response_native_mailbox import READY
from guard_sglang.native_c.response_startup import review_startup_original
from guard_sglang.native_c.sglang_input_path_sources import release
from guard_sglang.req13_launch import SCRIPT
from guard_sglang.req13_mailbox_transport import _BOOT
from guard_sglang.req13_run import Req13Target
from guard_sglang.req13_seoul import ENDPOINT

from prepare_req13_private_trial import NS, ROLE, TRIAL, WORKER


_INSPECT_SOURCE = """
import base64, hashlib, importlib.util, json, os, stat, sys
from pathlib import Path

pid, digest, size = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
# Use the running image's import resolution without importing the SGLang package.
packages = importlib.util.find_spec("sglang")
if packages is None:
    raise ValueError("REQ13_INSTALLED_PACKAGE_NOT_FOUND")
if not isinstance(packages.origin, str):
    raise ValueError("REQ13_INSTALLED_PACKAGE_ORIGIN_UNVERIFIED")
origin = Path(packages.origin)
if not origin.is_absolute() or origin.name != "__init__.py" or origin.parent.name != "sglang":
    raise ValueError("REQ13_INSTALLED_PACKAGE_ORIGIN_UNVERIFIED")
root = origin.parent.parent
path = root / "sglang/srt/entrypoints/openai/protocol.py"
if any(part.is_symlink() for part in (path, *path.parents)):
    raise ValueError("REQ13_INSTALLED_PROTOCOL_PATH_UNVERIFIED")
try:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except PermissionError:
    raise ValueError("REQ13_INSTALLED_PROTOCOL_PERMISSION_DENIED") from None
except FileNotFoundError:
    raise ValueError("REQ13_INSTALLED_PROTOCOL_NOT_FOUND") from None
with os.fdopen(descriptor, "rb") as source:
    before = os.fstat(source.fileno())
    if not stat.S_ISREG(before.st_mode) or before.st_size != size:
        raise ValueError("REQ13_INSTALLED_PROTOCOL_SIZE_CHANGED")
    raw = source.read(size + 1)
    after = os.fstat(source.fileno())
stamp = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
if (len(raw) != size or hashlib.sha256(raw).hexdigest() != digest
        or stamp(before) != stamp(after) or stamp(before) != stamp(path.stat())):
    raise ValueError("REQ13_INSTALLED_PROTOCOL_CHANGED")
try:
    mount = os.stat("/proc/self/ns/mnt").st_ino
    actor_mount = os.stat("/proc/%s/ns/mnt" % pid).st_ino
except PermissionError:
    raise ValueError("REQ13_INSTALLED_ACTOR_MOUNT_PERMISSION_DENIED") from None
except FileNotFoundError:
    raise ValueError("REQ13_INSTALLED_ACTOR_MOUNT_NOT_FOUND") from None
if mount != actor_mount:
    raise ValueError("REQ13_INSTALLED_ACTOR_MOUNT_CHANGED")
print(json.dumps({"site_packages_root": str(root), "mount_namespace": mount,
                  "protocol_base64": base64.b64encode(raw).decode("ascii")}))
"""

_SOURCE_FAILURES = frozenset({
    b"REQ13_INSTALLED_PACKAGE_NOT_FOUND",
    b"REQ13_INSTALLED_PACKAGE_ORIGIN_UNVERIFIED",
    b"REQ13_INSTALLED_PROTOCOL_PATH_UNVERIFIED",
    b"REQ13_INSTALLED_PROTOCOL_PERMISSION_DENIED",
    b"REQ13_INSTALLED_PROTOCOL_NOT_FOUND",
    b"REQ13_INSTALLED_PROTOCOL_SIZE_CHANGED",
    b"REQ13_INSTALLED_PROTOCOL_CHANGED",
    b"REQ13_INSTALLED_ACTOR_MOUNT_PERMISSION_DENIED",
    b"REQ13_INSTALLED_ACTOR_MOUNT_NOT_FOUND",
    b"REQ13_INSTALLED_ACTOR_MOUNT_CHANGED",
})


def _source_exec_receipt(result):
    capture = result["capture"]
    stderr = result["stderr_bytes"]
    if capture["timed_out"]:
        reason = "REQ13_INSTALLED_SOURCE_EXEC_TIMEOUT"
    elif capture["truncated"]:
        reason = "REQ13_INSTALLED_SOURCE_EXEC_TRUNCATED"
    elif not capture["complete"]:
        reason = "REQ13_INSTALLED_SOURCE_EXEC_CAPTURE_INCOMPLETE"
    elif result["returncode"] == 0:
        reason = "REQ13_INSTALLED_SOURCE_EXEC_REPLY_AVAILABLE"
    else:
        codes = {line.removeprefix(b"ValueError: ") for line in stderr.splitlines()
                 if line.startswith(b"ValueError: ")} & _SOURCE_FAILURES
        if len(codes) == 1:
            reason = next(iter(codes)).decode("ascii")
        elif b"Error from server (Forbidden):" in stderr:
            reason = "REQ13_INSTALLED_SOURCE_EXEC_FORBIDDEN"
        elif b"Error from server (NotFound):" in stderr:
            reason = "REQ13_INSTALLED_SOURCE_EXEC_TARGET_NOT_FOUND"
        else:
            reason = "REQ13_INSTALLED_SOURCE_EXEC_FAILED"
    return {"reason": reason, "exit_code": result["returncode"],
            "timed_out": capture["timed_out"], "capture_complete": capture["complete"]}


def pod_binding(approved, received, namespace, *, role, run, trial, container):
    """Confirm the exact approved Pod including its current container generation."""
    wanted, = [item for item in approved["spec"]["containers"] if item["name"] == container]
    states, = [item for item in received["status"]["containerStatuses"] if item["name"] == container]
    current, = [item for item in received["spec"]["containers"] if item["name"] == container]
    labels = {TRIAL: trial, ROLE: role, "guard.run": run}
    if (approved["metadata"]["labels"] != labels
            or received["metadata"]["name"] != approved["metadata"]["name"]
            or any(received["metadata"]["labels"].get(key) != value for key, value in labels.items())
            or received["spec"]["nodeName"] != WORKER or received["spec"].get("automountServiceAccountToken") is not False
            or namespace["metadata"]["name"] != NS or states["restartCount"] != 0
            or any(current.get(key) != wanted.get(key) for key in ("image", "command", "args", "volumeMounts"))):
        raise ValueError("REQ13_PRIVATE_POD_CONFIG_CHANGED")
    binding = {
        "namespace": NS, "namespace_uid": namespace["metadata"]["uid"],
        "pod": received["metadata"]["name"], "pod_uid": received["metadata"]["uid"], "container": container,
        "container_id": states["containerID"], "image": current["image"], "image_id": states["imageID"],
        "restart_count": states["restartCount"], "node": WORKER, "pod_ip": received["status"]["podIP"],
        "started_at": states["state"]["running"]["startedAt"],
    }
    validate_container_binding(binding)
    if binding["image"].split("@")[-1] != binding["image_id"].split("@")[-1]:
        raise ValueError("REQ13_PRIVATE_POD_IMAGE_CHANGED")
    verify_owned_pod(received, namespace["metadata"], binding, run)
    return binding


def routes_for(target, gateway, external):
    return {**deepcopy(target), "kubernetes_routes": {"gateway": gateway, "external_probe": external},
            "origins": {**target["origins"], "external": {"network": EXTERNAL}},
            "gateway": {"url": f"http://{gateway['pod_ip']}:9080"}, "direct_targets": []}


def inspect_installed_source(env, target, preparation, *, preserve_diagnostic, runner=None):
    """Read the selected engine's installed source before starting its private Gateway."""
    source_receipt = {"stage": "engine_binding", "reason": "REQ13_INSTALLED_SOURCE_ENGINE_BINDING_UNVERIFIED"}
    current_runner = runner or capture_pipes

    def record_source_exec(argv, **kwargs):
        if _INSPECT_SOURCE not in argv:
            return current_runner(argv, **kwargs)
        source_receipt["reason"] = "REQ13_INSTALLED_SOURCE_EXEC_LAUNCH_FAILED"
        result = current_runner(argv, **kwargs)
        source_receipt.update(_source_exec_receipt(result))
        return result

    transport = KubernetesHTTP(target, env, duration=120, profile=RESPONSE_CONTENT_PROFILE, runner=record_source_exec)
    engine = transport.binding["engine"]
    exec_prefix = ["--namespace=" + engine["namespace"], "exec"]
    container_python = [engine["pod"], "--container=" + engine["container"], "--", "python3", "-I"]
    try:
        transport._verify()
        source_receipt.update(stage="startup_mailbox", reason="REQ13_INSTALLED_SOURCE_STARTUP_UNVERIFIED")
        reply = transport._call(
            [*exec_prefix, "-i", *container_python, "-S", "-c", _BOOT,
             preparation["site"]["assets"][SCRIPT], preparation["launch_config_sha256"]],
            payload=canonical_json({"op": "startup", "name": READY, "limit": 131072, "context": None, "raw": None}),
            budget=20, cap=180000,
        )
        if (type(reply) is not dict or set(reply) != {"schema", "context", "raw", "sha256"}
                or reply["schema"] != "guard-sglang-req13-selected-mailbox/1"
                or type(reply["raw"]) is not str or len(reply["raw"]) > 174764):
            raise ValueError("REQ13_PRIVATE_STARTUP_MISSING")
        startup_raw = b64decode(reply["raw"], validate=True)
        if sha256_hex(startup_raw) != reply["sha256"]:
            raise ValueError("REQ13_PRIVATE_STARTUP_CHANGED")
        actor = review_startup_original(startup_raw, request=preparation["startup_request"])["context"]
        if actor != reply["context"]:
            raise ValueError("REQ13_PRIVATE_STARTUP_ACTOR_CHANGED")
        source_receipt.update(stage="installed_protocol", reason="REQ13_INSTALLED_SOURCE_EXEC_NOT_STARTED")
        protocol = release(env.engine.version)["sources"][SOURCE_FILES[0]]
        source = transport._call(
            [*exec_prefix, *container_python, "-c", _INSPECT_SOURCE,
             str(actor["pid"]), protocol["sha256"], str(protocol["size"])],
            budget=20, cap=262144,
        )
        source_receipt["reason"] = "REQ13_PRIVATE_INSTALLED_SOURCE_UNVERIFIED"
        if (type(source) is not dict or set(source) != {"site_packages_root", "mount_namespace", "protocol_base64"}
                or type(source["site_packages_root"]) is not str
                or re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", source["site_packages_root"]) is None
                or type(source["mount_namespace"]) is not int or source["mount_namespace"] <= 0):
            raise ValueError(source_receipt["reason"])
        raw = b64decode(source["protocol_base64"], validate=True)
        if len(raw) != protocol["size"] or sha256_hex(raw) != protocol["sha256"]:
            source_receipt["reason"] = "REQ13_PRIVATE_INSTALLED_SOURCE_CHANGED"
            raise ValueError(source_receipt["reason"])
        source_receipt["reason"] = "REQ13_INSTALLED_SOURCE_VERIFIED"
    except KubernetesBindingError:
        if source_receipt["reason"] == "REQ13_INSTALLED_SOURCE_EXEC_REPLY_AVAILABLE":
            source_receipt["reason"] = "REQ13_INSTALLED_SOURCE_EXEC_REPLY_UNVERIFIED"
        raise
    finally:
        preserve_diagnostic(canonical_json({
            "schema": "guard-sglang-req13-source-inspection/1",
            "version": env.engine.version, "target_sha256": transport.target_sha256, **source_receipt,
        }))
    return {"target_sha256": transport.target_sha256, "raw": raw, "reader_context": actor,
            "site_packages_root": source["site_packages_root"], "mount_namespace": source["mount_namespace"]}


def build_target(env, target, gateway, external, *, source, workdir, preserve_source,
                 preserve_diagnostic=None, runner=None, open_gateway=None):
    """Attach the verified source to the same engine and freshly verified private route."""
    if open_gateway is not None and not callable(open_gateway):
        raise ValueError("REQ13_PRIVATE_GATEWAY_OBSERVER_REQUIRED")
    if source["target_sha256"] != sha256_hex(canonical_json(target)):
        raise ValueError("REQ13_PRIVATE_INSTALLED_SOURCE_TARGET_CHANGED")
    route = routes_for(target, gateway, external)
    routes = KubernetesRoutesHTTP(route, env, duration=120, runner=runner)
    routes._verify()
    directory = Path(workdir)
    protocol_path, route_path = directory / "installed-protocol.py", directory / "gateway-route.json"
    for path, body in ((protocol_path, source["raw"]), (route_path, canonical_json(route))):
        with path.open("xb") as stream:
            stream.write(body)
    return Req13Target(
        target=target, upstream={"route_target": str(route_path), "endpoint": ENDPOINT,
                                 "max_duration_seconds": 300, "request_timeout": 15},
        protocol_source=protocol_path, site_packages_root=source["site_packages_root"], reader_context=source["reader_context"],
        mount_namespace=source["mount_namespace"], preserve_source=preserve_source, runner=runner,
        open_gateway=open_gateway, observe_gateway_header=open_gateway is None,
        preserve_diagnostic=preserve_diagnostic,
    )

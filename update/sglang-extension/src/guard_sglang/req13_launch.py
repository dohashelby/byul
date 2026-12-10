"""Opt-in launch entry for the selected REQ-13 observer."""
from contextlib import suppress
from base64 import b64decode, b64encode
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import sys
import types


ROOT = PurePosixPath("/guard-lifecycle")
CONFIG = "req13-launch.json"
SCRIPT = "req13-launch.py"
PROCESS = "req13-process.py"
SOURCE_READER_PROCESS = "guard_sglang_process_observation.py"
MODULE = "sglang.launch_server"


def prepare_req13_launch(env, *, endpoint, output_directory, startup_output_directory,
                         rendered_deployment=None, workload_entry=None):
    """Prepare assets for staging by the existing owner of the selected deployment."""
    from guard.models import canonical_json
    from guard_sglang.native_b import process_observation
    from guard_sglang.native_c.response_startup import prepare_native_response_startup
    from guard_sglang.native_c.sglang_serving_sources import source_profile

    assets, startup = prepare_native_response_startup(
        env, endpoint=endpoint, output_directory=output_directory,
        startup_output_directory=startup_output_directory,
    )
    sources = source_profile(env.engine.version)["sources"]
    process = Path(process_observation.__file__).read_bytes()
    config = {
        "schema": "guard-sglang-req13-selected-launch/1",
        "startup": startup,
        "process_sha256": _sha(process),
        "launcher_sha256": sources["sglang/launch_server.py"]["sha256"],
    }
    raw = canonical_json(config)
    pin = _sha(raw)
    launch = {
        "command": ["python3", "-I", str(ROOT / SCRIPT), pin],
        "startup_request": startup, "launch_config_sha256": pin,
        "owner_must_stage_private_mounts": True,
    }
    if rendered_deployment is not None or workload_entry is not None:
        launch["deployment"] = _bind_workload(env, rendered_deployment, workload_entry, launch["command"])
        launch["original_workload_sha256"] = _sha(rendered_deployment)
    return {**assets, CONFIG: raw, SCRIPT: Path(__file__).read_bytes(),
            PROCESS: process, SOURCE_READER_PROCESS: process}, launch


def _bind_workload(env, original, entry, command):
    import yaml

    if (type(original) is not bytes or not 0 < len(original) <= 65536 or type(entry) is not dict
            or entry.get("deployment_sha256") != _sha(original) or entry.get("version") != env.engine.version):
        raise ValueError("SGLANG_REQ13_DEPLOYMENT_INPUT_UNBOUND")
    try:
        deployment = yaml.safe_load(original)
        spec = deployment["spec"]
        template = spec["template"]
        pod = template["spec"]
        engine, = [container for container in pod["containers"] if container["name"] == "engine"]
        mounts = {item["mountPath"]: item for item in engine["volumeMounts"]}
        previous = engine["command"]
        args = engine["args"]
        if (deployment["kind"] != "Deployment"
                or deployment["metadata"] != {"name": "serving-engine", "namespace": "serving-lab"}
                or type(spec["replicas"]) is not int or spec["replicas"] != 1 or spec["strategy"] != {"type": "Recreate"}
                or template["metadata"]["labels"]["guard.run"] != entry["run_id"]
                or pod["automountServiceAccountToken"] is not False or pod["runtimeClassName"] != "nvidia"
                or pod["securityContext"]["runAsUser"] != entry["engine_uid"]
                or engine["image"] != env.engine.image_digest or engine["image"] != entry["image"]
                or engine["readinessProbe"]["httpGet"] != {"path": "/ready", "port": "http"}
                or type(args) is not list or any(type(arg) is not str for arg in args)
                or any(args.count(name) != 1 or args[args.index(name)+1] != "1"
                       for name in ("--tensor-parallel-size", "--pipeline-parallel-size", "--data-parallel-size"))
                or mounts.get(str(ROOT)) != {"name": "guard-sensor-assets", "mountPath": str(ROOT), "readOnly": True}
                or mounts.get(str(ROOT / "data")) != {"name": "guard-sensor-data", "mountPath": str(ROOT / "data")}):
            raise ValueError
        if previous == ["python3", str(ROOT / "combined-launch.py")]:
            for name in ("combined-launch.py", "combined-bootstrap.py"):
                asset = entry["assets"][name]
                if (type(asset["bytes"]) is not int or not 0 < asset["bytes"] <= 262144
                        or type(asset["sha256"]) is not str or re.fullmatch("[0-9a-f]{64}", asset["sha256"]) is None):
                    raise ValueError
        elif previous not in (["python3", str(ROOT / "launch.py")], ["python3", "-I", "-m", MODULE]):
            raise ValueError
    except (yaml.YAMLError, KeyError, IndexError, TypeError, ValueError, AttributeError):
        raise ValueError("SGLANG_REQ13_DEPLOYMENT_INPUT_UNBOUND") from None
    engine["command"] = command
    return deployment


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(path, pin, *, private=False):
    if (type(pin) is not str or re.fullmatch("[0-9a-f]{64}", pin) is None
            or any(item.is_symlink() for item in (path, *path.parents))):
        raise ValueError("SGLANG_REQ13_LAUNCH_FILE_UNVERIFIED")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        stamp = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        first = os.fstat(stream.fileno())
        if (not stat.S_ISREG(first.st_mode) or not 0 < first.st_size <= 1024 * 1024
                or private and (first.st_uid != os.geteuid() or stat.S_IMODE(first.st_mode) != 0o600)):
            raise ValueError("SGLANG_REQ13_LAUNCH_FILE_UNVERIFIED")
        raw = stream.read(first.st_size + 1)
        if (len(raw) != first.st_size or _sha(raw) != pin or
                stamp(first) != stamp(os.fstat(stream.fileno())) or stamp(first) != stamp(path.stat())):
            raise ValueError("SGLANG_REQ13_LAUNCH_FILE_CHANGED")
    return raw


def _load_module(name, path, pin):
    raw = _read(path, pin, private=True)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, module.__file__, "exec", dont_inherit=True, optimize=0), vars(module))
    return module


def _load_config(pin):
    config = json.loads(_read(Path(ROOT.as_posix()) / CONFIG, pin, private=True))
    if config.get("schema") != "guard-sglang-req13-selected-launch/1":
        raise ValueError("SGLANG_REQ13_LAUNCH_CONFIG_UNVERIFIED")
    startup = config["startup"]
    name = "response-native-loader.py"
    loader = _load_module("_sglang_req13_loader", Path(ROOT.as_posix()) / name, startup["assets"][name]["sha256"])
    return config, startup, loader


def launch(pin, engine_args):
    """Register before the original installed launcher starts serving."""
    config, startup, loader = _load_config(pin)
    agent = loader.load("response-startup-agent.py", startup)
    original = importlib.util.find_spec(MODULE)
    if original is None or not original.origin:
        raise ValueError("SGLANG_REQ13_LAUNCHER_UNAVAILABLE")
    _read(Path(original.origin), config["launcher_sha256"])
    importlib.import_module("sglang.srt.entrypoints.http_server")
    hook = agent.register(startup, request_sha256=agent.sha(agent.canonical(startup)), load_asset=loader.load)
    prior = sys.argv
    try:
        sys.argv = [MODULE, *engine_args]
        return runpy.run_module(MODULE, run_name="__main__", alter_sys=True)
    finally:
        sys.argv = prior
        with suppress(Exception):
            hook.abort()


def transfer(pin, payload):
    """Transfer one named control or original in the selected private mailbox."""
    config, startup, loader = _load_config(pin)
    inner = loader.load("response-startup-agent.py", startup).validate_request(startup)
    mailbox = loader.load("response-native-mailbox.py", inner)
    base = loader.load("response-native-base.py", inner)
    inspector = _load_module("_sglang_req13_inspect", Path(ROOT.as_posix()) / PROCESS, config["process_sha256"])
    if type(payload) is not dict or payload.keys() != {"op", "name", "limit", "context", "raw"}:
        raise ValueError("SGLANG_REQ13_MAILBOX_SCOPE_REQUIRED")
    op, name, limit, context, raw = (payload[key] for key in ("op", "name", "limit", "context", "raw"))

    def current_process(expected):
        if not inspector._context(expected):
            raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_REQUIRED")
        own = base._context()
        for key in ("uid", "boot_sha256", "pid_namespace", "time_namespace", "time_offsets_sha256"):
            if own[key] != expected[key]:
                raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_CHANGED")
        actual = inspector.inspect_process(expected["pid"])
        if (actual["context"] != expected or actual["source_process_context"] != expected
                or any(actual[key] in ("Z", "X", "x") for key in ("process_state", "process_state_before"))):
            raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_CHANGED")
        return actual

    prior = current_process(context) if context is not None else None
    if op == "startup" and name == mailbox.READY and raw is None:
        result = mailbox.read_metadata(base, startup["startup_output_directory"], name, limit=limit)
        if result is not None:
            previous = context
            context = json.loads(result)["context"]
            if previous is not None and previous != context:
                raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_CHANGED")
            prior = current_process(context)
    elif op == "read" and raw is None and (context is not None or name == mailbox.ERROR):
        if name not in {mailbox.READY, mailbox.ARMED, mailbox.DONE, mailbox.ERROR} and (
            type(name) is not str or not re.fullmatch(r"response-native-[0-9a-f]{64}\.json", name)
        ):
            raise ValueError("SGLANG_REQ13_MAILBOX_SCOPE_REQUIRED")
        result = mailbox.read_metadata(base, inner["output_directory"], name, limit=limit)
    elif (op == "write" and prior is not None and name in {mailbox.ARM, mailbox.SEAL, mailbox.ABORT}
          and type(raw) is str and len(raw) <= 174764 and limit == 0):
        body = b64decode(raw, validate=True)
        document = json.loads(body)
        if (document.get("schema") != "guard-sglang-response-native-control/1"
                or document.get("bootstrap_sha256") != startup["native_bootstrap_sha256"]
                or document.get("context") != context or document.get("action") != {
                    mailbox.ARM: "arm", mailbox.SEAL: "seal", mailbox.ABORT: "abort",
                }[name]):
            raise ValueError("SGLANG_REQ13_MAILBOX_COMMAND_UNVERIFIED")
        mailbox.write_metadata(base, inner["output_directory"], name, body)
        result = None
    else:
        raise ValueError("SGLANG_REQ13_MAILBOX_SCOPE_REQUIRED")
    if prior is not None:
        current = current_process(context)
        for key in ("executable_link_sha256", "executable_device", "executable_inode"):
            if prior[key] != current[key]:
                raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_CHANGED")
    return {"schema": "guard-sglang-req13-selected-mailbox/1", "context": context,
            "raw": b64encode(result).decode() if result is not None else None,
            "sha256": _sha(result) if result is not None else None}


if __name__ == "__main__":
    launch(sys.argv[1], sys.argv[2:])

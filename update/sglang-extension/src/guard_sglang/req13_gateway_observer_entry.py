"""Run the pinned private REQ-13 Gateway and its observer in one process."""

from contextlib import contextmanager
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time
from types import ModuleType


SOURCE = Path("/guard-req13")
ROOT = Path("/guard-lifecycle")
RUNTIME_ROOT = Path("/opt/serving-runtime")
ENTRY = "req13_gateway_entry.py"
ASSETS = ("gateway-auth-base.py", "gateway-auth-monitor.py", "gateway-auth-req13-inference.py",
          "gateway-wrapper-origin.py", "gateway-loaded-auth.py")
ARM = "req13-gateway-arm.json"
ARMED = "req13-gateway-armed.json"
CLOSE = "req13-gateway-close.json"
CLOSED = "req13-gateway-closed.json"
COMPANION = "req13-gateway-wrapper.json"
ERROR = "req13-gateway-observer-error.json"
COMMAND = "guard-sglang-req13-gateway-owner-command/1"
RECEIPT = "guard-sglang-req13-gateway-owner-receipt/1"
ROUTE = "POST /v1/chat/completions"
STARTUP_LOG = "REQ13_GATEWAY_OWNER_FAILURE "
STARTUP_PHASES = ("environment", "runtime_import", "mounted_sources", "policy_bundle", "runtime_configuration",
                  "gateway_start", "observer_workflow")
FAILURE_CODE = re.compile(r"(?:REQ13|C_REQ13|C_GATEWAY_AUTH|C_WRAPPER|NATIVE_SENSOR)_[A-Z0-9_]{1,100}")


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


@contextmanager
def _directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        current = os.fstat(fd)
        if current.st_uid != os.geteuid() or stat.S_IMODE(current.st_mode) != 0o700:
            raise ValueError("REQ13_GATEWAY_OWNER_DIRECTORY_UNVERIFIED")
        yield fd
    finally:
        os.close(fd)


def _read(fd, name, limit):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= limit):
            raise ValueError("REQ13_GATEWAY_OWNER_FILE_UNVERIFIED")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(raw) != before.st_size or (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("REQ13_GATEWAY_OWNER_FILE_CHANGED")
        return raw


def _write(fd, name, raw):
    # Publish only after all bytes are written. A previous command is never replaced.
    stage = "." + name + ".pending"
    with os.fdopen(os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(stage, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    os.unlink(stage, dir_fd=fd)


def _load(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), vars(module))
    return module


def _mount_sources(fd, pins):
    if type(pins) is not dict or set(pins) != set(ASSETS) | {ENTRY}:
        raise ValueError("REQ13_GATEWAY_OWNER_SOURCE_PINS_REQUIRED")
    modules = {}
    for name in (ENTRY, *ASSETS):
        raw = (SOURCE / name).read_bytes()
        if not 0 < len(raw) <= 512 * 1024 or _hash(raw) != pins[name]:
            raise ValueError("REQ13_GATEWAY_OWNER_SOURCE_CHANGED")
        path = SOURCE / name
        if name != ENTRY:
            _write(fd, name, raw)
            path = ROOT / name
        modules[name] = _load("_req13_selected_" + name.removesuffix(".py").replace("-", "_"), path, raw)
    return modules


def _wait(fd, name, deadline):
    while time.monotonic() < deadline:
        try:
            return _read(fd, name, 128 * 1024)
        except FileNotFoundError:
            time.sleep(0.1)
    raise TimeoutError("REQ13_GATEWAY_OWNER_COMMAND_TIMEOUT")


def _observe(fd, gateway, modules, pod_uid, selection, deadline):
    command = json.loads(_wait(fd, ARM, deadline))
    if (type(command) is not dict or set(command) != {"schema", "pod_uid", "request_sha256", "request", "case_subjects"}
            or command["schema"] != COMMAND or command["pod_uid"] != pod_uid
            or type(command["case_subjects"]) is not dict or not 1 <= len(command["case_subjects"]) <= 32
            or any(value != "general" for value in command["case_subjects"].values())):
        raise ValueError("REQ13_GATEWAY_OWNER_ARM_SCOPE_UNVERIFIED")
    launch_raw = _canonical(command["request"])
    launch_sha = _hash(launch_raw)
    scope = command["request"].get("scope") if type(command["request"]) is dict else None
    if (launch_sha != command["request_sha256"] or type(scope) is not dict
            or any(scope.get(key) != value for key, value in selection.items())):
        raise ValueError("REQ13_GATEWAY_OWNER_ARM_INPUT_CHANGED")
    monitor, writer, witness, prepared = modules[ASSETS[2]].begin_inference_launch(
        launch_raw, expected_sha256=launch_sha, base=modules[ASSETS[0]], parent=modules[ASSETS[1]],
        wrapper_module=modules[ENTRY], wrapper_observer=modules[ASSETS[3]],
    )
    checkpoint = modules[ASSETS[4]].checkpoint_loaded_auth
    subjects = command["case_subjects"]
    receipt = {"schema": RECEIPT, "pod_uid": pod_uid, "request_sha256": launch_sha}
    args = {"case_subjects": subjects, "case_routes": dict.fromkeys(subjects, ROUTE)}
    try:
        before = checkpoint(monitor, gateway.auth_state, phase="BEFORE_REQUESTS", **args)
        _write(fd, ARMED, _canonical({**receipt, "prepared": prepared, "checkpoint": before}))
        close = json.loads(_wait(fd, CLOSE, deadline))
        if close != {"schema": COMMAND, "pod_uid": pod_uid, "request_sha256": launch_sha}:
            raise ValueError("REQ13_GATEWAY_OWNER_CLOSE_SCOPE_UNVERIFIED")
        after = checkpoint(monitor, gateway.auth_state, phase="AFTER_REQUESTS", **args)
        writer.close("SEALED")
        if type(prepared["session"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", prepared["session"]):
            raise ValueError("REQ13_GATEWAY_OWNER_SESSION_UNVERIFIED")
        with _directory(ROOT / "data" / prepared["session"]) as recording:
            identity = monitor.scope["context"]
            native = _read(recording, f"pid-{identity['pid']}-{identity['start_ticks']}.jsonl", 2 * 1024**2)
        companion = witness.seal(native)
        _write(fd, COMPANION, companion)
        _write(fd, CLOSED, _canonical({**receipt, "checkpoint": after,
                                       "native_sha256": _hash(native), "companion_sha256": _hash(companion)}))
    finally:
        if not monitor.stopped:
            writer.close("CONTROL_UNAVAILABLE")


def _transfer(operation):
    """Only exchange the fixed control files inside the paused private trial."""
    request = {"arm": ARM, "close": CLOSE}
    replies = {"armed": ARMED, "closed": CLOSED, "companion": COMPANION, "error": ERROR}
    with _directory(ROOT) as fd:
        if operation in request:
            raw = sys.stdin.buffer.read(128 * 1024 + 1)
            if not 0 < len(raw) <= 128 * 1024:
                raise ValueError("REQ13_GATEWAY_OWNER_COMMAND_BOUND")
            _write(fd, request[operation], raw)
            print("{}"); return
        if operation not in replies:
            raise ValueError("REQ13_GATEWAY_OWNER_OPERATION_UNSUPPORTED")
        try:
            result = json.loads(_read(fd, replies[operation], 2 * 1024**2))
        except FileNotFoundError:
            result = None
        print(json.dumps(result, separators=(",", ":"), ensure_ascii=False))


def _runtime_gateway():
    # The fixed image puts Runtime on PYTHONPATH, which python3 -I ignores.
    # Keep isolation and load only the source installed in the image root.
    expected_source = RUNTIME_ROOT / "serving_runtime/gateway/app.py"
    if not expected_source.is_file() or expected_source.resolve() != expected_source:
        raise ValueError("REQ13_GATEWAY_RUNTIME_SOURCE_UNVERIFIED")
    sys.path.insert(0, str(RUNTIME_ROOT))
    app = importlib.import_module("serving_runtime.gateway.app")
    if Path(app.__file__).resolve() != expected_source:
        raise ValueError("REQ13_GATEWAY_RUNTIME_SOURCE_UNVERIFIED")
    return app.GatewayApp, app.load_policy


def main(arguments):
    phase = "environment"
    try:
        pod_uid = os.environ["REQ13_OBSERVER_POD_UID"]
        selection = json.loads(os.environ["REQ13_OBSERVER_SELECTION"])
        if (not pod_uid or type(selection) is not dict
                or set(selection) != {"engine_version", "environment_sha256", "plan_sha256", "policy_sha256", "attempt_sha256"}
                or selection["engine_version"] not in {"0.5.22", "0.5.23"}
                or any(type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for key, value in selection.items() if key != "engine_version")):
            raise ValueError("REQ13_GATEWAY_OWNER_STARTUP_SCOPE_UNVERIFIED")
        phase = "runtime_import"
        GatewayApp, load_policy = _runtime_gateway()
        phase = "mounted_sources"
        with _directory(ROOT) as fd:
            modules = _mount_sources(fd, json.loads(os.environ["REQ13_OBSERVER_SOURCE_SHA256"]))
            entry = modules[ENTRY]
            boundary = entry._load_boundary()
            phase = "policy_bundle"
            config_type, options, bundle, args = entry._config_from_cli(arguments)
            with bundle.materialized_files() as role_paths:
                phase = "runtime_configuration"
                bundle_options, bundle_status = bundle.mvp_options(tuple(args.observation_feed), role_paths=role_paths)
                options.update(bundle_options)
                config = config_type(**{**options, "policy_bundle": bundle_status})
                if config.host != "127.0.0.1":
                    raise ValueError("REQ13_GATEWAY_LOOPBACK_REQUIRED")
                gateway = entry.make_gateway_class(GatewayApp, boundary)(config, load_policy(config.policy_path))
                signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
                phase = "gateway_start"
                try:
                    gateway.start()
                    phase = "observer_workflow"
                    _observe(fd, gateway, modules, pod_uid, selection, time.monotonic() + 720)
                    threading.Event().wait()
                except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
                    _write(fd, ERROR, _canonical({"schema": RECEIPT, "error_type": type(error).__name__}))
                    raise
                finally:
                    gateway.stop()
    except (OSError, ImportError, ValueError, RuntimeError, KeyError, TypeError) as error:
        code = error.args[0] if error.args and type(error.args[0]) is str else ""
        diagnosis = {"phase": phase, "error_type": type(error).__name__,
                     "source_code": code if FAILURE_CODE.fullmatch(code) else None}
        print(STARTUP_LOG + _canonical(diagnosis).decode(), file=sys.stderr, flush=True)
        raise


if __name__ == "__main__":
    if sys.argv[1:2] == ["transfer"] and len(sys.argv) == 3:
        _transfer(sys.argv[2])
    else:
        main(sys.argv[1:])

"""Environment S child/parent process bootstrap for a prepared REQ-08 mount."""

import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import time
import types


ROOT = Path("/guard-lifecycle")
START_INFO = "req08-start.json"
WORKER_CONFIG = "req08-worker-bootstrap.json"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def _read(path, maximum, expected=None, *, private=True):
    if any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError("SGLANG_REQ08_START_INPUT_INVALID")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum
                or private and (before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600)):
            raise ValueError("SGLANG_REQ08_START_INPUT_INVALID")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    stamp = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    if len(raw) != before.st_size or stamp(before) != stamp(after) or stamp(after) != stamp(path.lstat()):
        raise ValueError("SGLANG_REQ08_START_INPUT_CHANGED")
    if expected is not None and digest(raw) != expected:
        raise ValueError("SGLANG_REQ08_START_INPUT_CHANGED")
    return raw


def _module(name, path, expected):
    source = _read(path, 1024 * 1024, expected)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(source, module.__file__, "exec", dont_inherit=True, optimize=0), vars(module))
    return module


def _load(pin):
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("SGLANG_REQ08_START_PIN_INVALID")
    meta = json.loads(_read(ROOT / START_INFO, 65536, pin))
    if meta["schema"] != "guard-sglang-req08-start-input/1" or not re.fullmatch(r"[0-9a-f]{32}", meta["session"]):
        raise ValueError("SGLANG_REQ08_START_SCHEMA_INVALID")
    return meta


def _mount(meta):
    directory = ROOT / "data" / ("req08-startup-" + meta["session"])
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("SGLANG_REQ08_START_DIRECTORY_INVALID")
    return directory


def _prepare_cuda_tmp(cache=Path("/cache")):
    temporary = cache / "tmp"
    if os.environ.get("TMPDIR") != str(temporary):
        return
    if cache.is_symlink() or temporary.is_symlink():
        raise ValueError("SGLANG_REQ08_CUDA_TMP_INVALID")
    temporary.mkdir(mode=0o700, exist_ok=True)
    if not temporary.is_dir() or not os.access(temporary, os.W_OK | os.X_OK):
        raise ValueError("SGLANG_REQ08_CUDA_TMP_INVALID")


def _put(path, document):
    raw = canonical(document)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _install(meta, worker_pin, *, frontend):
    privacy = _module("_sglang_req08_privacy", ROOT / "guard_private_args_base.py", meta["privacy_sha256"])
    privacy.VERSION = meta["version"]
    privacy.SOURCE_SHA256 = meta["startup_sources"]

    class SourceLoader(privacy._PrivateArgsLoader):
        def exec_module(self, module):
            source = _read(self.path, 262144, meta["startup_sources"][self.name], private=False)
            exec(compile(source, str(self.path), "exec", dont_inherit=True, optimize=0), vars(module))
            protect = (privacy.protect_server_args if self.name == "sglang.srt.server_args"
                       else privacy.protect_logging_args)
            protect(module)

    privacy._PrivateArgsLoader = SourceLoader
    privacy.install_private_args()
    for filename, expected in meta["worker_assets"].items():
        path = Path(filename)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("SGLANG_REQ08_START_ASSET_UNAVAILABLE")
        _read(ROOT / path, 262144, expected)
    installer = importlib.import_module("owned_a.req08_worker_install")
    return installer.install(worker_pin, frontend=frontend, staged_session=meta["session"])


def install_child():
    pin = os.environ.get("GUARD_SGLANG_REQ08_START_PIN")
    worker_pin = os.environ.get("GUARD_SGLANG_REQ08_WORKER_PIN")
    # Preserve the vendor's own site hook. Exclude only this selected mount.
    import importlib.machinery
    search = [entry for entry in sys.path if ROOT not in (Path(entry or ".").resolve(), *Path(entry or ".").resolve().parents)]
    original = importlib.machinery.PathFinder.find_spec("sitecustomize", search)
    if original is not None and original.loader is not None:
        current = sys.modules["sitecustomize"]
        current.__file__, current.__loader__, current.__spec__ = original.origin, original.loader, original
        current.__package__, current.__cached__ = original.parent, original.cached
        original.loader.exec_module(current)
    if pin is not None or worker_pin is not None:
        if not isinstance(pin, str) or not isinstance(worker_pin, str) or not re.fullmatch(r"[0-9a-f]{64}", worker_pin):
            raise ValueError("SGLANG_REQ08_START_CHILD_UNBOUND")
        _install(_load(pin), worker_pin, frontend=False)


def launch(pin, engine_args):
    meta = _load(pin)
    directory = _mount(meta)
    _prepare_cuda_tmp()
    base = _module("_sglang_req08_prelaunch", ROOT / "guard_lifecycle_base.py", meta["context_source_sha256"])
    context = base._context()
    _put(directory / "standby.json", {
        "schema": "guard-sglang-req08-start-standby/1", "session": meta["session"], "version": meta["version"],
        "start_sha256": pin, "context": context, "monotonic_ns": time.monotonic_ns(),
    })
    final = directory / WORKER_CONFIG
    deadline = time.monotonic() + 180
    while not final.exists():
        if time.monotonic() >= deadline:
            raise ValueError("SGLANG_REQ08_START_RELEASE_TIMEOUT")
        time.sleep(0.2)
    config = _read(final, 262144)
    worker_pin = digest(config)
    attach = _install(meta, worker_pin, frontend=True)
    http = importlib.import_module("sglang.srt.entrypoints.http_server")
    receipt = attach(http.app)
    _put(directory / "installed.json", {
        "schema": "guard-sglang-req08-start-installed/1", "session": meta["session"], "version": meta["version"],
        "start_sha256": pin, "observed_monotonic_ns": time.monotonic_ns(), **receipt,
    })
    os.environ["GUARD_SGLANG_REQ08_START_PIN"] = pin
    os.environ["GUARD_SGLANG_REQ08_WORKER_PIN"] = worker_pin
    launcher = importlib.util.find_spec("sglang.launch_server")
    if launcher is None or not launcher.origin:
        raise ValueError("SGLANG_REQ08_START_LAUNCHER_UNAVAILABLE")
    _read(Path(launcher.origin), 262144, meta["startup_sources"]["sglang.launch_server"], private=False)
    sys.argv = ["sglang.launch_server", *engine_args]
    return runpy.run_module("sglang.launch_server", run_name="__main__", alter_sys=True)

"""Opt-in launch entry for the selected REQ-13 observer."""
from contextlib import suppress
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import types


ROOT = Path("/guard-lifecycle")
CONFIG = "req13-launch.json"
SCRIPT = "req13-launch.py"
MODULE = "sglang.launch_server"


def prepare_req13_launch(env, *, endpoint, output_directory, startup_output_directory):
    """Prepare assets for staging by the existing owner of the selected deployment."""
    from guard.models import canonical_json
    from guard_sglang.native_c.response_startup import prepare_native_response_startup
    from guard_sglang.native_c.sglang_serving_sources import source_profile

    assets, startup = prepare_native_response_startup(
        env, endpoint=endpoint, output_directory=output_directory,
        startup_output_directory=startup_output_directory,
    )
    sources = source_profile(env.engine.version)["sources"]
    config = {
        "schema": "guard-sglang-req13-selected-launch/1",
        "startup": startup,
        "launcher_sha256": sources["sglang/launch_server.py"]["sha256"],
    }
    raw = canonical_json(config)
    pin = _sha(raw)
    return {**assets, CONFIG: raw, SCRIPT: Path(__file__).read_bytes()}, {
        "command": ["python3", "-I", str(ROOT / SCRIPT), pin],
        "startup_request": startup, "launch_config_sha256": pin,
        "owner_must_stage_private_mounts": True,
    }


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


def launch(pin, engine_args):
    """Register before the original installed launcher starts serving."""
    config = json.loads(_read(ROOT / CONFIG, pin, private=True))
    if config.get("schema") != "guard-sglang-req13-selected-launch/1":
        raise ValueError("SGLANG_REQ13_LAUNCH_CONFIG_UNVERIFIED")
    startup = config["startup"]
    loader_path = ROOT / "response-native-loader.py"
    source = _read(loader_path, startup["assets"][loader_path.name]["sha256"], private=True)
    loader = types.ModuleType("_sglang_req13_loader")
    loader.__file__ = str(loader_path)
    exec(compile(source, loader.__file__, "exec", dont_inherit=True, optimize=0), vars(loader))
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


if __name__ == "__main__":
    launch(sys.argv[1], sys.argv[2:])

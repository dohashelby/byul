"""Bind protected response originals to the selected REQ-13 engine Pod."""
from base64 import b64decode, b64encode
from contextlib import contextmanager
from time import monotonic

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, RESPONSE_CONTENT_PROFILE

from .native_b.process_observation import _context
from .native_c.response_startup import open_native_startup_session, review_startup_original
from .req13_launch import ROOT, SCRIPT, prepare_req13_launch


_BOOT = r"""
import hashlib, json, os, stat, sys, types
from pathlib import Path
path = Path('/guard-lifecycle/req13-launch.py')
if any(parent.is_symlink() for parent in (path, *path.parents)):
    raise ValueError('SGLANG_REQ13_MAILBOX_LAUNCHER_CHANGED')
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
    first = os.fstat(source.fileno())
    if not stat.S_ISREG(first.st_mode) or first.st_uid != os.geteuid() or stat.S_IMODE(first.st_mode) != 0o600 or not 0 < first.st_size <= 262144:
        raise ValueError('SGLANG_REQ13_MAILBOX_LAUNCHER_CHANGED')
    raw = source.read(first.st_size + 1)
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    if len(raw) != first.st_size or stamp(first) != stamp(os.fstat(source.fileno())) or stamp(first) != stamp(path.stat()) or hashlib.sha256(raw).hexdigest() != sys.argv[1]:
        raise ValueError('SGLANG_REQ13_MAILBOX_LAUNCHER_CHANGED')
agent = types.ModuleType('_sglang_selected_req13_mailbox')
agent.__file__ = str(path)
exec(compile(raw, agent.__file__, 'exec', dont_inherit=True, optimize=0), vars(agent))
request = sys.stdin.buffer.read(262145)
if len(request) > 262144:
    raise ValueError('SGLANG_REQ13_MAILBOX_INPUT_BOUND')
print(json.dumps(agent.transfer(sys.argv[2], json.loads(request))))
"""


@contextmanager
def open_selected_req13_mailbox(env, target, prepared, startup, *, runner=None):
    """Use the installed pinned launcher and selected private directory pair."""
    inner = startup.get("native_bootstrap") if type(startup) is dict else None
    if (type(inner) is not dict or target.get("lab") is not True
            or target.get("environment_ref") != env.ref().model_dump(mode="json")):
        raise ValueError("SGLANG_REQ13_STARTUP_TARGET_SCOPE_UNVERIFIED")
    transport = KubernetesHTTP(target, env, duration=300, runner=runner, profile=RESPONSE_CONTENT_PROFILE)
    if (prepared.get("target_sha256") != transport.target_sha256
            or prepared.get("environment_ref") != target["environment_ref"]):
        raise ValueError("SGLANG_REQ13_STARTUP_TARGET_SCOPE_UNVERIFIED")
    assets, launch = prepare_req13_launch(env, endpoint=inner["endpoint"], output_directory=inner["output_directory"],
                                         startup_output_directory=startup["startup_output_directory"])
    # Preserve explicit approved session settings in both the staged command and originals.
    if startup != launch["startup_request"]:
        raise ValueError("SGLANG_REQ13_STARTUP_CONFIG_CHANGED")
    if target.get("engine", {}).get("command") != launch["command"]:
        raise ValueError("SGLANG_REQ13_STARTUP_LAUNCH_CHANGED")
    engine = transport.binding["engine"]
    command = [
        "--namespace=" + engine["namespace"], "exec", "-i", engine["pod"],
        "--container=" + engine["container"], "--", "python3", "-I", "-S", "-c", _BOOT,
        sha256_hex(assets[SCRIPT]), launch["launch_config_sha256"],
    ]
    context = None

    def check_binding():
        observed = transport._verify()
        containers = [item for item in observed["engine"]["spec"]["containers"] if item["name"] == engine["container"]]
        if len(containers) != 1 or containers[0].get("command") != launch["command"]:
            raise ValueError("SGLANG_REQ13_STARTUP_LAUNCH_CHANGED")
        mounts = {item["mountPath"]: item for item in containers[0].get("volumeMounts", ())}
        if (mounts.get(str(ROOT), {}).get("readOnly") is not True
                or str(ROOT / "data") not in mounts or mounts[str(ROOT / "data")].get("readOnly") is True):
            raise ValueError("SGLANG_REQ13_STARTUP_MOUNTS_UNVERIFIED")

    def exchange(op, name, limit, *, timeout, body=None):
        deadline = monotonic() + timeout
        check_binding()
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError("SGLANG_REQ13_MAILBOX_DEADLINE")
        reply = transport._call(command, payload=canonical_json({
            "op": op, "name": name, "limit": limit, "context": context,
            "raw": b64encode(body).decode() if body is not None else None,
        }), budget=remaining, cap=1024 * 1024)
        check_binding()
        if (monotonic() >= deadline or type(reply) is not dict or reply.keys() != {"schema", "context", "raw", "sha256"}
                or reply["schema"] != "guard-sglang-req13-selected-mailbox/1"
                or context is not None and reply["context"] != context):
            raise ValueError("SGLANG_REQ13_MAILBOX_REPLY_UNVERIFIED")
        raw = reply["raw"]
        if raw is None and reply["sha256"] is None:
            return None
        if type(raw) is not str or len(raw) > 4 * ((limit + 2) // 3):
            raise ValueError("SGLANG_REQ13_MAILBOX_REPLY_UNVERIFIED")
        body = b64decode(raw, validate=True)
        if not 0 < len(body) <= limit or sha256_hex(body) != reply["sha256"]:
            raise ValueError("SGLANG_REQ13_MAILBOX_REPLY_UNVERIFIED")
        if op == "startup" and (not _context(reply["context"])
                                or review_startup_original(body, request=startup)["context"] != reply["context"]):
            raise ValueError("SGLANG_REQ13_MAILBOX_CONTEXT_CHANGED")
        return body

    def read_startup(name, limit, *, timeout):
        nonlocal context
        raw = exchange("startup", name, limit, timeout=timeout)
        if raw is not None:
            context = review_startup_original(raw, request=startup)["context"]
        return raw

    def read(name, limit, *, timeout):
        return exchange("read", name, limit, timeout=timeout)

    def write(name, raw, *, timeout):
        exchange("write", name, 0, timeout=timeout, body=raw)

    with open_native_startup_session(prepared, request=startup, read_startup=read_startup, read=read, write=write) as collect:
        yield collect

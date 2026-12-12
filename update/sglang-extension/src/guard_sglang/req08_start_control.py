"""Bounded control step in the already selected Environment S engine container."""

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


ROOT = Path("/guard-lifecycle/data")
CONFIG = "req08-worker-bootstrap.json"
GATEWAY_ROOT = Path("/srv/serving/runtime/data")
GATEWAY_CONFIG = "req08-gateway-release.json"
LIMIT = 128 * 1024


def _context(pid):
    path = Path("/proc") / str(pid)
    raw = (path / "stat").read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    uid_line, = [line for line in (path / "status").read_text().splitlines() if line.startswith("Uid:")]
    return {"pid": pid, "start_ticks": int(fields[19]), "uid": int(uid_line.split()[2]),
        "boot_sha256": sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
        "pid_namespace": (path / "ns/pid").stat().st_ino, "time_namespace": (path / "ns/time").stat().st_ino,
        "time_offsets_sha256": sha256((path / "timens_offsets").read_bytes()).hexdigest()}


def _read(directory, filename):
    with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory), "rb") as stream:
        first = os.fstat(stream.fileno())
        if not stat.S_ISREG(first.st_mode) or first.st_uid != os.geteuid() or stat.S_IMODE(first.st_mode) != 0o600:
            raise ValueError
        raw = stream.read(LIMIT + 1)
        last = os.fstat(stream.fileno())
    if not 0 < len(raw) == first.st_size == last.st_size <= LIMIT or first.st_mtime_ns != last.st_mtime_ns:
        raise ValueError
    doc = json.loads(raw)
    pid = doc["context"]["pid"]
    if type(pid) is not int or pid <= 0 or doc["context"] != _context(pid):
        raise ValueError
    return raw, doc


def run(spec):
    session, operation = spec["session"], spec["operation"]
    if not re.fullmatch(r"[0-9a-f]{32}", session) or operation not in {"standby", "release", "installed"}:
        raise ValueError
    role = spec.get("role", "engine")
    if role not in {"engine", "gateway"}:
        raise ValueError
    root, config = (GATEWAY_ROOT, GATEWAY_CONFIG) if role == "gateway" else (ROOT, CONFIG)
    path = root / ("req08-startup-" + session)
    if any(item.is_symlink() for item in (path, *path.parents)):
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError
        filename = "installed.json" if operation == "installed" else "standby.json"
        raw, doc = _read(fd, filename)
        if doc["session"] != session or doc["start_sha256"] != spec["startup_sha256"]:
            raise ValueError
        if operation != "release":
            return {"original": base64.b64encode(raw).decode("ascii")}
        settings = base64.b64decode(spec["settings"], validate=True)
        selected = json.loads(settings)
        if (sha256(raw).hexdigest() != spec["standby_sha256"] or not 0 < len(settings) <= LIMIT
                or selected["session"] != session or selected["version"] != doc["version"]):
            raise ValueError
        temporary = ".sealed-release"
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                               0o600, dir_fd=fd), "wb") as stream:
            stream.write(settings)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, config, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=fd)
        return {"settings_sha256": sha256(settings).hexdigest(), "standby_sha256": sha256(raw).hexdigest()}
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        print(json.dumps(run(json.loads(sys.stdin.buffer.read(2 * LIMIT + 1)))))
    except Exception:
        sys.exit(77)

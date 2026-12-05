"""Private record exchange for an already approved REQ-08 permit."""

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import time


GATEWAY_DATA = Path("/srv/serving/runtime/data")
ENGINE_PERMITS = Path("/guard-lifecycle/owned_a_case_permits")
MAX_WIRE = 4096


def _directory(root, name, *, create=False):
    path = root / name
    if any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError("REQ08_PERMIT_DIRECTORY_INVALID")
    if create:
        path.mkdir(mode=0o700)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    meta = os.fstat(fd)
    if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
        os.close(fd)
        raise ValueError("REQ08_PERMIT_DIRECTORY_INVALID")
    return fd


def _read(fd, name):
    try:
        stream_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(stream_fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= MAX_WIRE):
            raise ValueError("REQ08_PERMIT_ORIGINAL_INVALID")
        raw = stream.read(MAX_WIRE + 1)
        after = os.fstat(stream.fileno())
    if len(raw) != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
        raise ValueError("REQ08_PERMIT_ORIGINAL_CHANGED")
    return raw


def _put(fd, name, raw):
    temporary = "." + name
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=fd)


def _names(session, case=None):
    if type(session) is not str or not re.fullmatch(r"[0-9a-f]{32}", session):
        raise ValueError("REQ08_PERMIT_SESSION_INVALID")
    if case is not None and (type(case) is not str or not re.fullmatch(r"[0-7]-(?:before|after)", case)):
        raise ValueError("REQ08_PERMIT_CASE_INVALID")
    return "req08-permits-" + session


class GatewayPermitPublisher:
    """Existing selected Gateway writes only its own signed case permit and waits for an ACK."""

    def __init__(self, session):
        self.directory = _names(session)
        fd = _directory(GATEWAY_DATA, self.directory, create=True)
        os.close(fd)
        self.session = session

    def __call__(self, case, raw):
        _names(self.session, case)
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_WIRE:
            raise ValueError("REQ08_PERMIT_BODY_INVALID")
        fd = _directory(GATEWAY_DATA, self.directory)
        try:
            _put(fd, case + ".permit", raw)
            deadline = time.monotonic() + 18
            expected = sha256(raw).hexdigest()
            while time.monotonic() < deadline:
                ack = _read(fd, case + ".ack")
                if ack is not None:
                    if ack != expected.encode("ascii"):
                        raise ValueError("REQ08_PERMIT_ACK_CHANGED")
                    return {"case_id": case, "permit_sha256": expected, "committed": True,
                            "producer_authenticated": False}
                time.sleep(0.1)
            return None
        finally:
            os.close(fd)


def command(spec):
    session, operation, case = spec["session"], spec["operation"], spec.get("case")
    gateway_dir = _names(session, case)
    if operation not in {"read", "ack", "commit", "gateway_ready", "engine_ready"}:
        raise ValueError("REQ08_PERMIT_COMMAND_INVALID")
    engine = operation in {"commit", "engine_ready"}
    fd = _directory(ENGINE_PERMITS if engine else GATEWAY_DATA, session if engine else gateway_dir)
    try:
        if operation.endswith("_ready"):
            return {"session": session, "ready": True, "uid": os.fstat(fd).st_uid}
        if case is None:
            raise ValueError("REQ08_PERMIT_CASE_INVALID")
        if operation == "read":
            raw = _read(fd, case + ".permit")
            return {"permit": base64.b64encode(raw).decode("ascii") if raw is not None else None}
        if operation == "ack":
            raw = _read(fd, case + ".permit")
            if raw is None or sha256(raw).hexdigest() != spec["permit_sha256"]:
                raise ValueError("REQ08_PERMIT_ACK_NOT_BOUND")
            _put(fd, case + ".ack", spec["permit_sha256"].encode("ascii"))
            return {"permit_sha256": spec["permit_sha256"]}
        raw = base64.b64decode(spec["permit"], validate=True)
        if not 0 < len(raw) <= MAX_WIRE or sha256(raw).hexdigest() != spec["permit_sha256"]:
            raise ValueError("REQ08_PERMIT_BODY_INVALID")
        _put(fd, case + ".json", raw)
        if _read(fd, case + ".json") != raw:
            raise ValueError("REQ08_PERMIT_TARGET_COPY_CHANGED")
        return {"permit_sha256": spec["permit_sha256"]}
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        value = command(json.loads(sys.stdin.buffer.read(8192)))
        print(json.dumps(value))
    except Exception:
        sys.exit(77)

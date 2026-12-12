"""Read-only observation reader that runs inside the engine-node agent Pod.

The control-node collector calls it through `kubectl exec`. It serves byte ranges
of a short, fixed allow-list of engine-node files and nothing else: the
management-listener records and heartbeat, the GPU status snapshot and the audit
plugin records. It accepts no path, only a group and a file name, never follows
symlinks, serves regular files only, and writes nothing. Each answer is one JSON
line on stdout; exit status 0 means ok, 1 means a refusal or an absent file.

Standard library only: the Pod image is a plain Python image and this file is
mounted read-only from the node's installed runtime directory.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import errno
import hashlib
import json
import os
import re
import stat
import sys
import time

SCHEMA = "node-agent-reader/1.0"
HEAD_BYTES = 4096
MAX_READ = 256 * 1024
MAX_ENTRIES = 64  # default number of files one listing returns
MAX_ENTRIES_CEILING = 1024
LIMIT_ENV = "BYUL_READER_LIST_LIMIT"  # set on the agent Pod to raise or lower the listing limit
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_NUMBER = re.compile(r"[0-9]{1,15}")


@dataclass(frozen=True)
class Group:
    root: str
    names: tuple[str, ...] | None  # None: any file name that matches _NAME


GROUPS = {
    "management_access": Group("/srv/serving/runtime/management-access", ("access.jsonl", "heartbeat.json")),
    "gpu_status": Group("/srv/serving/observation/gpu-status", ("gpu-state.json",)),
    "engine_audit": Group("/srv/serving/observation/engine-audit", None),
}


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _now() -> int:
    return time.time_ns()


def _allowed(group: Group, name: str) -> bool:
    if not _NAME.fullmatch(name):
        return False
    return group.names is None or name in group.names


def _open_root(path: str) -> int:
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        if error.errno == errno.ENOENT:
            raise Refused("ABSENT") from error
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused("NOT_REGULAR") from error
        raise Refused("READ_ERROR") from error


def _group(name: str, roots: dict[str, str] | None) -> tuple[Group, str]:
    group = GROUPS.get(name)
    if group is None:
        raise Refused("NOT_ALLOWED")
    return group, (roots or {}).get(name, group.root)


def read_range(
    group_name: str, name: str, offset: int, length: int, roots: dict[str, str] | None = None, prefix: int | None = None
) -> dict:
    """One byte range plus identity; `prefix` asks for the hash of that many leading bytes."""
    group, root = _group(group_name, roots)
    if not _allowed(group, name):
        raise Refused("NOT_ALLOWED")
    if not 0 < length <= MAX_READ or (prefix is not None and prefix > HEAD_BYTES):
        raise Refused("BAD_ARGUMENT")
    directory = _open_root(root)
    try:
        try:
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except OSError as error:
            if error.errno == errno.ENOENT:
                raise Refused("ABSENT") from error
            if error.errno in (errno.ELOOP, errno.ENXIO):
                raise Refused("NOT_REGULAR") from error
            raise Refused("READ_ERROR") from error
        try:
            if not stat.S_ISREG(os.fstat(handle).st_mode):
                raise Refused("NOT_REGULAR")
            try:
                head = os.pread(handle, HEAD_BYTES, 0)
                data = os.pread(handle, length, offset)
            except OSError as error:
                raise Refused("READ_ERROR") from error
            state = os.fstat(handle)
        finally:
            os.close(handle)
    finally:
        os.close(directory)
    answer = {
        "group": group_name, "name": name, "offset": offset, "length": len(data),
        "size": state.st_size, "inode": state.st_ino, "mtime_ns": state.st_mtime_ns,
        "eof": offset + len(data) >= state.st_size,
        "head_length": len(head), "head_sha256": hashlib.sha256(head).hexdigest(),
        "data_b64": base64.b64encode(data).decode("ascii"),
    }
    if prefix is not None:
        answer["prefix_length"] = min(prefix, len(head))
        answer["prefix_sha256"] = hashlib.sha256(head[:prefix]).hexdigest()
    return answer


def _limit() -> int:
    text = os.environ.get(LIMIT_ENV)
    if text is None:
        return MAX_ENTRIES
    if not _NUMBER.fullmatch(text) or not 0 < int(text) <= MAX_ENTRIES_CEILING:
        raise Refused("BAD_CONFIG")
    return int(text)


def list_entries(group_name: str, roots: dict[str, str] | None = None) -> dict:
    """The allowed regular files, newest first. Past the limit the oldest are left out and `truncated` says so."""
    group, root = _group(group_name, roots)
    limit = _limit()
    directory = _open_root(root)
    entries = []
    try:
        try:
            names = sorted(os.listdir(directory))
        except OSError as error:
            raise Refused("READ_ERROR") from error
        for name in names:
            if not _allowed(group, name):
                continue
            try:
                state = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(state.st_mode):
                entries.append({"name": name, "size": state.st_size, "inode": state.st_ino, "mtime_ns": state.st_mtime_ns})
    finally:
        os.close(directory)
    entries.sort(key=lambda entry: (-entry["mtime_ns"], entry["name"]))
    return {"group": group_name, "entries": entries[:limit], "truncated": len(entries) > limit, "total": len(entries), "limit": limit}


def _number(text: str) -> int:
    if not _NUMBER.fullmatch(text):
        raise Refused("BAD_ARGUMENT")
    return int(text)


def _dispatch(argv: list[str], roots: dict[str, str] | None) -> dict:
    command = argv[0] if argv else ""
    if command == "read" and len(argv) in (5, 6):
        prefix = _number(argv[5]) if len(argv) == 6 else None
        return read_range(argv[1], argv[2], _number(argv[3]), _number(argv[4]), roots, prefix)
    if command == "list" and len(argv) == 2:
        return list_entries(argv[1], roots)
    if command == "check" and len(argv) == 1:
        return {}
    raise Refused("BAD_ARGUMENT")


def main(argv: list[str] | None = None, roots: dict[str, str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        body = _dispatch(arguments, roots)
        answer = {"schema": SCHEMA, "ok": True, **body, "node_time_ns": _now()}
        code = 0
    except Refused as refusal:
        answer = {"schema": SCHEMA, "ok": False, "code": refusal.code, "node_time_ns": _now()}
        code = 1
    print(json.dumps(answer, separators=(",", ":"), sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

"""Bounded reads from regular files without following the final path component."""
import os
import stat


def read_checked_file(path, *, max_bytes, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        forbidden = 0o077 if private else 0o022
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & forbidden:
            raise PermissionError("unsafe file type or permissions")
        if private and os.geteuid() != 0 and info.st_uid != os.geteuid():
            raise PermissionError("private file owner differs from reader")
        if info.st_size > max_bytes:
            raise ValueError("file exceeds read limit")
        data = source.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("file exceeds read limit")
        return data

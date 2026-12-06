"""Bounded reads from regular files without following the final path component."""
import os
import stat
from pathlib import Path


def read_checked_file(path, *, max_bytes, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    return _read_descriptor(fd, max_bytes=max_bytes, private=private)


def read_backend_credential(path, *, max_bytes):
    """Accept a private file or the kernel-visible Kubernetes AtomicWriter layout."""
    path = Path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open(path.parent, flags | os.O_DIRECTORY)
    try:
        try:
            fd = os.open(path.name, flags, dir_fd=directory)
        except OSError as error:
            import errno
            if error.errno != errno.ELOOP:
                raise
            fd = _open_projected(directory, path.name, flags)
        return _read_descriptor(fd, max_bytes=max_bytes, private=True, backend=True)
    finally:
        os.close(directory)


def _open_projected(directory, name, flags):
    if os.readlink(name, dir_fd=directory) != "..data/" + name:
        raise PermissionError("credential symlink does not use the Secret projection")
    generation = os.readlink("..data", dir_fd=directory)
    if not generation.startswith("..") or generation in {"..", "..data"} or "/" in generation:
        raise PermissionError("credential generation is outside the Secret directory")
    generation_fd = os.open(generation, flags | os.O_DIRECTORY, dir_fd=directory)
    try:
        return os.open(name, flags, dir_fd=generation_fd)
    finally:
        os.close(generation_fd)


def _read_descriptor(fd, *, max_bytes, private, backend=False):
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        forbidden = 0o037 if backend else 0o077 if private else 0o022
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & forbidden:
            raise PermissionError("unsafe file type or permissions")
        owners = {0, os.geteuid()} if backend else {os.geteuid()}
        if private and os.geteuid() != 0 and info.st_uid not in owners:
            raise PermissionError("private file owner differs from reader")
        if info.st_size > max_bytes:
            raise ValueError("file exceeds read limit")
        data = source.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("file exceeds read limit")
        return data

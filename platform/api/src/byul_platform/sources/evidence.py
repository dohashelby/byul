"""evidence-index 파일 읽기. 목록은 메타데이터만 읽고 선택한 원본만 대조한다."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Literal


@dataclass
class IndexFile:
    path: str
    document: Any  # 검증 전 evidence-index 후보
    snapshot: str | None = None

    def reference(self, position: int) -> str | None:
        return f"{self.snapshot}:{position}" if self.snapshot else None


class EvidenceSource:
    MAX_INDEX_BYTES = 32 * 1024 * 1024
    # Bound a single synchronous comparison, as for UPDATE artifacts.
    MAX_VERIFY_BYTES = 64 * 1024 * 1024

    def __init__(self, paths: list[Path], mode: str) -> None:
        self.paths = list(dict.fromkeys(paths))
        self.mode = mode
        self.detail = ", ".join(str(p) for p in paths) or None

    def indexes(self) -> Iterator[IndexFile]:
        # Keep only the current parsed index in memory, and bound each read.
        for path in self.paths:
            try:
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                        raise OSError("INDEX_NOT_REGULAR")
                    raw = stream.read(self.MAX_INDEX_BYTES + 1)
                if len(raw) > self.MAX_INDEX_BYTES:
                    yield IndexFile(str(path), {"_error": "INDEX_SIZE_LIMIT"})
                else:
                    snapshot = None
                    if self.mode == "file":
                        digest = hashlib.sha256(os.fsencode(path) + b"\0")
                        digest.update(raw)
                        snapshot = digest.hexdigest()
                    yield IndexFile(str(path), json.loads(raw), snapshot)
            except (OSError, UnicodeDecodeError, ValueError, RecursionError) as error:
                yield IndexFile(str(path), {"_error": type(error).__name__})

    def path_error(self, index_path: str, relative: str) -> str | None:
        """Paths are relative to index.parent/files, never index.parent itself.

        This checks containment/type only; listing never hashes/reads payloads.
        Contract examples intentionally have no accompanying payload files.
        """
        parts = relative.split("/")
        if not relative or relative.startswith("/") or any(p in ("", ".", "..") for p in parts) or "\\" in relative:
            return "EVIDENCE_UNSAFE_PATH"
        root = Path(index_path).absolute().parent / "files"
        target = root.joinpath(*parts)
        try:
            if not target.resolve().is_relative_to(root.resolve()):
                return "EVIDENCE_PATH_ESCAPE"
            # Reject links even if their target remains inside files/.
            for candidate in (root, *(root.joinpath(*parts[:i]) for i in range(1, len(parts) + 1))):
                if candidate.is_symlink():
                    return "EVIDENCE_SYMLINK"
            if self.mode != "example" and not stat.S_ISREG(target.stat().st_mode):
                return "EVIDENCE_NOT_REGULAR"
        except (OSError, RuntimeError):
            return "EVIDENCE_UNAVAILABLE"
        return None

    @staticmethod
    @contextmanager
    def _open_payload(index_path: str, relative: str) -> Iterator[BinaryIO]:
        # Pin every parent directory. A path check followed by open(path) would
        # let a concurrent directory swap redirect the read.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        parts = relative.split("/")
        if any(part in ("", ".", "..") for part in parts) or "\\" in relative:
            raise ValueError("unsafe evidence path")
        with ExitStack() as stack:
            directory = os.open(Path(index_path).absolute().parent / "files", flags | os.O_DIRECTORY)
            stack.callback(os.close, directory)
            for part in parts[:-1]:
                directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
                stack.callback(os.close, directory)
            fd = os.open(parts[-1], flags, dir_fd=directory)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("expected single regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                yield handle

    def verify_payload(self, index_path: str, item: dict[str, Any]) -> Literal[
        "match", "mismatch", "unavailable", "too_large"
    ]:
        size = item["bytes"]
        if type(size) is not int or size < 0:
            return "unavailable"
        if size > self.MAX_VERIFY_BYTES:
            return "too_large"
        try:
            with self._open_payload(index_path, item["path"]) as stream:
                before = os.fstat(stream.fileno())
                if before.st_size != size:
                    return "mismatch"
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = stream.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        return "mismatch"
                    digest.update(chunk)
                    remaining -= len(chunk)
                if stream.read(1) or digest.hexdigest() != item["sha256"]:
                    return "mismatch"
                with self._open_payload(index_path, item["path"]) as current:
                    after = os.fstat(current.fileno())
                    if (not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns
                            or before.st_mtime_ns != after.st_mtime_ns or after.st_size != size):
                        return "unavailable"
            return "match"
        except (OSError, ValueError):
            return "unavailable"

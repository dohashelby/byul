"""Approved model/tokenizer asset manifest and on-disk integrity comparison.

This is a hash comparison of files on disk. It does not block writes and does
not prove which bytes the engine actually loaded into memory.
"""

from __future__ import annotations

from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
from typing import Any

from serving_runtime.common.file_info import FileInfo, inspect_open_file
from serving_runtime.policy.policy import DuplicateKeyError, object_without_duplicates, reject_json_constant

SCHEMA_VERSION = "runtime-asset-manifest/1.0"
REPORT_SCHEMA = "runtime-asset-report/1.0"
MAX_REPORT_BYTES = 4 * 1024 * 1024
_REPORT_FUTURE_S = 60.0
_COUNT_STATES = ("match", "changed", "missing", "unreadable", "symlink")
_SHA256_CHARS = frozenset("0123456789abcdef")
_MAX_WALK_ERRORS = 50


class _SymlinkFound(ValueError):
    """A manifest entry or one of its root-relative parents is a symlink."""


from serving_runtime.common.clock import utc_now as _utc_now


def _safe_relative(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise ValueError("file path must be a non-empty POSIX relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError(f"file path must stay inside root: {value}")
    return str(path)


def _root_lstat(root: Path, *, allow_missing: bool = False) -> os.stat_result | None:
    try:
        info = root.lstat()
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"root must not be a symbolic link: {root}")
    return info


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load and strictly validate an approved asset manifest."""

    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise ValueError(f"asset manifest could not be read: {error}") from error
    return parse_manifest(raw)


def parse_manifest(raw: bytes) -> dict[str, Any]:
    """Strictly validate approved manifest bytes; `load_manifest` applies this to a file."""

    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except (UnicodeDecodeError, DuplicateKeyError, json.JSONDecodeError, ValueError, RecursionError) as error:
        raise ValueError(f"asset manifest is not valid strict JSON: {error}") from error
    if not isinstance(document, dict) or set(document) != {"schema_version", "root", "files"}:
        raise ValueError("asset manifest must contain only schema_version, root, files")
    if document["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported asset manifest schema_version")
    root = document["root"]
    if not isinstance(root, str) or "\x00" in root or not Path(root).is_absolute():
        raise ValueError("root must be an absolute path")
    try:
        _root_lstat(Path(root), allow_missing=True)
    except OSError as error:
        raise ValueError(f"root could not be inspected: {type(error).__name__}") from error
    files = document["files"]
    if not isinstance(files, list) or not files:
        raise ValueError("files must be a non-empty list")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(files):
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size"}:
            raise ValueError(f"files[{index}] must contain only path, sha256, size")
        relative = _safe_relative(item["path"])
        if relative in seen:
            raise ValueError(f"duplicate file path: {relative}")
        seen.add(relative)
        digest = item["sha256"]
        if not isinstance(digest, str) or len(digest) != 64 or not set(digest) <= _SHA256_CHARS:
            raise ValueError(f"files[{index}].sha256 must be a lowercase SHA-256 hex digest")
        size = item["size"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"files[{index}].size must be a non-negative integer")
        normalized.append({"path": relative, "sha256": digest, "size": size})
    return {
        "schema_version": SCHEMA_VERSION,
        "root": root,
        "files": normalized,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _walk(
    root: Path,
) -> tuple[list[str], list[str], list[dict[str, str]], int]:
    """Return files, links, and bounded traversal errors without following links."""

    regular: list[str] = []
    links: list[str] = []
    walk_errors: list[dict[str, str]] = []
    walk_error_count = 0

    def record_error(error: OSError, relative: str | None = None) -> None:
        nonlocal walk_error_count
        walk_error_count += 1
        if len(walk_errors) >= _MAX_WALK_ERRORS:
            return
        if relative is None:
            filename = error.filename
            if isinstance(filename, (str, bytes)):
                try:
                    relative_path = Path(filename).relative_to(root).as_posix()
                except (TypeError, ValueError):
                    relative_path = "."
            else:
                relative_path = "."
        else:
            relative_path = relative
        walk_errors.append({"path": relative_path or ".", "error": type(error).__name__})

    _root_lstat(root)
    for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=record_error):
        base = Path(directory)
        dirnames.sort()
        filenames.sort()
        for name in list(dirnames):
            path = base / name
            relative = path.relative_to(root).as_posix()
            try:
                mode = path.lstat().st_mode
            except OSError as error:
                record_error(error, relative)
                dirnames.remove(name)
                continue
            if stat.S_ISLNK(mode):
                links.append(relative)
                dirnames.remove(name)
        for name in filenames:
            path = base / name
            relative = path.relative_to(root).as_posix()
            try:
                mode = path.lstat().st_mode
            except OSError as error:
                record_error(error, relative)
                continue
            if stat.S_ISLNK(mode):
                links.append(relative)
            elif stat.S_ISREG(mode):
                regular.append(relative)
            else:
                record_error(OSError("unsupported asset file type"), relative)
    return sorted(regular), sorted(links), walk_errors, walk_error_count


def _open_root(root: Path) -> int:
    info = _root_lstat(root)
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(str(root))
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(info, os.fstat(descriptor)):
            raise OSError("asset root changed before opening")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _file_version(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _inspect_relative(root_descriptor: int, relative: str) -> FileInfo:
    """Hash a file via root-relative directory descriptors without following links."""

    relative = _safe_relative(relative)
    parts = relative.split("/")
    directory_descriptor = os.dup(root_descriptor)
    try:
        for part in parts[:-1]:
            info = os.stat(part, dir_fd=directory_descriptor, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise _SymlinkFound(relative)
            if not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError(relative)
            try:
                next_descriptor = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=directory_descriptor,
                )
            except OSError as error:
                if error.errno == errno.ELOOP:
                    raise _SymlinkFound(relative) from error
                raise
            os.close(directory_descriptor)
            directory_descriptor = next_descriptor

        info = os.stat(parts[-1], dir_fd=directory_descriptor, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            raise _SymlinkFound(relative)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("asset must be a regular file")
        try:
            descriptor = os.open(
                parts[-1],
                os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                dir_fd=directory_descriptor,
            )
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise _SymlinkFound(relative) from error
            raise
        try:
            version = _file_version(info)
            if version != _file_version(os.fstat(descriptor)):
                raise OSError("asset changed before opening")
            observed = inspect_open_file(descriptor)
            current = os.stat(relative, dir_fd=root_descriptor, follow_symlinks=False)
            if version != _file_version(current):
                raise OSError("asset path changed during inspection")
            return observed
        finally:
            os.close(descriptor)
    finally:
        os.close(directory_descriptor)


def snapshot(root: str | Path) -> dict[str, Any]:
    """Observe current files under root. The result is an observation, not an approval."""

    root_path = Path(os.path.abspath(os.fspath(root)))
    try:
        root_info = _root_lstat(root_path)
    except OSError as error:
        raise ValueError(f"root could not be inspected: {type(error).__name__}") from error
    if root_info is None or not stat.S_ISDIR(root_info.st_mode):
        raise ValueError(f"root is not a directory: {root_path}")
    regular, _, walk_errors, walk_error_count = _walk(root_path)
    if walk_error_count:
        first = walk_errors[0]
        raise ValueError(
            f"root traversal was incomplete: {walk_error_count} error(s), first={first['path']}:{first['error']}"
        )
    files = []
    root_descriptor = _open_root(root_path)
    try:
        if not os.path.samestat(root_info, os.fstat(root_descriptor)):
            raise ValueError("asset root changed during snapshot")
        for relative in regular:
            info = _inspect_relative(root_descriptor, relative)
            files.append({"path": relative, "sha256": info.sha256, "size": info.size_bytes})
        if not os.path.samestat(root_info, _root_lstat(root_path)):
            raise ValueError("asset root changed during snapshot")
    finally:
        os.close(root_descriptor)
    if not files:
        raise ValueError("no regular files found under root")
    return {"schema_version": SCHEMA_VERSION, "root": str(root_path), "files": files}


def check(manifest: dict[str, Any]) -> dict[str, Any]:
    """Compare approved entries with files on disk."""

    started = time.monotonic()
    root = Path(manifest["root"])
    root_info = _root_lstat(root, allow_missing=True)
    items: list[dict[str, Any]] = []
    counts = {"match": 0, "changed": 0, "missing": 0, "unreadable": 0, "symlink": 0}
    root_descriptor: int | None = None
    if root_info is not None and stat.S_ISDIR(root_info.st_mode):
        try:
            root_descriptor = _open_root(root)
            if not os.path.samestat(root_info, os.fstat(root_descriptor)):
                os.close(root_descriptor)
                root_descriptor = None
        except OSError:
            root_descriptor = None
    for entry in manifest["files"]:
        item: dict[str, Any] = {"path": entry["path"], "expected_sha256": entry["sha256"]}
        if root_info is None:
            item["state"] = "missing"
        elif root_descriptor is None:
            item["state"] = "unreadable"
            item["error"] = "NotADirectoryError" if not stat.S_ISDIR(root_info.st_mode) else "OSError"
        else:
            try:
                info = _inspect_relative(root_descriptor, entry["path"])
            except _SymlinkFound:
                item["state"] = "symlink"
            except FileNotFoundError:
                item["state"] = "missing"
            except (OSError, ValueError) as error:
                item["state"] = "unreadable"
                item["error"] = type(error).__name__
            else:
                item["actual_sha256"] = info.sha256
                item["actual_size"] = info.size_bytes
                same = info.sha256 == entry["sha256"] and info.size_bytes == entry["size"]
                item["state"] = "match" if same else "changed"
        counts[item["state"]] += 1
        items.append(item)
    if root_descriptor is not None:
        os.close(root_descriptor)
    expected = {entry["path"] for entry in manifest["files"]}
    if root_info is not None and stat.S_ISDIR(root_info.st_mode):
        try:
            regular, links, walk_errors, walk_error_count = _walk(root)
            if not os.path.samestat(root_info, _root_lstat(root)):
                raise OSError("asset root changed during checking")
        except (OSError, ValueError) as error:
            regular, links = [], []
            walk_errors, walk_error_count = [{"path": ".", "error": type(error).__name__}], 1
        extra = [path for path in regular if path not in expected]
        extra_links = [path for path in links if path not in expected]
        extra_file_count: int | None = len(extra)
        extra_symlink_count: int | None = len(extra_links)
    else:
        extra, extra_links, walk_errors = [], [], []
        extra_file_count = extra_symlink_count = walk_error_count = None
    return {
        "checked_at": _utc_now(),
        "duration_s": time.monotonic() - started,
        "root": str(root),
        "manifest_sha256": manifest.get("manifest_sha256"),
        "total": len(items),
        "counts": counts,
        "extra_files": extra[:50],
        "extra_file_count": extra_file_count,
        "extra_symlinks": extra_links[:50],
        "extra_symlink_count": extra_symlink_count,
        "walk_errors": walk_errors,
        "walk_error_count": walk_error_count,
        "intact": (counts["match"] == len(items) and not extra and not extra_links and not walk_errors),
        "items": items,
        "limit": "디스크 파일 해시 비교이며 쓰기 차단이나 엔진 메모리 로딩 증명이 아님",
    }


def _report_error(code: str, detail: str) -> ValueError:
    return ValueError(f"{code}: {detail}")


def read_node_report(
    path: str | Path, manifest: dict[str, Any], *, max_age_s: float, now: datetime | None = None
) -> dict[str, Any]:
    """Read an asset check that an engine node produced and the relay wrote here.

    The Gateway keeps the approved manifest, so it can tell a report for another
    manifest from the right one. The file is an untrusted observation: it must be
    a small owned regular file, fresh by this node's clock, and it may not say
    "intact" against its own counts. Per-file coverage and counts must match the approved manifest even when a report says "not intact".
    """

    now = now or datetime.now(timezone.utc)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError as error:
        raise _report_error("ASSET_REPORT_MISSING", "no node report has been received") from error
    except OSError as error:
        raise _report_error("ASSET_REPORT_UNSAFE", f"node report cannot be opened ({type(error).__name__})") from error
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022
            or info.st_size > MAX_REPORT_BYTES
        ):
            raise _report_error("ASSET_REPORT_UNSAFE", "node report must be a small owned regular file")
        raw = source.read(MAX_REPORT_BYTES + 1)
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=object_without_duplicates, parse_constant=reject_json_constant)
    except (UnicodeDecodeError, DuplicateKeyError, json.JSONDecodeError, ValueError, RecursionError) as error:
        raise _report_error("ASSET_REPORT_INVALID", "node report is not strict JSON") from error
    report = _valid_report(document)
    if report["manifest_sha256"] != manifest.get("manifest_sha256") or report["root"] != manifest["root"]:
        raise _report_error("ASSET_REPORT_MANIFEST_MISMATCH", "node report is for a different approved manifest")
    received = _report_time(document["received_at"])
    age_s = (now - received).total_seconds()
    if age_s < -_REPORT_FUTURE_S:
        raise _report_error("ASSET_REPORT_INVALID", "node report is dated in the future")
    if age_s > max_age_s:
        raise _report_error("ASSET_REPORT_STALE", f"node report is {age_s:.0f}s old")
    _require_consistent(report)
    _require_manifest_items(report, manifest)
    return {
        **report,
        "source": "node_report", "node": document["node"], "transport": document["transport"],
        "trust": document["trust"], "received_at": document["received_at"],
    }


def _report_time(value: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as error:
        raise _report_error("ASSET_REPORT_INVALID", "received_at is not a timestamp") from error
    if parsed.tzinfo is None:
        raise _report_error("ASSET_REPORT_INVALID", "received_at has no timezone")
    return parsed.astimezone(timezone.utc)


def _valid_report(document: Any) -> dict[str, Any]:
    if (
        not isinstance(document, dict)
        or document.get("schema") != REPORT_SCHEMA
        or document.get("trust") != "untrusted_observation"
        or not all(isinstance(document.get(key), str) and document[key] for key in ("node", "transport", "received_at"))
        or not isinstance(document.get("report"), dict)
    ):
        raise _report_error("ASSET_REPORT_INVALID", "node report envelope is not valid")
    _report_time(document["received_at"])
    report = document["report"]
    counts = report.get("counts")
    if (
        type(report.get("intact")) is not bool
        or not isinstance(report.get("items"), list)
        or not isinstance(report.get("manifest_sha256"), str)
        or not isinstance(report.get("root"), str)
        or not isinstance(counts, dict)
        or any(type(counts.get(state)) is not int or counts[state] < 0 for state in _COUNT_STATES)
        or type(report.get("total")) is not int
    ):
        raise _report_error("ASSET_REPORT_INVALID", "node report body is not a check result")
    return report


def _require_consistent(report: dict[str, Any]) -> None:
    if not report["intact"]:
        return
    counts = report["counts"]
    clean = (
        counts["match"] == report["total"] == len(report["items"])
        and all(counts[state] == 0 for state in _COUNT_STATES if state != "match")
        and report.get("extra_file_count") == 0
        and report.get("extra_symlink_count") == 0
        and report.get("walk_error_count") == 0
        and not report.get("extra_files")
        and not report.get("extra_symlinks")
        and not report.get("walk_errors")
    )
    if not clean:
        raise _report_error("ASSET_REPORT_INCONSISTENT", "node report says intact but its counts disagree")


def _require_manifest_items(report: dict[str, Any], manifest: dict[str, Any]) -> None:
    """A manifest identifier alone does not prove coverage of approved files."""
    expected = {entry["path"]: entry for entry in manifest["files"]}
    seen = set()
    actual_counts = {name: 0 for name in _COUNT_STATES}
    for item in report["items"]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise _report_error("ASSET_REPORT_INCONSISTENT", "asset item is malformed")
        path, state = item["path"], item.get("state")
        if path not in expected or path in seen or not isinstance(state, str) or state not in actual_counts:
            raise _report_error("ASSET_REPORT_INCONSISTENT", "asset item coverage differs from approval")
        approved = expected[path]
        if item.get("expected_sha256") != approved["sha256"]:
            raise _report_error("ASSET_REPORT_INCONSISTENT", "asset expected digest differs from approval")
        if state == "match" and (item.get("actual_sha256") != approved["sha256"] or type(item.get("actual_size")) is not int or item.get("actual_size") != approved["size"]):
            raise _report_error("ASSET_REPORT_INCONSISTENT", "matching asset has conflicting bytes")
        seen.add(path)
        actual_counts[state] += 1
    if seen != set(expected) or report["total"] != len(expected) or report["counts"] != actual_counts:
        raise _report_error("ASSET_REPORT_INCONSISTENT", "asset items and counts are incomplete")

"""Back up, verify, and stage the restoration of Gateway journals."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat


SCHEMA = "byul-gateway-journal-backup/1"
MANIFEST = "journal-manifest.json"
JOURNALS = (
    "gateway_records.jsonl",
    "gateway_route_rejections.jsonl",
    "engine_receipts.jsonl",
    "observations.jsonl",
    "target_snapshots.jsonl",
    "policy_history.jsonl",
    "revalidation_requests.jsonl",
    "retention_log.jsonl",
)


@contextmanager
def directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def regular_file(directory_fd, name):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("저널과 목록은 링크가 없는 일반 파일이어야 합니다.")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            yield source, info
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        after = os.fstat(descriptor)
        if identity(info) != identity(after) or identity(info) != identity(current):
            raise ValueError("읽는 동안 원본이 변경됐습니다. Gateway가 중지됐는지 확인하세요.")
    finally:
        os.close(descriptor)


@contextmanager
def new_private_directory(path):
    parent = path.parent.resolve(strict=True)
    info = parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("출력은 실행 계정이 관리하는 쓰기 제한 폴더 아래에 지정하세요.")
    destination = parent / path.name
    destination.mkdir(mode=0o700)
    try:
        yield destination
        for path_to_sync in (destination, parent):
            with directory(path_to_sync) as handle:
                os.fsync(handle)
    except BaseException:
        shutil.rmtree(destination)
        raise


@contextmanager
def new_private_file(path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        yield stream
        stream.flush()
        os.fsync(stream.fileno())


def journal_digest(source, info, target=None):
    digest = hashlib.sha256()
    remaining = info.st_size
    while remaining:
        chunk = source.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise ValueError("저널 크기가 읽는 동안 줄었습니다.")
        digest.update(chunk)
        if target is not None:
            target.write(chunk)
        remaining -= len(chunk)
    return {"bytes": info.st_size, "sha256": digest.hexdigest()}


def copy_journal(directory_fd, name, destination):
    with regular_file(directory_fd, name) as (source, info), new_private_file(destination / name) as target:
        return journal_digest(source, info, target)


def journal_inventory(descriptor):
    return {
        name: identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False))
        for name in sorted(set(os.listdir(descriptor)).intersection(JOURNALS))
    }


def backup(data_dir, backup_dir):
    with directory(data_dir) as source, new_private_directory(backup_dir) as destination:
        before = journal_inventory(source)
        if not before:
            raise ValueError("백업할 Gateway 저널이 없습니다.")
        files = {name: copy_journal(source, name, destination) for name in before}
        if journal_inventory(source) != before:
            raise ValueError("백업 중 저널이 변경되었습니다.")
        manifest = {"schema": SCHEMA, "files": files}
        with new_private_file(destination / MANIFEST) as output:
            output.write((json.dumps(manifest, indent=2) + "\n").encode())
    return len(files)


def require_private(info, owner_uid, mode):
    if info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != mode:
        raise ValueError("백업의 소유자 또는 권한이 보호 설정과 일치하지 않습니다.")


def read_manifest(source, *, owner_uid=None):
    with regular_file(source, MANIFEST) as (stream, info):
        if owner_uid is not None:
            require_private(info, owner_uid, 0o600)
        if info.st_size > 8192:
            raise ValueError("백업 목록이 너무 큽니다.")
        manifest = json.loads(stream.read(8193))
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "files"} or manifest["schema"] != SCHEMA:
        raise ValueError("백업 목록 형식이 올바르지 않습니다.")
    files = manifest["files"]
    if not isinstance(files, dict) or not files or not set(files) <= set(JOURNALS):
        raise ValueError("백업 목록의 저널 이름을 확인하세요.")
    if set(os.listdir(source)) != {*files, MANIFEST}:
        raise ValueError("목록과 실제 백업 파일이 일치하지 않습니다.")
    for info in files.values():
        if (
            not isinstance(info, dict)
            or set(info) != {"bytes", "sha256"}
            or type(info["bytes"]) is not int
            or info["bytes"] < 0
            or not isinstance(info["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", info["sha256"]) is None
        ):
            raise ValueError("백업 목록의 크기 또는 해시 형식이 올바르지 않습니다.")
    return files


def verify(backup_dir, owner_uid):
    with directory(backup_dir) as source:
        before = os.fstat(source)
        require_private(before, owner_uid, 0o700)
        manifest_before = identity(os.stat(MANIFEST, dir_fd=source, follow_symlinks=False))
        journals_before = journal_inventory(source)
        files = read_manifest(source, owner_uid=owner_uid)
        for name, expected in files.items():
            with regular_file(source, name) as (stream, info):
                require_private(info, owner_uid, 0o600)
                if info.st_size != expected["bytes"] or journal_digest(stream, info) != expected:
                    raise ValueError("저널 해시 또는 크기가 백업 목록과 일치하지 않습니다.")
        if (identity(os.fstat(source)) != identity(before)
                or identity(os.stat(MANIFEST, dir_fd=source, follow_symlinks=False)) != manifest_before
                or journal_inventory(source) != journals_before):
            raise ValueError("검증 중 백업 파일이 변경되었습니다.")
    return len(files)


def restore(backup_dir, staging_dir):
    with directory(backup_dir) as source:
        files = read_manifest(source)
        with new_private_directory(staging_dir) as destination:
            for name, expected in files.items():
                if copy_journal(source, name, destination) != expected:
                    raise ValueError("저널 해시 또는 크기가 일치하지 않아 스테이징을 중단했습니다.")
    return len(files)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("backup", "verify", "restore"))
    parser.add_argument("--source", type=Path, required=True, help="정지한 Gateway 자료 또는 백업 폴더")
    parser.add_argument("--destination", type=Path, help="새 백업 또는 스테이징 폴더")
    parser.add_argument("--owner-uid", type=int, help="verify가 확인할 백업 소유자 UID (기본값: 실행 UID)")
    args = parser.parse_args(argv)
    verifying = args.operation == "verify"
    if verifying and args.destination is not None:
        parser.error("verify에는 --destination을 쓸 수 없습니다.")
    if not verifying and (args.destination is None or args.owner_uid is not None):
        parser.error("backup/restore에는 --destination이 필요하며 --owner-uid는 verify에서만 사용합니다.")
    if args.owner_uid is not None and args.owner_uid < 0:
        parser.error("--owner-uid는 0 이상이어야 합니다.")
    try:
        source = args.source.absolute()
        if source.is_symlink():
            raise ValueError("입력과 출력에 심볼릭 링크를 사용할 수 없습니다.")
        if verifying:
            owner_uid = os.geteuid() if args.owner_uid is None else args.owner_uid
            count = verify(source.parent.resolve(strict=True) / source.name, owner_uid)
        else:
            source = source.resolve(strict=True)
            destination = args.destination.absolute()
            if destination.is_symlink():
                raise ValueError("입력과 출력에 심볼릭 링크를 사용할 수 없습니다.")
            parent = destination.parent.resolve(strict=True)
            if parent.is_relative_to(source):
                raise ValueError("출력 폴더는 원본 폴더 외부에 있어야 합니다.")
            operation = backup if args.operation == "backup" else restore
            count = operation(source, parent / destination.name)
    except (OSError, ValueError, RecursionError):
        print("저널 작업 실패. 원본 정지 상태, 경로·권한, 백업 목록과 해시를 확인하세요.")
        return 1
    label = {"backup": "백업", "verify": "백업 검증", "restore": "복구 스테이징"}[args.operation]
    print(f"Gateway 저널 {count}개 {label} 완료")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

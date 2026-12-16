"""Owner-controlled product release, journal and projected credential maintenance."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from uuid import uuid4

from fastapi import HTTPException

IDENTIFIER = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
SHA = r"[a-f0-9]{64}"


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def check(condition):
    if not condition:
        raise ValueError


def unique(items):
    result = dict(items)
    check(len(result) == len(items))
    return result


def directory(path, *, private=True):
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
          and not info.st_mode & (0o077 if private else 0o022))
    return path


def private(path, limit=1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= limit)
        raw = stream.read(limit + 1)
        check(len(raw) <= limit)
        return raw


def atomic(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def release_digest(root: Path) -> str:
    """Hash a complete, link-free product tree without importing candidate code."""
    hasher = hashlib.sha256()
    seen = set()

    def walk(folder):
        directory(folder, private=False)
        for entry in sorted(folder.iterdir()):
            if stat.S_ISDIR(entry.lstat().st_mode):
                walk(entry)
                continue
            fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                      and not info.st_mode & 0o6022)
                content = hashlib.file_digest(stream, "sha256").hexdigest()
                after = entry.lstat()
                check((info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size)
                      == (after.st_dev, after.st_ino, after.st_ctime_ns, after.st_size))
            name = entry.relative_to(root).as_posix()
            seen.add(name)
            hasher.update(encode([name, stat.S_IMODE(info.st_mode), content]) + b"\n")

    walk(root)
    check({"runtime/src/serving_runtime/__main__.py", "runtime/src/serving_runtime/__init__.py"} <= seen)
    return hasher.hexdigest()


def inventory(root):
    if not (root / "releases.json").exists():
        return {}, None, None
    pins = json.loads(private(root / "releases.json"), object_pairs_hook=unique)
    check(isinstance(pins, dict) and pins and all(re.fullmatch(IDENTIFIER, key) and re.fullmatch(SHA, value)
                                                  for key, value in pins.items()))
    releases = directory(root / "releases", private=False)
    link = os.readlink(root / "current")
    current = Path(link).name
    check(current in pins and link == "releases/" + current)
    check(release_digest(releases / current) == pins[current])
    previous = None
    history = root / "last-switch.json"
    if history.exists():
        record = json.loads(private(history), object_pairs_hook=unique)
        if record["active"] == current and record["active_digest"] == pins[current]:
            old = record["previous"]
            if old in pins and pins[old] == record["previous_digest"]:
                previous = old
    return pins, current, previous


def switch(root, pins, current, target):
    if not target or target == current or target not in pins:
        raise HTTPException(409, "등록한 다른 제품 판본을 선택하세요.")
    check(release_digest(root / "releases" / target) == pins[target])
    check(inventory(root)[:2] == (pins, current))
    history = root / "last-switch.json"
    old = private(history) if history.exists() else None
    staged = root / (".switch-" + uuid4().hex)
    staged.symlink_to("releases/" + target)
    try:
        atomic(history, encode(dict(previous=current, active=target, active_digest=pins[target],
                                    previous_digest=pins[current])))
        try:
            os.replace(staged, root / "current")
        except OSError:
            if old is None:
                history.unlink(missing_ok=True)
            else:
                atomic(history, old)
            raise
    finally:
        staged.unlink(missing_ok=True)


def decode(part):
    decoded = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    check(base64.urlsafe_b64encode(decoded).decode().rstrip("=") == part)
    return decoded


def claims(token, public_key):
    parts = token.split(".")
    check(len(parts) == 3 and all(re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in parts))
    header = json.loads(decode(parts[0]), object_pairs_hook=unique)
    check(header["alg"] == "RS256" and set(header) <= {"alg", "kid", "typ"})
    with tempfile.TemporaryDirectory() as staging:
        key = Path(staging) / "issuer.pub"
        signature = Path(staging) / "signature"
        atomic(key, public_key)
        atomic(signature, decode(parts[2]))
        for args in (["rsa", "-pubin", "-in", str(key), "-noout"],
                     ["dgst", "-sha256", "-verify", str(key), "-signature", str(signature)]):
            verified = subprocess.run(["/usr/bin/openssl", *args], input=".".join(parts[:2]).encode(),
                                      env={"PATH": "/usr/bin:/bin"}, timeout=5,
                                      stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            check(verified.returncode == 0)
    data = json.loads(decode(parts[1]), object_pairs_hook=unique)
    account = data["kubernetes.io"]["serviceaccount"]
    check(isinstance(data["iss"], str) and data["iss"] and isinstance(data["sub"], str)
          and data["sub"] == f"system:serviceaccount:{data['kubernetes.io']['namespace']}:{account['name']}"
          and isinstance(account["uid"], str) and account["uid"]
          and isinstance(data["aud"], list) and data["aud"]
          and all(isinstance(a, str) and a for a in data["aud"])
          and type(data["exp"]) is int and type(data["nbf"]) is int
          and data["nbf"] <= datetime.now(timezone.utc).timestamp())
    return data


def credentials(root):
    kubeconfig = root / "kubeconfig.json"
    projected = root / "projected-token"
    if not kubeconfig.exists():
        return False, None, None
    data = json.loads(private(kubeconfig), object_pairs_hook=unique)
    check(len(data["users"]) == 1 and set(data["users"][0]["user"]) == {"token"})
    key = private(root / "service-account.pub", 16384)
    original = claims(data["users"][0]["user"]["token"], key)
    expires = datetime.fromtimestamp(original["exp"], timezone.utc).isoformat()
    if not projected.exists():
        return False, expires, None
    token = private(projected, 65536).decode().strip()
    try:
        replacement = claims(token, key)
    except (ValueError, KeyError, TypeError, IndexError, OverflowError):
        return False, expires, None
    now = datetime.now(timezone.utc).timestamp()
    ready = (replacement["exp"] > max(now + 60, original["exp"])
             and all(original[k] == replacement[k] for k in ("iss", "sub", "aud"))
             and original["kubernetes.io"]["serviceaccount"] == replacement["kubernetes.io"]["serviceaccount"])
    return ready, expires, token


def tool(settings, *args):
    result = subprocess.run(
        [str(settings.bundle_runtime_python or sys.executable), "-I", "-B", *map(str, args)],
        cwd=settings.bundle_runtime_dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=120, env={"PATH": "/usr/bin:/bin"},
    )
    if result.returncode:
        raise HTTPException(409, "설치 도구가 입력 검증 또는 작업에 실패했습니다. 권한과 원본 상태를 확인하세요.")


def renew(settings, root, token):
    if not token:
        raise HTTPException(409, "현재 서비스 계정에 발급된 새 단기 자격을 확인하세요.")
    script = settings.bundle_runtime_dir.resolve() / "deploy/gateway/customer/collector_token_mirror.py"
    config = root / "kubeconfig.json"
    original = private(config)
    with tempfile.TemporaryDirectory(dir=root) as staging:
        path = Path(staging)
        atomic(path / "token", token.encode())
        atomic(path / "config", original)
        # The installed one-shot sync helper replaces only the token, without contacting the cluster.
        spec = importlib.util.spec_from_file_location("byul_projected_token_mirror", script)
        check(spec is not None and spec.loader is not None)
        mirror = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mirror)
        mirror.sync(path / "token", path / "config")
        updated = private(path / "config")
        expected = json.loads(original)
        expected["users"][0]["user"]["token"] = token
        check(json.loads(updated) == expected and private(config) == original and credentials(root)[2] == token)
        atomic(config, updated)


def archives(root, name):
    path = root / name
    if not path.exists():
        return []
    return sorted(p.name for p in directory(path).iterdir() if re.fullmatch(SHA, p.name)
                  and stat.S_ISDIR(p.lstat().st_mode))


def journals(settings, root, target):
    script = settings.bundle_runtime_dir.resolve() / "deploy/install/gateway_journals.py"
    backups = root / "backups"
    backups.mkdir(mode=0o700, exist_ok=True)
    directory(backups)
    if target is None:
        source = directory(root / "journal-data", private=False)
        with tempfile.TemporaryDirectory(dir=backups) as stage:
            candidate = Path(stage) / "snapshot"
            tool(settings, script, "backup", "--source", source, "--destination", candidate)
            tool(settings, script, "verify", "--source", candidate)
            key = hashlib.sha256(private(candidate / "journal-manifest.json")).hexdigest()
            if not (backups / key).exists():
                candidate.rename(backups / key)
            else:
                tool(settings, script, "verify", "--source", directory(backups / key))
        return key
    if target not in archives(root, "backups"):
        raise HTTPException(404, "등록된 저널 백업을 찾을 수 없습니다.")
    source = directory(backups / target)
    check(hashlib.sha256(private(source / "journal-manifest.json")).hexdigest() == target)
    tool(settings, script, "verify", "--source", source)
    restores = root / "restores"
    restores.mkdir(mode=0o700, exist_ok=True)
    directory(restores)
    if (restores / target).exists():
        raise HTTPException(409, "복구한 자료가 이미 있습니다. 기존 자료는 덮어쓰지 않습니다.")
    tool(settings, script, "restore", "--source", source, "--destination", restores / target)
    return target


def snapshot(root):
    pins, current, previous = inventory(root)
    ready, expires, token = credentials(root)
    result = dict(configured=True, releases=sorted(pins), current=current, previous=previous,
                  backups=archives(root, "backups"), restores=archives(root, "restores"),
                  credential_ready=ready, credential_expires_at=expires)
    result["revision"] = hashlib.sha256(encode([pins, result, token])).hexdigest()
    return result, pins, token if ready else None


def maintain(settings, body=None, audit=None):
    root = settings.maintenance_dir
    if not root:
        if body:
            raise HTTPException(409, "로컬 유지관리 폴더를 먼저 연결하세요.")
        return dict(revision="", configured=False, current=None, previous=None, releases=[],
                    backups=[], restores=[], credential_ready=False, credential_expires_at=None)
    try:
        check(root.is_absolute())
        directory(root)
        fd = os.open(root / ".maintenance.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as handle:
            check(stat.S_ISREG(os.fstat(fd).st_mode))
            fcntl.flock(handle, fcntl.LOCK_EX)
            before, pins, token = snapshot(root)
            if body is None:
                return before
            if before["revision"] != body.revision:
                raise HTTPException(409, "유지관리 상태가 변경되었습니다. 새로고침하세요.")
            audit("maintenance_requested")
            if body.action in {"upgrade", "rollback"}:
                target = body.target if body.action == "upgrade" else before["previous"]
                switch(root, pins, before["current"], target)
            elif body.action == "renew":
                renew(settings, root, token)
            else:
                journals(settings, root, body.target)
            after = snapshot(root)[0]
            audit("maintenance_completed", result_revision=after["revision"])
            return after
    except (OSError, ValueError, RecursionError, OverflowError, KeyError, TypeError, IndexError, subprocess.TimeoutExpired):
        raise HTTPException(503, "유지관리 자료의 형식·권한·무결성과 현재 상태를 확인하세요.") from None

"""Edit a local Gateway --config TOML file; keep binding, secrets and policy outside the edit surface."""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field, ValidationError

from ..sources.runtime import LiveRuntimeSource, RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable
from ..state import AppState, get_state
from .runtime_access import PrivateRoute, Strict, admin, digest

router = APIRouter(prefix="/api/runtime/node", tags=["runtime"], route_class=PrivateRoute)
Number = Annotated[int, Field(ge=1, le=65535)]
Seconds = Annotated[float, Field(gt=0, le=86400, allow_inf_nan=False)]
SHA = r"^[a-f0-9]{64}$"


class NodeSettings(Strict):
    backend: Literal["mock", "vllm", "sglang"]
    gateway_port: Number
    engine_port: Number
    max_concurrent_requests: Number
    max_connections: Number
    backend_overrides: list[Literal["relay_timeout_s", "stream_idle_timeout_s", "request_deadline_s"]]
    relay_timeout_s: Seconds
    stream_idle_timeout_s: Seconds
    request_header_timeout_s: Seconds
    request_body_timeout_s: Seconds
    fair_queue_wait_s: float = Field(ge=0, le=60, allow_inf_nan=False)
    fair_queue_max_waiting: int = Field(ge=0, le=65535)
    retention_interval_s: Seconds
    request_deadline_s: Seconds
    collector_interval_s: Seconds
    collector_stale_after_s: Seconds
    asset_interval_s: Seconds


class NodeRevision(Strict):
    revision: str = Field(pattern=SHA)


class NodeUpdate(NodeRevision):
    settings: NodeSettings


class NodeRestore(NodeRevision):
    backup: str = Field(pattern=SHA)


class NodeRestart(NodeRevision):
    confirmation: Literal["GATEWAY_RESTART"]


class NodeSnapshot(Strict):
    revision: str
    status: Literal["not_configured", "pending", "failed", "applied"]
    settings: NodeSettings | None
    current: NodeSettings | None
    backups: list[str]
    checked_at: str | None
    restart_available: bool


@router.get("")
def read_node(request: Request, actor=Depends(admin), state: AppState = Depends(get_state)) -> NodeSnapshot:
    return manage(request, actor, state)


@router.put("")
def update_node(body: NodeUpdate, request: Request, actor=Depends(admin), state: AppState = Depends(get_state)) -> NodeSnapshot:
    return manage(request, actor, state, body)


@router.post("/backup")
def backup_node(body: NodeRevision, request: Request, actor=Depends(admin), state: AppState = Depends(get_state)) -> NodeSnapshot:
    return manage(request, actor, state, body)


@router.post("/restore")
def restore_node(body: NodeRestore, request: Request, actor=Depends(admin), state: AppState = Depends(get_state)) -> NodeSnapshot:
    return manage(request, actor, state, body)


@router.post("/restart")
def restart_node(body: NodeRestart, request: Request, actor=Depends(admin), state: AppState = Depends(get_state)) -> NodeSnapshot:
    return manage(request, actor, state, body)


def validate(state, path, *, read_only=False):
    root = state.settings.bundle_runtime_dir
    result = subprocess.run(
        [str(state.settings.bundle_runtime_python or sys.executable), "-B", "-P", "-m",
         "serving_runtime.gateway.node_settings", str(path), *(["--read-only"] if read_only else [])],
        cwd=root, env={"PYTHONPATH": str((root / "src").resolve())},
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
    )
    if result.returncode == 64:
        raise HTTPException(422, "대상 Pod 조회 간격과 조회 제한, Gateway 수집 주기의 합보다 만료 시간을 길게 설정하세요.")
    if result.returncode:
        raise HTTPException(503, "Runtime에서 노드 설정을 검증할 수 없습니다.")
    return NodeSettings.model_validate_json(result.stdout)


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_size > 1048576):
            raise ValueError
        return stream.read(1048577), info


def editable(settings):
    excluded = {"backend", "gateway_port", "backend_overrides", *settings.backend_overrides}
    if settings.backend != "mock":
        excluded.add("engine_port")
    return settings.model_dump(exclude=excluded)


def rewrite(raw, old, new):
    if old.backend_overrides != new.backend_overrides:
        raise HTTPException(409, "엔진이 관리하는 설정은 변경할 수 없습니다.")
    values = editable(new)
    if old.model_dump(exclude=set(values)) != new.model_dump(exclude=set(values)):
        raise HTTPException(409, "엔진 종류와 연결 대상은 승인된 배포에서만 변경할 수 있습니다.")
    if new.collector_stale_after_s < new.collector_interval_s or (
            new.backend == "mock" and new.engine_port == new.gateway_port):
        raise HTTPException(422, "수집 주기와 만료 시간 또는 포트가 맞지 않습니다.")
    text = raw.decode()
    expected = tomllib.loads(text)
    added = []
    for key, value in values.items():
        if key in expected:
            pattern = rf"(?m)^([ \t]*{key}[ \t]*=[ \t]*)[^#\r\n]*"
            text, count = re.subn(pattern, lambda m: m[1] + str(value) + " ", text)
            if count != 1:
                raise HTTPException(409, "이 TOML 형식은 자동 편집할 수 없습니다.")
        else:
            added.append(f"{key} = {value}\n")
    output = "".join(added) + text
    if tomllib.loads(output) != expected | values:
        raise HTTPException(409, "편집 대상 외의 설정이 달라져 저장하지 않았습니다.")
    return output.encode()


def restart_available(hook):
    if not hook or not hook.is_absolute():
        return False
    try:
        info = hook.lstat()
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022
            and os.access(hook, os.X_OK))


def snapshot(state, revision="", settings=None, backups=None):
    status = "pending" if settings else "not_configured"
    current = checked = None
    if isinstance(state.runtime, LiveRuntimeSource):
        try:
            data = state.runtime.client.get("/api/status")
            current = NodeSettings.model_validate(data.get("node_settings") if isinstance(data, dict) else None)
            checked = datetime.now(timezone.utc).isoformat()
            if settings and settings == current:
                status = "applied"
        except (RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable, ValidationError):
            if settings:
                status = "failed"
    return NodeSnapshot(revision=revision, settings=settings, current=current, status=status,
                        checked_at=checked, backups=backups or [],
                        restart_available=bool(settings and restart_available(state.settings.node_restart_hook)))


def store_backup(directory, raw):
    destination = directory / digest(raw)
    if destination.exists():
        if read_file(destination)[0] != raw:
            raise HTTPException(409, "기존 백업의 무결성을 확인하세요.")
        return
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
        staged = Path(temp.name)
        try:
            temp.write(raw)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(staged, destination)
        finally:
            staged.unlink(missing_ok=True)


def publish(state, path, info, revision, raw, settings, audit):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staged = Path(temp.name)
        try:
            temp.write(raw)
            os.fchown(temp.fileno(), -1, info.st_gid)
            os.fchmod(temp.fileno(), info.st_mode & 0o644)
            temp.flush()
            os.fsync(temp.fileno())
            if validate(state, staged) != settings or digest(read_file(path)[0]) != revision:
                raise HTTPException(409, "저장 전에 노드 설정이 변경되었습니다.")
            audit(digest(raw))
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def manage(request, actor, state, body=None):
    path = state.settings.node_config_file
    if not path:
        if body:
            raise HTTPException(409, "노드 설정 파일을 연결하세요.")
        return snapshot(state)
    try:
        if not path.is_absolute() or not path.name:
            raise ValueError
        directory = path.with_name("." + path.name + ".backups")
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError
        with (directory / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            raw, info = read_file(path)
            revision = digest(raw)
            if body and body.revision != revision:
                raise HTTPException(409, "노드 설정이 변경되었습니다. 새로고침하세요.")
            settings = validate(state, path, read_only=not isinstance(body, NodeRestart))
            if digest(read_file(path)[0]) != revision:
                raise HTTPException(409, "노드 설정이 변경되었습니다. 새로고침하세요.")

            def audit(target):
                request.app.state.auth.audit("runtime_node_change_requested", username=actor["id"],
                                             action=type(body).__name__, previous=revision, revision=target)

            if isinstance(body, NodeRestart):
                hook = state.settings.node_restart_hook
                if not restart_available(hook):
                    raise HTTPException(409, "등록된 Gateway 재시작 프로그램을 확인하세요.")
                audit(revision)
                result = subprocess.run([str(hook)], cwd=hook.parent, timeout=60,
                                        env={"BYUL_NODE_CONFIG_FILE": str(path), "PATH": "/usr/bin:/bin"},
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
                if result.returncode:
                    raise HTTPException(503, "Gateway 재시작이 실패했습니다. 현재 상태를 확인하세요.")
            elif body:
                if isinstance(body, NodeRestore):
                    backup = directory / body.backup
                    if not backup.exists():
                        raise HTTPException(404, "백업을 찾을 수 없습니다.")
                    replacement = read_file(backup)[0]
                    if digest(replacement) != body.backup:
                        raise HTTPException(409, "백업 내용이 변경되었습니다.")
                    original = tomllib.loads(raw.decode())
                    restored = tomllib.loads(replacement.decode())
                    mutable = editable(settings)
                    if ({k: v for k, v in original.items() if k not in mutable}
                            != {k: v for k, v in restored.items() if k not in mutable}):
                        raise HTTPException(409, "백업과 현재 설정의 배포 또는 보호 항목이 다릅니다.")
                    settings = validate(state, backup)
                elif isinstance(body, NodeUpdate):
                    replacement = rewrite(raw, settings, body.settings)
                    settings = body.settings
                else:
                    audit(revision)
                store_backup(directory, raw)
                if isinstance(body, (NodeUpdate, NodeRestore)):
                    publish(state, path, info, revision, replacement, settings, audit)
                    revision = digest(replacement)
            backups = [p.name for p in directory.iterdir() if re.fullmatch(SHA, p.name)]
            backups.sort(key=lambda name: (directory / name).lstat().st_mtime_ns, reverse=True)
        return snapshot(state, revision, settings, backups)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        raise HTTPException(503, "노드 설정과 백업 파일의 권한, 형식과 실행 상태를 확인하세요.") from None

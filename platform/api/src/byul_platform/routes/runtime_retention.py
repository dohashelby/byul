"""Configure local Runtime retention limits without changing deletion authorization."""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field, ValidationError

from ..sources.runtime import LiveRuntimeSource, RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable
from ..state import AppState, get_state
from .runtime_access import Limit, Strict, admin, digest, encode

router = APIRouter(prefix="/api/runtime", tags=["runtime"])


class RetentionLimits(Strict):
    max_age_days: int = Field(ge=1, le=36500)
    max_bytes: Limit


class RetentionUpdate(RetentionLimits):
    revision: str


class CurrentRetention(Strict):
    max_age_days: float | None = Field(gt=0, allow_inf_nan=False)
    max_bytes: int | None = Field(gt=0)
    enforce: bool
    managed: bool
    error: bool


class RetentionSnapshot(Strict):
    revision: str
    status: Literal["not_configured", "pending", "applied", "failed"]
    checked_at: str | None
    max_age_days: int | None
    max_bytes: int | None
    current: CurrentRetention | None


def observe(state: AppState, revision: str, limits: RetentionLimits | None):
    status = "pending" if state.settings.retention_file else "not_configured"
    current = checked = None
    if isinstance(state.runtime, LiveRuntimeSource):
        try:
            data = state.runtime.client.get("/api/status")
            current = CurrentRetention.model_validate(data.get("retention_settings") if isinstance(data, dict) else None)
            checked = datetime.now(timezone.utc).isoformat()
        except (RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable, ValidationError):
            if state.settings.retention_file:
                status = "failed"
        else:
            if current.error and state.settings.retention_file:
                status = "failed"
            elif limits and current.managed and current.max_age_days == limits.max_age_days and current.max_bytes == limits.max_bytes:
                status = "applied"
    return RetentionSnapshot(revision=revision, status=status, checked_at=checked, current=current,
                             max_age_days=limits.max_age_days if limits else None,
                             max_bytes=limits.max_bytes if limits else None)


@router.get("/retention")
def read_retention(actor=Depends(admin), state: AppState = Depends(get_state)) -> RetentionSnapshot:
    revision, limits, _ = read_file(state.settings.retention_file)
    return observe(state, revision, limits)


@router.put("/retention")
def save_retention(body: RetentionUpdate, request: Request, actor=Depends(admin),
                   state: AppState = Depends(get_state)) -> RetentionSnapshot:
    path = state.settings.retention_file
    if not path or not path.name:
        raise HTTPException(409, "보관 설정 파일을 연결하세요.")
    limits = RetentionLimits(max_age_days=body.max_age_days, max_bytes=body.max_bytes)
    raw = encode(limits.model_dump())
    try:
        lock = path.with_name("." + path.name + ".lock")
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as handle:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError()
            fcntl.flock(handle, fcntl.LOCK_EX)
            revision, previous, info = read_file(path)
            if revision != body.revision:
                raise HTTPException(409, "보관 설정이 변경되었습니다. 새로고침하세요.")
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
                staged = Path(temp.name)
                try:
                    temp.write(raw)
                    if info and info.st_mode & stat.S_IRGRP:
                        os.fchown(temp.fileno(), -1, info.st_gid)
                        os.fchmod(temp.fileno(), 0o640)
                    temp.flush()
                    os.fsync(temp.fileno())
                    if read_file(path)[0] != revision:
                        raise HTTPException(409, "보관 설정이 변경되었습니다. 새로고침하세요.")
                    request.app.state.auth.audit(
                        "runtime_retention_publish_requested", username=actor["id"], revision=digest(raw),
                        previous=previous.model_dump() if previous else None, limits=limits.model_dump(),
                    )
                    os.replace(staged, path)
                finally:
                    staged.unlink(missing_ok=True)
    except OSError:
        raise HTTPException(503, "보관 설정 파일을 저장하지 못했습니다.") from None
    return observe(state, digest(raw), limits)


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def read_file(path: Path | None):
    if not path:
        return "", None, None
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return "", None, None
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_size > 4096:
            raise ValueError
        raw = path.read_bytes()
        limits = RetentionLimits.model_validate(json.loads(raw.decode(), object_pairs_hook=unique_fields))
        return digest(raw), limits, info
    except (ValueError, OSError, RecursionError):
        raise HTTPException(503, "보관 설정 파일의 형식과 권한을 확인하세요.") from None

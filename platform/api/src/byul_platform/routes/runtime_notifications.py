"""Select a preconfigured notifier destination without exposing webhook secrets."""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field

from ..state import AppState, get_state
from .runtime_access import PrivateRoute, Strict, admin, digest, encode
from .runtime_retention import unique_fields

router = APIRouter(prefix="/api/runtime", tags=["runtime"], route_class=PrivateRoute)
CHANNEL = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"


class NotificationSelection(Strict):
    channel: str = Field(pattern=CHANNEL)
    revision: str | None = None
    failure_threshold: int | None = Field(default=None, ge=1, le=100)


class NotificationSnapshot(Strict):
    channels: list[str]
    failure_threshold: int = 2
    current_threshold: int | None = None
    revision: str = ""
    channel: str | None = None
    current: str | None = None
    mode: Literal["preview", "send"] | None = None
    checked_at: str | None = None
    status: Literal["not_configured", "pending", "applied", "failed"]


def read_private(path: Path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536):
            raise ValueError
        raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError
        data = json.loads(raw.decode(), object_pairs_hook=unique_fields)
        if not isinstance(data, dict):
            raise ValueError
        return data, info.st_mtime_ns


def valid_url(url):
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
        return False
    parts = urlsplit(url)
    host = parts.hostname
    if not host or parts.fragment or parts.port == 0 or parts.username or parts.password:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and (host == "localhost" or ipaddress.ip_address(host).is_loopback)


def channels(root):
    if not root.is_absolute():
        raise ValueError
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError
    entries, changed = read_private(root / "channels.json")
    if not entries:
        raise ValueError
    for key, item in entries.items():
        if (not re.fullmatch(CHANNEL, key) or not isinstance(item, dict) or set(item) != {"format", "url"}
                or item["format"] not in ("slack", "discord", "generic") or not valid_url(item["url"])):
            raise ValueError
    return sorted(entries), changed


def threshold(value):
    count = value.get("failure_threshold", 2)
    if type(count) is not int or not 1 <= count <= 100:
        raise ValueError
    return count


def snapshot(root: Path | None):
    if root is None:
        return NotificationSnapshot(channels=[], status="not_configured")
    result = NotificationSnapshot(channels=[], status="failed")
    try:
        result.channels, registered = channels(root)
        selection, saved = read_private(root / "settings.json")
        result.revision = digest(encode([registered, saved, selection]))
        if selection is not None:
            if set(selection) - {"failure_threshold"} != {"channel"} or selection["channel"] not in result.channels:
                return result
            result.failure_threshold = threshold(selection)
            result.channel = selection["channel"]
        current, written = read_private(root / "current.json")
        if current is not None:
            if (set(current) - {"failure_threshold"} != {"channel", "mode", "checked_at"} or current["channel"] not in result.channels
                    or current["mode"] not in ("preview", "send") or not isinstance(current["checked_at"], str)):
                return result
            checked = datetime.fromisoformat(current["checked_at"].replace("Z", "+00:00"))
            if checked.tzinfo is None:
                return result
            elapsed = (datetime.now(timezone.utc) - checked).total_seconds()
            if elapsed < 0:
                return result
            result.current_threshold = threshold(current)
            result.current = current["channel"]
            result.mode = current["mode"]
            result.checked_at = checked.isoformat()
            latest = max(registered, saved or 0)
            if (result.current == result.channel and result.current_threshold == result.failure_threshold
                    and elapsed < 300 and written >= latest
                    and checked.timestamp() >= latest / 1e9):
                result.status = "applied"
                return result
        result.status = "pending"
    except (OSError, ValueError, RecursionError, OverflowError):
        result.status = "failed"
    return result


@router.get("/notifications")
def read_notifications(actor=Depends(admin), state: AppState = Depends(get_state)) -> NotificationSnapshot:
    return snapshot(state.settings.notify_dir)


@router.put("/notifications")
def save_notifications(body: NotificationSelection, request: Request, actor=Depends(admin),
                       state: AppState = Depends(get_state)) -> NotificationSnapshot:
    root = state.settings.notify_dir
    if not root:
        raise HTTPException(409, "알림 채널 디렉터리를 연결하세요.")
    try:
        available, _ = channels(root)
        if body.channel not in available:
            raise HTTPException(422, "등록한 알림 채널을 선택하세요.")
        path = root / "settings.json"
        fd = os.open(root / ".selection.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            latest, registered = channels(root)
            if body.channel not in latest:
                raise HTTPException(409, "알림 채널이 변경되었습니다. 새로고침하세요.")
            previous, saved = read_private(path)
            if body.revision is not None and body.revision != digest(encode([registered, saved, previous])):
                raise HTTPException(409, "알림 설정이 변경되었습니다. 새로고침하세요.")
            if previous is not None and set(previous) - {"failure_threshold"} != {"channel"}:
                raise ValueError
            with tempfile.NamedTemporaryFile(dir=root, delete=False) as temp:
                staged = Path(temp.name)
                try:
                    count = body.failure_threshold if body.failure_threshold is not None else threshold(previous or {})
                    selection = {"channel": body.channel}
                    if count != 2:
                        selection["failure_threshold"] = count
                    temp.write(encode(selection))
                    temp.flush()
                    os.fsync(temp.fileno())
                    request.app.state.auth.audit("runtime_notification_selection_requested",
                                                 username=actor["id"], channel=body.channel, failure_threshold=count)
                    os.replace(staged, path)
                finally:
                    staged.unlink(missing_ok=True)
    except (OSError, ValueError, RecursionError):
        raise HTTPException(503, "알림 채널 파일 형식과 권한을 확인하세요.") from None
    return snapshot(root)

"""Fixed local maintenance operations. No upload, executable or path is accepted from a request."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import Field, ValidationError, model_validator

from ..sources.runtime import LiveRuntimeSource, RuntimeInvalidResponse

from ..state import AppState, get_state
from ..maintenance import maintain, IDENTIFIER, PERIODS
from .runtime_access import PrivateRoute, Strict, admin

router = APIRouter(prefix="/api/runtime", tags=["runtime"], route_class=PrivateRoute)


class MaintenanceRequest(Strict):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    action: Literal["upgrade", "rollback", "backup", "restore", "renew", "schedule"]
    minutes: int | None = Field(default=None, strict=True)
    target: str | None = Field(default=None, pattern=IDENTIFIER)

    @model_validator(mode="after")
    def require_target(self):
        if (self.minutes is not None) != (self.action == "schedule") or (
                self.minutes is not None and self.minutes not in PERIODS):
            raise ValueError("unsupported backup period")
        if bool(self.target) != (self.action in {"upgrade", "restore"}):
            raise ValueError("backup or release identifier required only for restore or upgrade")
        return self


class BackupSchedule(Strict):
    minutes: int
    due: int | None
    last_success: int | None
    status: Literal["disabled", "waiting", "running", "failed", "full", "verified"]


class MaintenanceState(Strict):
    schedule: BackupSchedule | None = None
    revision: str
    configured: bool
    current: str | None
    previous: str | None
    releases: list[str]
    backups: list[str]
    restores: list[str]
    credential_ready: bool
    credential_expires_at: str | None


@router.get("/maintenance")
def read_maintenance(actor=Depends(admin), state: AppState = Depends(get_state)) -> MaintenanceState:
    return MaintenanceState(**maintain(state.settings))


@router.post("/maintenance")
def change_maintenance(body: MaintenanceRequest, request: Request, actor=Depends(admin),
                       state: AppState = Depends(get_state)) -> MaintenanceState:
    def audit(event, **details):
        request.app.state.auth.audit(event, username=actor["id"], action=body.action,
                                     target=body.target, minutes=body.minutes, revision=body.revision, **details)
    return MaintenanceState(**maintain(state.settings, body, audit))


class AssetHash(Strict):
    name: str = Field(pattern=r"^[^/\\][^\\]*$")
    approved: str = Field(pattern=r"^[a-f0-9]{64}$")
    observed: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    state: Literal["match", "changed", "missing", "unreadable", "symlink"]


class AssetRevision(Strict):
    at: str
    manifest: str = Field(pattern=r"^[a-f0-9]{64}$")
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    intact: bool
    total: int
    files: list[AssetHash]


class AssetHistory(Strict):
    state: str
    entries: list[AssetRevision] | None


@router.get("/asset-history")
def asset_history(actor=Depends(admin), state: AppState = Depends(get_state)) -> AssetHistory:
    if not isinstance(state.runtime, LiveRuntimeSource):
        return AssetHistory(state="offline", entries=None)
    try:
        return AssetHistory.model_validate(state.runtime.asset_history())
    except ValidationError:
        raise RuntimeInvalidResponse("invalid asset history") from None

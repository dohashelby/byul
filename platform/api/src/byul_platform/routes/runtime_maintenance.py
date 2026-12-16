"""Fixed local maintenance operations. No upload, executable or path is accepted from a request."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import Field, model_validator

from ..state import AppState, get_state
from ..maintenance import maintain, IDENTIFIER
from .runtime_access import PrivateRoute, Strict, admin

router = APIRouter(prefix="/api/runtime", tags=["runtime"], route_class=PrivateRoute)


class MaintenanceRequest(Strict):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    action: Literal["upgrade", "rollback", "backup", "restore", "renew"]
    target: str | None = Field(default=None, pattern=IDENTIFIER)

    @model_validator(mode="after")
    def require_target(self):
        if bool(self.target) != (self.action in {"upgrade", "restore"}):
            raise ValueError("backup or release identifier required only for restore or upgrade")
        return self


class MaintenanceState(Strict):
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
                                     target=body.target, revision=body.revision, **details)
    return MaintenanceState(**maintain(state.settings, body, audit))

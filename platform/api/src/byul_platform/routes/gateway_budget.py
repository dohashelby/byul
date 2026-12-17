"""Server-bound Gateway clients of the existing private operations protocol."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
import sqlite3
import stat
import time
from threading import Lock
from types import SimpleNamespace
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field

from ..operations import authenticate, deny
from ..state import AppState, get_state
from .runtime_access import Identifier, PrivateRoute, Strict


router = APIRouter(prefix="/gateways/{server}", route_class=PrivateRoute, include_in_schema=False)
PRIVATE = {"Cache-Control": "no-store, private"}
_store_lock = Lock()


class Claim(Strict):
    ticket: str = Field(pattern="^[0-9a-f]{32}$")
    principal: Identifier
    version: str = Field(pattern="^[0-9a-f]{64}$")
    operation: Literal["reserve", "tokens", "cancel", "refund", "release"]
    amount: int = Field(ge=0, le=2**53 - 1)
    lifetime: int = Field(ge=10, le=3670)


@contextmanager
def authority(request, state, server):
    headers = request.headers.getlist("authorization")
    who = authenticate(state.settings, headers[0] if len(headers) == 1 else None)
    if who["role"] != "gateway" or who.get("server") != server:
        deny("FORBIDDEN", 403)
    path = state.settings.runtime_auth_file
    if not path:
        deny("AUTH_UNAVAILABLE", 503)
    try:
        # Runtime is optional for a standalone Platform without Gateway clients.
        from serving_runtime.gateway.auth import _parse_auth_bytes
        from serving_runtime.gateway.remote_budget import verification_key, verifier
        directory = path.with_name("." + path.name + ".access")
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError
        with (directory / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o037 or info.st_size > 8 * 1024 * 1024):
                raise ValueError
            raw = path.read_bytes()
            auth = _parse_auth_bytes("", raw)
            if auth.state != "ok" or not auth.read_api_protected:
                raise ValueError
            # Never distribute original credential hashes. Each Gateway receives
            # a distinct verifier bound to its own provisioned service credential.
            doc = json.loads(raw)
            key = verification_key(headers[0][7:])
            for row in doc["principals"]:
                row["token_sha256"] = verifier(key, row["token_sha256"])
            encoded = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()
            yield directory, who, auth, encoded
    except (ImportError, OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, sqlite3.Error):
        deny("AUTH_UNAVAILABLE", 503)


@router.get("/snapshot")
def snapshot(request: Request, server: str, state: AppState = Depends(get_state)):
    with authority(request, state, server) as (_, _, _, encoded):
        return Response(content=encoded, media_type="application/json", headers=PRIVATE)


@router.post("/admission")
def admission(request: Request, server: str, body: Claim, state: AppState = Depends(get_state)):
    with authority(request, state, server) as (directory, who, auth, encoded):
        from serving_runtime.gateway.shared_budget import BudgetStore

        current = hmac.compare_digest(body.version, hashlib.sha256(encoded).hexdigest())
        principal = next((p for p in auth.principals if p.principal_id == body.principal), None)
        if body.operation != "release" and (not current or not principal or principal.disabled):
            deny("AUTH_CHANGED", 409)
        if (body.operation in ("tokens", "refund")) != (body.amount > 0):
            deny("INVALID_CHARGE", 422)
        root = directory / "gateway-budgets"
        with _store_lock:
            store = getattr(request.app.state, "gateway_budgets", None)
            if store is None:
                root.mkdir(mode=0o700, exist_ok=True)
                store = BudgetStore(root, lambda: time.monotonic_ns())
                request.app.state.gateway_budgets = store
        refusal = store.lease(
            principal or SimpleNamespace(principal_id=body.principal), owner=server + ":" + who["id"],
            ticket=body.ticket, version=body.version, operation=body.operation,
            amount=body.amount, lifetime=body.lifetime,
        )
        if refusal:
            if refusal[0] == "budget_unavailable":
                deny("LEASE_CONFLICT", 409)
            return JSONResponse({"ticket": body.ticket, "reason": refusal[0], "retry_after": refusal[1]},
                                headers=PRIVATE)
        return JSONResponse({"ticket": body.ticket, "accepted": True}, headers=PRIVATE)

"""Admin-only inference access management for one local, reloadable Gateway auth file."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from ..auth import require_roles
from ..sources.runtime import LiveRuntimeSource, RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable
from ..state import AppState, get_state


class PrivateRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def private(request: Request):
            # FastAPI's normal 422 includes the offending input, possibly a bearer key.
            try:
                return await handler(request)
            except RequestValidationError:
                raise HTTPException(422, "운영 설정 입력 항목과 값의 형식을 확인하세요.") from None
        return private


router = APIRouter(prefix="/api/runtime", tags=["runtime"], route_class=PrivateRoute)
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]
Role = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
Name = Annotated[str, Field(min_length=1, max_length=512, pattern=r"^\S(.*\S)?$")]
Limit = Annotated[int, Field(gt=0, le=2**53 - 1)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RateLimit(Strict):
    requests_per_minute: Limit
    burst: Limit
    max_concurrent: Limit | None = None
    tokens_per_minute: Limit | None = None
    token_burst: Limit | None = None

    @model_validator(mode="after")
    def validate_burst(self):
        if self.token_burst and not self.tokens_per_minute:
            raise ValueError("token_burst requires tokens_per_minute")
        return self


class AccessValues(Strict):
    roles: list[Role] | None = Field(default=None, min_length=1)
    allowed_models: list[Name] | None = Field(default=None, min_length=1)
    allowed_tools: list[Name] | None = None
    max_output_tokens: Limit | None = None
    service_class: Literal["interactive", "standard", "batch"] | None = None
    rate_limit: RateLimit | None = None

    @model_validator(mode="after")
    def unique(self):
        if any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) for name in self.allowed_tools or []):
            raise ValueError("invalid tool")
        for items in (self.roles, self.allowed_models, self.allowed_tools):
            if items and len(items) != len(set(items)):
                raise ValueError("duplicate entry")
        return self


class AccessGroup(AccessValues):
    group_id: Identifier
    department: str | None = Field(default=None, min_length=1, max_length=80)
    roles: list[Role] = Field(description="기존 파일에 그룹 기본 역할이 없으면 빈 목록을 유지할 수 있습니다.")
    shared_rate_limit: RateLimit | None = None

    @field_validator("department")
    @classmethod
    def valid_department(cls, value):
        if value is not None and (not value.isprintable() or value.strip() != value or value == "부서 미확인"):
            raise ValueError("invalid department")
        return value


class AccessUser(AccessValues):
    principal_id: Identifier
    group_id: Identifier | None = None
    disabled: bool = False


class AccessChange(AccessUser):
    token: SecretStr | None = None
    revoke: bool = False


class AccessMember(AccessUser):
    effective: AccessValues
    revoked: bool


class AccessUpdate(Strict):
    revision: str
    groups: list[AccessGroup]
    users: list[AccessChange]


class AccessPreview(Strict):
    revision: str
    added: list[str]
    removed: list[str]
    changed: list[str]
    unchanged: int


class AccessSnapshot(Strict):
    revision: str
    groups: list[AccessGroup]
    users: list[AccessMember]
    status: Literal["not_configured", "pending", "applied", "failed"]
    checked_at: str | None
    department_defaults: dict[str, str] = Field(default_factory=dict)


def admin(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    actor = require_roles(request, frozenset({"admin"}))
    if actor["role"] != "admin":
        raise HTTPException(403, "관리자 로그인이 필요합니다.")
    return actor


def observe(state: AppState, ref: str | None):
    if not isinstance(state.runtime, LiveRuntimeSource):
        return "pending", None
    try:
        data = state.runtime.client.get("/api/status")
    except (RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable):
        return "failed", None
    now = datetime.now(timezone.utc).isoformat()
    auth = data.get("auth") if isinstance(data, dict) else None
    if not isinstance(auth, dict) or auth.get("state") != "ok":
        return "failed", now
    return ("applied" if ref and auth.get("auth_ref") == ref else "pending"), now


@router.get("/access")
def read_access(actor=Depends(admin), state: AppState = Depends(get_state)) -> AccessSnapshot:
    return access(state, None, None)


@router.post("/access/preview")
def preview_access(body: AccessUpdate, actor=Depends(admin), state: AppState = Depends(get_state)) -> AccessPreview:
    return access(state, body, None, preview=True)


@router.put("/access")
def update_access(body: AccessUpdate, request: Request, actor=Depends(admin),
                  state: AppState = Depends(get_state)) -> AccessSnapshot:
    def audit(ref):
        request.app.state.auth.audit("runtime_access_publish_requested", username=actor["id"], revision=ref)
    return access(state, body, audit)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_runtime(state, raw: bytes, status: int, *, previous: bytes | None = None):
    # The API can be installed separately. Use the same configured runtime checkout as export.
    root = state.settings.bundle_runtime_dir
    python = state.settings.bundle_runtime_python or sys.executable
    try:
        result = subprocess.run(
            [str(python), "-B", "-P", "-m", "serving_runtime.gateway.access_check",
             *([str(len(previous))] if previous is not None else [])],
            input=(previous or b"") + raw, cwd=root, env={"PYTHONPATH": str((root / "src").resolve())},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(503, "Runtime 인증 설정 검증 시간이 초과되었습니다.") from None
    if result.returncode == 2:
        raise HTTPException(status, "Runtime 인증 설정 형식이나 중복된 키를 확인하세요.")
    if result.returncode:
        raise HTTPException(503, "Runtime 인증 설정 검증기를 실행하지 못했습니다.")
    if previous is not None:
        return AccessPreview(revision=digest(previous), **json.loads(result.stdout))


def effective(user, groups):
    group = groups.get(user.group_id)
    if user.group_id and not group:
        raise HTTPException(422, "사용자 소속 그룹이 없습니다.")
    values = group.model_dump(include=set(AccessValues.model_fields), exclude_none=True) if group else {}
    individual = user.model_dump(include=set(AccessValues.model_fields), exclude_none=True)
    for field in ("allowed_models", "allowed_tools"):
        if field in values and field in individual and not set(individual[field]) <= set(values[field]):
            raise HTTPException(422, "개인 모델과 도구는 그룹의 허용 범위 안에서 선택하세요.")
    if "rate_limit" in individual and "rate_limit" in values:
        # Changing request quotas alone must not remove inherited concurrency or token limits.
        individual["rate_limit"] = {**values["rate_limit"], **individual["rate_limit"]}
    values.update(individual)
    if not values.get("roles"):
        raise HTTPException(422, "개인 또는 소속 그룹의 역할이 필요합니다.")
    values.setdefault("service_class", "standard")
    if "tokens_per_minute" in values.get("rate_limit", {}):
        rate = values["rate_limit"]
        rate.setdefault("token_burst", rate["tokens_per_minute"])
    return AccessValues(**values)


def split(document):
    reserved = {role for route, roles in (document.get("route_roles") or {}).items()
                if route.startswith("GET ") for role in roles}
    protected, users = {}, {}
    for principal in document["principals"]:
        target = protected if reserved.intersection(principal["roles"]) else users
        target[principal["principal_id"]] = principal
    return reserved, protected, users


def prepare(update, document, previous):
    reserved, protected, users = split(document)
    groups = {group.group_id: group for group in update.groups}
    if len(groups) != len(update.groups):
        raise HTTPException(422, "그룹 ID가 중복되었습니다.")
    without_defaults = {g["group_id"] for g in previous["groups"] if g["roles"] == []}
    if any(not g.roles and g.group_id not in without_defaults for g in groups.values()):
        raise HTTPException(422, "그룹 기본 역할을 입력하세요.")
    if any(reserved.intersection(group.roles) for group in groups.values()):
        raise HTTPException(422, "운영 조회 역할은 할당할 수 없습니다.")
    members = []
    principals = dict(protected)
    retired = set(previous["retired"])
    old = {p["token_sha256"] for p in users.values()}
    was_revoked = {u["principal_id"] for u in previous["users"] if u["revoked"]}
    for item in update.users:
        key = item.principal_id
        if key in principals:
            raise HTTPException(422, "사용자 ID가 중복되거나 예약되어 있습니다.")
        values = effective(item, groups)
        if reserved.intersection(values.roles):
            raise HTTPException(422, "운영 조회 역할은 할당할 수 없습니다.")
        token_hash = users.get(key, {}).get("token_sha256")
        revoked = item.revoke or key in was_revoked
        if item.token is not None:
            token = item.token.get_secret_value()
            if item.revoke or not re.fullmatch(r"[!-~]{16,512}", token):
                raise HTTPException(422, "키는 공백 없는 ASCII 문자 16~512자이며 철회와 동시에 바꿀 수 없습니다.")
            new_hash = digest(token.encode())
            if new_hash in retired or (new_hash != token_hash and new_hash in old):
                raise HTTPException(422, "이미 사용한 키는 다시 등록할 수 없습니다.")
            token_hash = new_hash
            revoked = False
        elif item.revoke and token_hash:
            token_hash = secrets.token_hex(32)
        elif revoked and not item.disabled:
            raise HTTPException(422, "철회한 계정을 활성화하려면 새 키가 필요합니다.")
        if not token_hash:
            raise HTTPException(422, "신규 사용자에게 키를 등록하세요.")
        disabled = item.disabled or revoked
        principals[key] = dict(principal_id=key, disabled=disabled, token_sha256=token_hash,
                               **values.model_dump(exclude_none=True))
        if item.group_id:
            principals[key]["group_id"] = item.group_id
            shared = groups[item.group_id].shared_rate_limit
            if shared:
                principals[key]["shared_rate_limit"] = shared.model_dump(exclude_none=True)
        members.append(dict(**item.model_dump(exclude={"token", "revoke", "disabled"}, exclude_none=True),
                            disabled=disabled, revoked=revoked))
    if not principals:
        raise HTTPException(422, "인증 파일에는 최소 한 명이 필요합니다. 마지막 사용자는 중지할 수 있습니다.")
    retired.update(old - {p["token_sha256"] for p in principals.values()})
    metadata = {"groups": [g.model_dump(exclude_none=True) for g in groups.values()],
                "users": members, "retired": sorted(retired)}
    return {**document, "principals": list(principals.values())}, metadata


def read_metadata(directory, document, raw):
    ref = document.get("auth_ref") or ""
    if not ref.startswith("byul-access-"):
        _, _, users = split(document)
        # The Gateway validates identical shared budgets for members. Its flat
        # file records personal grants, but no default roles for future members.
        groups = {}
        members = []
        for row in users.values():
            if group_id := row.get("group_id"):
                groups.setdefault(group_id, dict(group_id=group_id, roles=[],
                                                 shared_rate_limit=row.get("shared_rate_limit")))
            fields = {k: v for k, v in row.items() if k not in {"token_sha256", "shared_rate_limit"}}
            members.append(dict(**fields, revoked=False))
        return {"groups": list(groups.values()), "retired": [], "users": members}
    if not re.fullmatch("byul-access-[a-f0-9]{64}", ref):
        raise ValueError
    metadata = json.loads((directory / ref).read_bytes())
    if metadata["file"] != digest(raw) or reference(metadata["data"], metadata["nonce"]) != ref:
        raise ValueError
    return metadata["data"]


def department_names(settings) -> dict[str, str]:
    """Resolve labels once per query from the same atomic revision used by access management."""
    names = settings.runtime_departments.copy()
    path = settings.runtime_auth_file
    if not path:
        return names
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError
        raw = path.read_bytes()
        document = json.loads(raw)
        if not (document.get("auth_ref") or "").startswith("byul-access-"):
            return names
        directory = path.with_name("." + path.name + ".access")
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError
        data = read_metadata(directory, document, raw)
        for row in data["groups"]:
            group = AccessGroup.model_validate(row)
            if group.department:
                names[group.group_id] = group.department
        return names
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise HTTPException(503, "부서 설정의 권한 및 무결성을 확인하세요.") from None


def reference(data, nonce):
    return "byul-access-" + digest(encode([nonce, data]))


def publish(path, directory, raw, data, original, audit, nonce, ref):
    # Write immutable inheritance state first. The auth file is the sole commit point.
    with (directory / ref).open("xb") as sidecar:
        sidecar.write(encode(dict(file=digest(raw), data=data, nonce=nonce)))
        sidecar.flush()
        os.fsync(sidecar.fileno())
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staged = Path(temp.name)
        try:
            temp.write(raw)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or path.read_bytes() != original:
                raise HTTPException(409, "인증 파일이 변경되었습니다. 새로고침하세요.")
            if info.st_uid != os.geteuid():
                raise HTTPException(409, "인증 파일 소유자를 확인하세요.")
            if info.st_mode & stat.S_IRGRP:
                os.fchown(temp.fileno(), -1, info.st_gid)
                os.fchmod(temp.fileno(), 0o640)
            temp.flush()
            os.fsync(temp.fileno())
            audit(ref)
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def access(state, update, audit, *, preview=False):
    path = state.settings.runtime_auth_file
    if not path:
        if update:
            raise HTTPException(409, "Runtime 인증 파일 연결이 필요합니다.")
        return AccessSnapshot(revision="", status="not_configured", checked_at=None, groups=[], users=[])
    if not path.name:
        raise HTTPException(503, "인증 파일 경로를 확인하세요.")
    directory = path.with_name("." + path.name + ".access")
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError
        with (directory / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError
            raw = path.read_bytes()
            validate_runtime(state, raw, 409)
            document = json.loads(raw)
            data = read_metadata(directory, document, raw)
            if update:
                if update.revision != digest(raw):
                    raise HTTPException(409, "인증 설정이 변경되었습니다. 새로고침하세요.")
                candidate, data = prepare(update, document, data)
                nonce = secrets.token_hex(16)
                ref = reference(data, nonce)
                candidate["auth_ref"] = ref
                encoded = encode(candidate)
                if preview:
                    return validate_runtime(state, encoded, 422, previous=raw)
                validate_runtime(state, encoded, 422)
                publish(path, directory, encoded, data, raw, audit, nonce, ref)
                document, raw = candidate, encoded
            groups = {g["group_id"]: AccessGroup(**g) for g in data["groups"]}
            members = []
            for row in data["users"]:
                user = AccessUser(**{k: v for k, v in row.items() if k != "revoked"})
                members.append(AccessMember(**row, effective=effective(user, groups)))
        ref = document.get("auth_ref")
        status, checked_at = observe(state, ref if ref and ref.startswith("byul-access-") else None)
        return AccessSnapshot(revision=digest(raw), groups=list(groups.values()), users=members,
                              department_defaults={k: v for k, v in state.settings.runtime_departments.items()
                                                   if k in groups},
                              status=status, checked_at=checked_at)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise HTTPException(503, "인증 파일과 그룹 설정의 권한 및 무결성을 확인하세요.") from None

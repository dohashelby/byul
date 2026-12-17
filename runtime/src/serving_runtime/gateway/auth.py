"""Replaceable Gateway authentication frame (static bearer-token principals).

This is a LAB frame for plan v1.4 F2, not a selected identity provider. The
real authentication integration (D-02) and accounts/roles (D-03) are still
open. Tokens are stored only as SHA-256 digests; neither tokens nor digests are
written to records, status, or logs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from threading import Lock
from typing import Any

from serving_runtime.policy.policy import DuplicateKeyError, object_without_duplicates, reject_json_constant


SCHEMA_VERSION = "runtime-auth/1.0"
CHAT_ROUTE = "POST /v1/chat/completions"
COMPLETIONS_ROUTE = "POST /v1/completions"
# All read-only query APIs (status, requests, evidence, observations, ...).
READ_API_ROUTE = "GET /api/*"
EVIDENCE_EXPORT_ROUTE = "GET /api/requests/*/evidence"
PROTECTED_ROUTES = frozenset({CHAT_ROUTE, COMPLETIONS_ROUTE, READ_API_ROUTE, EVIDENCE_EXPORT_ROUTE})
# The chat route must always be covered; /v1/completions falls back to the
# inference role when a config does not list it. Configured auth requires an
# explicit role to read the operations API.
REQUIRED_ROUTES = frozenset({CHAT_ROUTE})
DEFAULT_ROUTE_ROLES = {
    CHAT_ROUTE: ("inference",),
    COMPLETIONS_ROUTE: ("inference",),
}
METHOD = "bearer_sha256"

_TOP_LEVEL = {"schema_version", "auth_ref", "principals", "route_roles"}
_PRINCIPAL_FIELDS = {
    "principal_id",
    "roles",
    "token_sha256",
    "allowed_models",
    "allowed_tools",
    "max_output_tokens",
    "disabled",
    "rate_limit",
    "group_id",
    "shared_rate_limit",
    "service_class",
}
SERVICE_CLASSES = frozenset({"interactive", "standard", "batch"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_ROLE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
# Printable ASCII without spaces; length bounds keep header handling simple.
_TOKEN = re.compile(r"[\x21-\x7e]{16,512}")


from serving_runtime.common.clock import utc_now as _utc_now


def token_digest(token: str) -> str:
    """Return the digest stored in the auth file for a bearer token."""

    if _TOKEN.fullmatch(token) is None:
        raise ValueError("token must be 16-512 printable ASCII characters without spaces")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class PrincipalRateLimit:
    requests_per_minute: int
    burst: int
    # Optional fairness controls. Unset means the original behavior.
    max_concurrent: int | None = None
    tokens_per_minute: int | None = None
    token_burst: int | None = None


@dataclass(frozen=True)
class Principal:
    principal_id: str
    roles: tuple[str, ...]
    token_sha256: str
    allowed_models: tuple[str, ...] | None = None
    disabled: bool = False
    rate_limit: PrincipalRateLimit | None = None
    service_class: str = "standard"
    allowed_tools: tuple[str, ...] | None = None
    max_output_tokens: int | None = None
    group_id: str | None = None
    shared_rate_limit: PrincipalRateLimit | None = None
    remote_generation: str | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class AuthResult:
    """Outcome of authenticating one request. Never carries the credential."""

    state: str  # not_configured | authenticated | missing | invalid | unavailable
    principal: Principal | None = None

    def record(self) -> dict[str, Any]:
        principal = self.principal
        return {
            "state": self.state,
            "method": METHOD if self.state != "not_configured" else None,
            "principal_id": principal.principal_id if principal else None,
            **({"group_id": principal.group_id}
               if self.state == "authenticated" and principal and principal.group_id else {}),
            "roles": list(principal.roles) if principal else [],
        }


@dataclass(frozen=True)
class AuthState:
    state: str  # not_configured | ok | error
    path: str | None
    sha256: str | None
    loaded_at: str
    auth_ref: str | None = None
    principals: tuple[Principal, ...] = ()
    route_roles: tuple[tuple[str, tuple[str, ...]], ...] = ()
    error_code: str | None = None
    error_message: str | None = None

    @property
    def configured(self) -> bool:
        return self.state != "not_configured"

    def roles_for(self, route: str) -> tuple[str, ...]:
        return dict(self.route_roles).get(route, ())

    @property
    def read_api_protected(self) -> bool:
        return self.state == "ok" and READ_API_ROUTE in dict(self.route_roles)

    def authorize_read(self, authorization: str | None) -> tuple[int, str, str] | None:
        return self._authorize_api_role(authorization, READ_API_ROUTE)

    def authorize_evidence_export(self, authorization: str | None) -> tuple[int, str, str] | None:
        if self.state == "not_configured" or (self.state == "ok" and not self.roles_for(EVIDENCE_EXPORT_ROUTE)):
            return (403, "EVIDENCE_EXPORT_ROLE_REQUIRED", "an explicit evidence export role is required")
        return self._authorize_api_role(authorization, EVIDENCE_EXPORT_ROUTE)

    def _authorize_api_role(self, authorization: str | None, route: str) -> tuple[int, str, str] | None:
        """Return a refusal for an API request requiring a configured role."""

        if self.state == "not_configured":
            return None
        if self.state != "ok":
            # The config is unreadable, so whether reads were protected is unknown.
            return (503, "AUTH_UNAVAILABLE", "authentication configuration is unavailable")
        roles = self.roles_for(route)
        if not roles:
            return (403, "AUTH_READ_ROLE_REQUIRED", "configure roles for GET /api/*")
        result = self.authenticate(authorization)
        if result.state == "missing":
            return (401, "AUTH_REQUIRED", "authentication is required")
        if result.state != "authenticated" or result.principal is None:
            return (401, "AUTH_INVALID", "authentication failed")
        if not set(roles).intersection(result.principal.roles):
            return (403, "ROLE_NOT_ALLOWED", "principal role is not allowed for this route")
        return None

    def status(self) -> dict[str, Any]:
        active = [principal for principal in self.principals if not principal.disabled]
        limited = sum(principal.rate_limit is not None for principal in active)
        return {
            "state": self.state,
            "method": METHOD if self.configured else None,
            "path": self.path,
            "loaded_at": self.loaded_at,
            "auth_ref": self.auth_ref,
            "principal_count": len(active),
            "disabled_principal_count": len(self.principals) - len(active),
            **({"rate_limited_principal_count": limited} if limited else {}),
            "route_roles": {route: list(roles) for route, roles in self.route_roles},
            "protected_routes": sorted(route for route, _ in self.route_roles),
            # 화면은 byul platform이 맡는다. Gateway는 정적 화면을 서빙하지 않는다.
            "unprotected": [] if self.configured else ["GET /api/*"],
            "error_code": self.error_code,
            "error_message": self.error_message,
        }

    def credential_digest(self, token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def authenticate(self, authorization: str | None) -> AuthResult:
        if self.state == "not_configured":
            return AuthResult("not_configured")
        if self.state != "ok":
            return AuthResult("unavailable")
        if authorization is None or not authorization.strip():
            return AuthResult("missing")
        scheme, _, token = authorization.strip().partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or _TOKEN.fullmatch(token) is None:
            return AuthResult("invalid")
        digest = self.credential_digest(token)
        matched: Principal | None = None
        # Compare against every principal so timing does not reveal position.
        for principal in self.principals:
            if hmac.compare_digest(principal.token_sha256, digest) and matched is None:
                matched = principal
        if matched is None or matched.disabled:
            return AuthResult("invalid")
        return AuthResult("authenticated", matched)


def not_configured() -> AuthState:
    return AuthState("not_configured", None, None, _utc_now())


def _error(path: str, loaded_at: str, code: str, message: str, digest: str | None = None) -> AuthState:
    return AuthState("error", path, digest, loaded_at, error_code=code, error_message=message)


def _string_list(value: object, pattern: re.Pattern[str], where: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or pattern.fullmatch(item) is None for item in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError(f"{where} must be a non-empty list of unique valid names")
    return tuple(value)


_RATE_LIMIT_REQUIRED = frozenset({"requests_per_minute", "burst"})
_RATE_LIMIT_OPTIONAL = frozenset({"max_concurrent", "tokens_per_minute", "token_burst"})


def _parse_rate_limit(value: object, where: str) -> PrincipalRateLimit:
    if (
        not isinstance(value, dict)
        or not _RATE_LIMIT_REQUIRED <= set(value)
        or not set(value) <= _RATE_LIMIT_REQUIRED | _RATE_LIMIT_OPTIONAL
        or any(type(number) is not int or number <= 0 for number in value.values())
    ):
        raise ValueError(
            f"{where}.rate_limit must contain positive integers requests_per_minute and burst, "
            "and may add positive integers max_concurrent, tokens_per_minute and token_burst"
        )
    if "token_burst" in value and "tokens_per_minute" not in value:
        raise ValueError(f"{where}.rate_limit.token_burst requires tokens_per_minute")
    return PrincipalRateLimit(
        value["requests_per_minute"],
        value["burst"],
        max_concurrent=value.get("max_concurrent"),
        tokens_per_minute=value.get("tokens_per_minute"),
        token_burst=value.get("token_burst", value.get("tokens_per_minute")),
    )


def _parse(document: object) -> tuple[str | None, tuple[Principal, ...], tuple[tuple[str, tuple[str, ...]], ...]]:
    if not isinstance(document, dict):
        raise ValueError("auth config must be a JSON object")
    unknown = sorted(document.keys() - _TOP_LEVEL)
    if unknown:
        raise ValueError(f"unknown auth field(s): {', '.join(unknown)}")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
    auth_ref = document.get("auth_ref")
    if auth_ref is not None and (not isinstance(auth_ref, str) or not auth_ref.strip()):
        raise ValueError("auth_ref must be a non-empty string")

    principals_value = document.get("principals")
    if not isinstance(principals_value, list) or not principals_value:
        raise ValueError("principals must be a non-empty list")
    principals: list[Principal] = []
    groups: dict[str, PrincipalRateLimit | None] = {}
    for index, item in enumerate(principals_value):
        where = f"principals[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where} must be an object")
        unknown = sorted(item.keys() - _PRINCIPAL_FIELDS)
        if unknown:
            raise ValueError(f"{where} has unknown field(s): {', '.join(unknown)}")
        principal_id = item.get("principal_id")
        if not isinstance(principal_id, str) or _ID.fullmatch(principal_id) is None:
            raise ValueError(f"{where}.principal_id is invalid")
        roles = _string_list(item.get("roles"), _ROLE, f"{where}.roles")
        digest = item.get("token_sha256")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise ValueError(f"{where}.token_sha256 must be 64 lowercase hex characters")
        allowed_models: tuple[str, ...] | None = None
        if "allowed_models" in item:
            models = item["allowed_models"]
            if (
                not isinstance(models, list)
                or not models
                or any(not isinstance(model, str) or not model.strip() for model in models)
            ):
                raise ValueError(f"{where}.allowed_models must be a non-empty list of strings")
            allowed_models = tuple(models)
        tools = None
        if "allowed_tools" in item:
            raw = item["allowed_tools"]
            tools = () if raw == [] else _string_list(raw, re.compile(r"[A-Za-z0-9_-]{1,64}"), f"{where}.allowed_tools")
        output = item.get("max_output_tokens")
        if "max_output_tokens" in item and (type(output) is not int or output <= 0):
            raise ValueError(f"{where}.max_output_tokens must be a positive integer")
        disabled = item.get("disabled", False)
        if not isinstance(disabled, bool):
            raise ValueError(f"{where}.disabled must be a boolean")
        rate_limit = _parse_rate_limit(item["rate_limit"], where) if "rate_limit" in item else None
        group = item.get("group_id")
        if "group_id" in item and (not isinstance(group, str) or _ID.fullmatch(group) is None):
            raise ValueError(f"{where}.group_id is invalid")
        shared = None
        if "shared_rate_limit" in item:
            if not group:
                raise ValueError(f"{where}.shared_rate_limit requires group_id")
            shared = _parse_rate_limit(item["shared_rate_limit"], where + ".shared")
        if group and groups.setdefault(group, shared) != shared:
            raise ValueError("group members must agree on shared_rate_limit")
        service_class = item.get("service_class", "standard")
        if not isinstance(service_class, str) or service_class not in SERVICE_CLASSES:
            raise ValueError(f"{where}.service_class must be interactive, standard, or batch")
        principals.append(
            Principal(principal_id, roles, digest, allowed_models, disabled, rate_limit, service_class, tools, output,
                      group_id=group, shared_rate_limit=shared)
        )
    ids = [principal.principal_id for principal in principals]
    if len(ids) != len(set(ids)):
        raise ValueError("principal_id values must be unique")
    digests = [principal.token_sha256 for principal in principals]
    if len(digests) != len(set(digests)):
        raise ValueError("token_sha256 values must be unique")

    route_value = document.get("route_roles")
    if route_value is None:
        route_roles = dict(DEFAULT_ROUTE_ROLES)
    else:
        if not isinstance(route_value, dict) or not route_value:
            raise ValueError("route_roles must be a non-empty object")
        route_roles = {}
        for route, roles in route_value.items():
            if route not in PROTECTED_ROUTES:
                raise ValueError(f"route_roles key {route!r} is not a protectable route")
            route_roles[route] = _string_list(roles, _ROLE, f"route_roles.{route}")
        # The chat route must be listed so it is never left open silently.
        missing = sorted(REQUIRED_ROUTES - route_roles.keys())
        if missing:
            raise ValueError(f"route_roles must cover: {', '.join(missing)}")
        # Configs written before /v1/completions existed keep working: that
        # route stays protected with its default inference role.
        route_roles.setdefault(COMPLETIONS_ROUTE, DEFAULT_ROUTE_ROLES[COMPLETIONS_ROUTE])
        if EVIDENCE_EXPORT_ROUTE in route_roles:
            readers = route_roles.get(READ_API_ROUTE)
            if not readers or set(readers).intersection(route_roles[EVIDENCE_EXPORT_ROUTE]):
                raise ValueError("evidence export requires separate read API and export roles")
    return auth_ref, tuple(principals), tuple(sorted(route_roles.items()))


def _file_generation(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class AuthConfigReader:
    """Read the current file generation at each auth check, following Secret volume links."""

    def __init__(self, path: str | Path | None, *, require_read_role: bool = False) -> None:
        self._path = str(path) if path is not None else None
        self._require_read_role = require_read_role
        self._lock = Lock()
        self._generation: tuple[int, int, int, int, int] | None = None
        self._state = not_configured()

    def current(self) -> AuthState:
        path = self._path
        if path is None:
            return self._state
        with self._lock:
            try:
                with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as source:
                    info = os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise OSError("auth config must be a regular file")
                    generation = _file_generation(info)
                    if generation == self._generation:
                        return self._state
                    raw = source.read()
                    if generation != _file_generation(os.fstat(source.fileno())):
                        raise OSError("auth config changed during read")
            except FileNotFoundError:
                self._generation = None
                self._state = _error(path, _utc_now(), "AUTH_CONFIG_NOT_FOUND", "auth config not found")
            except OSError as error:
                self._generation = None
                self._state = _error(
                    path, _utc_now(), "AUTH_CONFIG_READ_ERROR", f"could not read auth config: {type(error).__name__}"
                )
            else:
                self._state = _parse_auth_bytes(path, raw)
                if self._require_read_role and self._state.state == "ok" and not self._state.read_api_protected:
                    self._state = _error(path, _utc_now(), "AUTH_READ_ROLE_REQUIRED", "configure roles for GET /api/*")
                self._generation = generation
            return self._state


def load_auth(path: str | Path | None) -> AuthState:
    """Load the auth config once. Any problem becomes an error state (fail closed)."""

    return AuthConfigReader(path).current()


def _parse_auth_bytes(path_text: str, raw: bytes) -> AuthState:
    loaded_at = _utc_now()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except DuplicateKeyError as error:
        return _error(path_text, loaded_at, "DUPLICATE_KEY", str(error), digest)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return _error(path_text, loaded_at, "MALFORMED_JSON", "auth config is not valid JSON", digest)
    try:
        auth_ref, principals, route_roles = _parse(document)
    except ValueError as error:
        return _error(path_text, loaded_at, "INVALID_AUTH_CONFIG", str(error), digest)
    return AuthState(
        "ok",
        path_text,
        digest,
        loaded_at,
        auth_ref=auth_ref,
        principals=principals,
        route_roles=route_roles,
    )

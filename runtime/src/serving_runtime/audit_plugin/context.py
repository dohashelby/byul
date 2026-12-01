"""Shared request-ID context and version constants for the engine audit plugin."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from typing import Iterator


AUDIT_SCHEMA_VERSION = "engine-audit-span/1.0"
PLUGIN_VERSION = "0.1.0"
_CURRENT_REQUEST_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "byul_audit_request_id", default=None
)


def current_request_id() -> str | None:
    return _CURRENT_REQUEST_ID.get()


def gateway_request_id(request_id: str | None) -> str | None:
    if not request_id:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if request_id.startswith(prefix):
            return request_id[len(prefix) :]
    return request_id


@contextmanager
def request_context(request_id: str | None) -> Iterator[None]:
    """Bind a request_id into the current async/thread execution context."""
    token = _CURRENT_REQUEST_ID.set(request_id)
    try:
        yield
    finally:
        _CURRENT_REQUEST_ID.reset(token)

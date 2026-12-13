"""Fixed HMAC envelope for caller-owned original documents.

The key is supplied by the caller and never stored or serialized. Verification
proves only that the exact canonical bytes were authenticated with that key; it
does not establish the holder's organizational authority, a live execution, or
an independent clock. Callers keep those facts as separate field inputs.
"""
from __future__ import annotations

import hmac
import re

from guard.models import canonical_json, sha256_hex

SCHEME = "hmac-sha256"
_FIELDS = {"schema", "scheme", "key_sha256", "scope_sha256", "signature_sha256"}
_SHA = re.compile(r"[0-9a-f]{64}")


def digest(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _key(value):
    if type(value) is not bytes or not 32 <= len(value) <= 64:
        raise ValueError("ORIGINAL_AUTHENTICATION_KEY_INVALID")
    return value


def sign_scope(scope, key, *, schema):
    """Build one authentication document for the exact canonical scope."""
    if type(scope) is not dict or not scope or type(schema) is not str or not schema:
        raise ValueError("ORIGINAL_AUTHENTICATION_SCOPE_INVALID")
    key = _key(key)
    raw = canonical_json(scope)
    return {"schema": schema, "scheme": SCHEME, "key_sha256": sha256_hex(key),
            "scope_sha256": sha256_hex(raw),
            "signature_sha256": hmac.new(key, raw, "sha256").hexdigest()}


def verify_scope(scope, authentication, key, *, schema):
    """Verify the exact scope bytes, key identity and fixed scheme."""
    if type(scope) is not dict or not scope:
        raise ValueError("ORIGINAL_AUTHENTICATION_SCOPE_INVALID")
    if (type(authentication) is not dict or set(authentication) != _FIELDS
            or authentication["schema"] != schema or authentication["scheme"] != SCHEME
            or any(not digest(authentication[k]) for k in ("key_sha256", "scope_sha256", "signature_sha256"))):
        raise ValueError("ORIGINAL_AUTHENTICATION_INVALID")
    key = _key(key)
    raw = canonical_json(scope)
    if (sha256_hex(key) != authentication["key_sha256"]
            or sha256_hex(raw) != authentication["scope_sha256"]
            or not hmac.compare_digest(hmac.new(key, raw, "sha256").hexdigest(),
                                       authentication["signature_sha256"])):
        raise ValueError("ORIGINAL_AUTHENTICATION_MISMATCH")
    return dict(authentication)


def scoped(value, *, schema, authentication_key="authentication"):
    """Split a fixed document into its signed scope and authentication envelope."""
    if type(value) is not dict or value.get("schema") != schema or authentication_key not in value:
        raise ValueError("ORIGINAL_AUTHENTICATION_DOCUMENT_INVALID")
    authentication = value[authentication_key]
    scope = {key: item for key, item in value.items() if key != authentication_key}
    scope["schema"] = schema
    return scope, authentication


__all__ = ["SCHEME", "digest", "sign_scope", "verify_scope", "scoped"]

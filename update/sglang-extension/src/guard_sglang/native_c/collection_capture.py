"""Internal actual-collector capability result, never a JSON declaration.

No issuer is implemented here. Main must check the current owner, process,
source, scope, original bytes and channel before returning this object from
an approved code callback. CPU fixtures do not provide that authority.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from ..obs11_notice_contract import _clock, _process


@dataclass(frozen=True)
class VerifiedCapture:
    scope_sha256: str
    role: str
    originals_sha256: frozenset[str]
    process_identity_sha256: str
    boot_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


def _stamp(value):
    try:
        date = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if date.tzinfo is None: raise ValueError
        elapsed = date - datetime(1970, 1, 1, tzinfo=timezone.utc)
        return elapsed.days * 86400000 + elapsed.seconds * 1000 + elapsed.microseconds // 1000
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise ValueError('C_OBS11_WITNESS_BINDING_INVALID') from None

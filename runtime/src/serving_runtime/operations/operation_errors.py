"""Operation rejections and safe error reporting."""

from __future__ import annotations

from datetime import datetime, timezone
import re


ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
REQUIRED_ROLES = {"gateway_policy", "policy_approvals", "target", "enforcement_intent"}


class Rejected(ValueError):
    def __init__(self, code, observed=None, reason_code=None):
        super().__init__(code)
        self.observed = observed
        self.reason_code = reason_code


class RestoreReported(RuntimeError):
    """Privileged helper reports restoration; local Gateway must still verify it."""


def reject(code, observed=None, *, reason_code=None):
    raise Rejected(code, observed, reason_code)


def now():
    return datetime.now(timezone.utc).isoformat()

"""Optional Platform-backed grants and admission. No local fallback on network failure."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import hmac
from http.client import HTTPException
import math
import os
import re
from threading import Lock, Thread, local
from time import monotonic
from uuid import uuid4

from serving_runtime.common.clock import utc_now
from .auth import AuthState, _error, _parse_auth_bytes


DOMAIN = b"byul-gateway-verifier-v1"
REFRESH_AFTER = 0.15
MAX_AGE = 0.5


def verification_key(credential: str) -> bytes:
    return hmac.digest(credential.encode("ascii"), DOMAIN, "sha256")


def verifier(key: bytes, digest: str) -> str:
    return hmac.digest(key, digest.encode("ascii"), "sha256").hex()


@dataclass(frozen=True)
class RemoteState(AuthState):
    key: bytes = field(default=b"", repr=False, compare=False)

    def credential_digest(self, token):
        return verifier(self.key, super().credential_digest(token))


class RemoteBudget:
    shared = True

    @classmethod
    def configured(cls, config, deadline):
        fields = ("BYUL_GATEWAY_PLATFORM_URL", "BYUL_GATEWAY_TOKEN_FILE",
                  "BYUL_GATEWAY_SERVER_ID", "BYUL_GATEWAY_PLATFORM_CA")
        if not any(key in os.environ for key in fields):
            return None
        url, token, server, ca = (os.environ.get(key) for key in fields)
        if (not url or not token or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", server or "")
                or "BYUL_SHARED_BUDGET_DIR" in os.environ):
            raise ValueError("configure exactly one Gateway budget authority with URL, token file and server ID")
        from serving_runtime.common.platform_client import PlatformClient

        client = PlatformClient(url, token, ca)
        return cls(client, server, deadline, config.fair_queue_wait_s)

    def __init__(self, client, server, deadline, queue_wait):
        self.client = client
        self.path = "/gateways/" + server
        self.key = client.derive_key(DOMAIN)
        self._refresh = Lock()
        self._cached = (-math.inf, self._unavailable())
        # The central clock starts the lease before a Gateway waits for its slot.
        self.lifetime = math.ceil(deadline + queue_wait) + 10
        if not 10 <= self.lifetime <= 3670:
            raise ValueError("remote admission lifetime exceeds the supported deadline")
        self.active = local()

    @staticmethod
    def _unavailable():
        return _error("platform", utc_now(), "AUTH_CONFIG_READ_ERROR", "Platform authentication unavailable")

    def _load(self):
        try:
            raw = self.client.request(self.path + "/snapshot", binary=True, timeout=MAX_AGE)
            state = _parse_auth_bytes("platform", raw)
            if state.state == "ok" and state.read_api_protected:
                values = vars(state).copy()
                values["principals"] = tuple(replace(p, remote_generation=state.sha256) for p in state.principals)
                return RemoteState(**values, key=self.key)
        except (OSError, HTTPException, ValueError, TypeError, KeyError):
            pass
        return self._unavailable()

    def _publish(self):
        # Count network time against the grant, even if the response arrived late.
        start = monotonic()
        state = self._load()
        if monotonic() - start >= MAX_AGE:
            state = self._unavailable()
        self._cached = start, state
        return state

    def _background(self):
        try:
            self._publish()
        finally:
            self._refresh.release()

    def stream_state(self):
        # The relay watchdog must never wait for network I/O or a concurrent reader.
        start, state = self._cached
        if monotonic() - start >= REFRESH_AFTER and self._refresh.acquire(False):
            try:
                if self._cached[0] == start:
                    Thread(target=self._background, daemon=True).start()
                else:
                    self._refresh.release()
            except RuntimeError:
                self._refresh.release()
                return self._unavailable()
        start, state = self._cached
        return state if monotonic() - start < MAX_AGE else self._unavailable()

    def current(self):
        if not self._refresh.acquire(timeout=MAX_AGE):
            return self._unavailable()
        try:
            start, state = self._cached
            return state if monotonic() - start < REFRESH_AFTER else self._publish()
        finally:
            self._refresh.release()

    def change(self, principal, operation, amount=0):
        # The current HTTP handler owns the admission, metering, refund and
        # release. A lost reply never causes a retry with a new reservation.
        if principal is None:
            return None
        if operation == "reserve":
            self.active.ticket = uuid4().hex
        ticket = getattr(self.active, "ticket", None)
        if not ticket or not principal.remote_generation:
            return "budget_unavailable", 1
        if operation == "tokens" and amount < 0:
            operation, amount = "refund", -amount
        try:
            result = self.client.request(self.path + "/admission", {
                "ticket": ticket, "principal": principal.principal_id, "version": principal.remote_generation,
                "operation": operation, "amount": amount, "lifetime": self.lifetime,
            }, timeout=2)
            if result == {"accepted": True, "ticket": ticket}:
                return None
            if (isinstance(result, dict) and result.get("ticket") == ticket
                    and result.get("reason") in {"principal_rate_limit", "principal_token_budget",
                        "principal_max_concurrent", "group_rate_limit", "group_token_budget", "group_max_concurrent"}
                    and type(result.get("retry_after")) is int and result["retry_after"] > 0):
                return result["reason"], result["retry_after"]
        except (OSError, HTTPException, ValueError, TypeError, KeyError):
            pass
        finally:
            if operation in {"release", "cancel"}:
                self.active.ticket = None
        return "budget_unavailable", 1

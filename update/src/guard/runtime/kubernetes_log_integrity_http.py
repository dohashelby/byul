"""OBS-09 transport for a reviewed native log profile whose request carrier is another body field (2026-12-18).

`kubernetes_http.KubernetesHTTP._log_integrity_request` admits only the fixed one-token completion with
the seven body `request_id` trials. A release whose reviewed native log contract names another body
field as the engine's request ID (SGLang `rid`, `adapters/assets/sglang_native_log_contract_rows.json`)
declares that field once with `declare_log_carrier`. Each request must then carry the trial ID in that
field and no `request_id`; a copy with the carrier renamed to `request_id` runs the unchanged legacy
check, and the original request is sent.

Without a declaration this class is the legacy transport. `kubernetes_http.py` itself is not modified:
its bytes are part of the reviewed collector identity and producer registration inputs.
"""
from __future__ import annotations

from copy import deepcopy
import re

from . import kubernetes_http
from .kubernetes_http import LOG_INTEGRITY_PROFILE, KubernetesBindingError

LEGACY_CARRIER = "request_id"
_FIELD = re.compile(r"[a-z][a-z_]{0,31}")
# Fields of the legacy closed body; a carrier may not reuse any of them.
_RESERVED = frozenset({"model", "prompt", "max_tokens", "temperature"})


class KubernetesLogIntegrityHTTP(kubernetes_http.KubernetesHTTP):
    """`KubernetesHTTP` whose OBS-09 request check also admits one declared body carrier."""

    _log_carrier = LEGACY_CARRIER
    _log_carrier_declared = False

    def declare_log_carrier(self, field):
        """Admit `field` as the trial ID carrier instead of `request_id`; once, OBS-09 profile only."""
        if (getattr(self, "profile", None) != LOG_INTEGRITY_PROFILE or self._log_carrier_declared
                or type(field) is not str or _FIELD.fullmatch(field) is None or field in _RESERVED):
            raise KubernetesBindingError()
        self._log_carrier, self._log_carrier_declared = field, True

    def _log_integrity_request(self, request):
        field = self._log_carrier
        if field == LEGACY_CARRIER:
            return super()._log_integrity_request(request)
        try:
            body = request["body"]
            if type(body) is not dict or field not in body or LEGACY_CARRIER in body:
                raise ValueError
            legacy = deepcopy(request)
            legacy["body"][LEGACY_CARRIER] = legacy["body"].pop(field)
        except (KeyError, TypeError, ValueError):
            raise KubernetesBindingError() from None
        return super()._log_integrity_request(legacy)

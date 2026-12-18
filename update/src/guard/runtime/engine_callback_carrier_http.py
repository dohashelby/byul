"""Engine-callback transport for a release whose request carrier is body data (2026-12-18, SGLang).

The legacy engine-callback request shape (`kubernetes_http.KubernetesHTTP._engine_callback_request`) is a
closed allowlist that only checks a request before it is sent. A release whose prepared callback session names
a request carrier (`collectors.engine_callbacks.request_carrier`: the body field the engine keeps as its request
id, and the body field of its own per-request restriction) sends two more body fields. This subclass checks
them strictly and then runs the unchanged legacy check on a copy in the legacy shape:

- the carrier field must equal the request's own `X-Request-Id` tag (the same `byul-cb-<hex>` the legacy check
  pins), so no other value can reach the engine's request id;
- the restriction field must be exactly the carrier's per-token value for a non-empty set of token IDs, which
  the copy turns back into `allowed_token_ids` for the legacy bounds check.

The original request is then sent unchanged. `kubernetes_http.py` itself is not modified: its bytes are part of
the reviewed collector identity. Without a carrier the class is not used (the vLLM path keeps its transport).
"""
from __future__ import annotations

from copy import deepcopy
import math
import re

from .engine_http import KubernetesBindingError, KubernetesHTTP

_FIELD = re.compile(r"[a-z][a-z_]{0,31}")
# Fields of the legacy closed shape; a carrier may not reuse any of them.
_LEGACY_FIELDS = frozenset({"model", "messages", "max_tokens", "temperature", "stream", "cache_salt", "allowed_token_ids"})


def validate_carrier(carrier):
    """The carrier {tag_body_field, allowed_token_ids: {field, bias}} or KubernetesBindingError."""
    try:
        restriction = carrier["allowed_token_ids"]
        field, restricted, bias = carrier["tag_body_field"], restriction["field"], restriction["bias"]
        if (type(field) is not str or _FIELD.fullmatch(field) is None or field in _LEGACY_FIELDS
                or type(restricted) is not str or _FIELD.fullmatch(restricted) is None or restricted in _LEGACY_FIELDS
                or restricted == field or type(bias) not in (int, float) or isinstance(bias, bool)
                or not math.isfinite(bias)):
            raise ValueError
        return {"tag_body_field": field, "allowed_token_ids": {"field": restricted, "bias": bias}}
    except (KeyError, TypeError, ValueError):
        raise KubernetesBindingError() from None


class KubernetesCarrierHTTP(KubernetesHTTP):
    """`KubernetesHTTP` for one callback session whose engine takes the tag and the restriction in the body."""

    def __init__(self, target, env, *, carrier, **kwargs):
        self.carrier = validate_carrier(carrier)
        super().__init__(target, env, **kwargs)

    def _engine_callback_request(self, request):
        try:
            body, tag = request["body"], request["headers"]["X-Request-Id"]
            field = self.carrier["tag_body_field"]
            restriction = self.carrier["allowed_token_ids"]
            if type(body) is not dict or body.get(field) != tag or "allowed_token_ids" in body:
                raise ValueError
            legacy = deepcopy(request)
            del legacy["body"][field]
            if restriction["field"] in body:
                values = body[restriction["field"]]
                if (type(values) is not dict or not values
                        or any(type(key) is not str or not key.isascii() or not key.isdigit() or len(key) > 9
                               or type(value) is not type(restriction["bias"]) or value != restriction["bias"]
                               for key, value in values.items())):
                    raise ValueError
                del legacy["body"][restriction["field"]]
                legacy["body"]["allowed_token_ids"] = [int(key) for key in values]
        except (KeyError, TypeError, ValueError):
            raise KubernetesBindingError() from None
        return super()._engine_callback_request(legacy)

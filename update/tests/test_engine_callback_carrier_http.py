"""Engine-callback transport with a body request carrier (2026-12-18, SGLang REQ-17/18).

The legacy closed request check stays the judge of the request shape; the carrier fields are checked strictly
and removed (or turned back into `allowed_token_ids`) on a copy before it. CPU only: no kubectl, no engine.
"""
from __future__ import annotations

from copy import deepcopy

import pytest

from guard.runtime.engine_callback_carrier_http import KubernetesCarrierHTTP, validate_carrier
from guard.runtime.engine_http import KubernetesBindingError

TAG = "byul-cb-" + "0123456789abcdef" * 2
CARRIER = {"tag_body_field": "rid", "allowed_token_ids": {"field": "logit_bias", "bias": 100.0}}


def transport():
    item = object.__new__(KubernetesCarrierHTTP)  # The shape check reads no binding.
    item.carrier = validate_carrier(CARRIER)
    return item


def request(**body):
    value = {"model": "EXAMPLE-model", "messages": [{"role": "user", "content": "EXAMPLE nonce tell me"}],
             "max_tokens": 4, "temperature": 0, "stream": False, "rid": TAG, **body}
    return {"id": "cb-0003", "mode": "json", "method": "POST", "url": "http://engine:8000/v1/chat/completions",
            "headers": {"X-Request-Id": TAG}, "body": value}


def test_the_carrier_request_passes_the_legacy_shape_and_is_sent_unchanged():
    item, sent = transport(), request(logit_bias={"5": 100.0})
    before = deepcopy(sent)
    assert item._engine_callback_request(sent) is None
    assert sent == before  # The check runs on a copy; the original body (rid, logit_bias) is what goes out.
    assert transport()._engine_callback_request(request()) is None  # No restriction: the tag only.


@pytest.mark.parametrize("change", [
    {"rid": "byul-cb-" + "f" * 32},          # another tag than the header's
    {"rid": None},                            # carrier field missing its value
    {"logit_bias": {"5": 50.0}},              # not the carrier's fixed bias
    {"logit_bias": {}},                       # empty restriction
    {"logit_bias": {"-5": 100.0}},            # not a token ID
    {"logit_bias": {"5": 100}},               # another value type than the carrier's
    {"allowed_token_ids": [5]},               # the legacy field next to the carrier
    {"echo": True},                           # anything else the legacy shape refuses
])
def test_anything_beyond_the_carrier_fields_is_refused(change):
    sent = request(**change)
    if change.get("rid", "") is None:
        del sent["body"]["rid"]
    with pytest.raises(KubernetesBindingError):
        transport()._engine_callback_request(sent)


@pytest.mark.parametrize("carrier", [
    {"tag_body_field": "model", "allowed_token_ids": {"field": "logit_bias", "bias": 100.0}},
    {"tag_body_field": "rid", "allowed_token_ids": {"field": "rid", "bias": 100.0}},
    {"tag_body_field": "rid", "allowed_token_ids": {"field": "allowed_token_ids", "bias": 100.0}},
    {"tag_body_field": "Rid", "allowed_token_ids": {"field": "logit_bias", "bias": 100.0}},
    {"tag_body_field": "rid", "allowed_token_ids": {"field": "logit_bias", "bias": float("inf")}},
    {"tag_body_field": "rid", "allowed_token_ids": {"field": "logit_bias", "bias": True}},
    {"tag_body_field": "rid"},
])
def test_a_malformed_carrier_is_refused(carrier):
    with pytest.raises(KubernetesBindingError):
        validate_carrier(carrier)

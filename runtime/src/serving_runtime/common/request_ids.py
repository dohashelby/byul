"""Validation for request identifiers shared by relay and observation."""

import re


_VLLM_REQUEST_TAG = "byul-cb-"
_HEX_REQUEST_ID = re.compile(r"[0-9a-f]{32}")


def upstream_request_id(kind: str, request_id: str) -> str:
    """Use the UPDATE callback tag for vLLM native IDs."""
    if kind == "vllm" and _HEX_REQUEST_ID.fullmatch(request_id):
        return _VLLM_REQUEST_TAG + request_id
    return request_id


def vllm_gateway_id(upstream_id: str | None) -> str | None:
    """Recover an ID only from the Gateway's vLLM tag."""
    if upstream_id is None or not upstream_id.startswith(_VLLM_REQUEST_TAG):
        return None
    request_id = upstream_id.removeprefix(_VLLM_REQUEST_TAG)
    return request_id if _HEX_REQUEST_ID.fullmatch(request_id) else None


def validated_sglang_response_rid(value: object) -> str | None:
    """Return an opaque SGLang response correlation ID."""
    return value if isinstance(value, str) and _HEX_REQUEST_ID.fullmatch(value) else None

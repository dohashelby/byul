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


def tagged_vllm_batch_id(request_id: str) -> str | None:
    """Recover the upstream ID from vLLM core IDs, including prefixless batch records."""
    if request_id.startswith(("chatcmpl-", "cmpl-")):
        request_id = request_id.split("-", 1)[1]
    core = re.fullmatch(r"(.+)-[0-9a-fA-F]{8}", request_id)
    upstream = core[1] if core else request_id
    return upstream if vllm_gateway_id(upstream) else None


def validated_sglang_response_rid(value: object) -> str | None:
    """Return an opaque SGLang response correlation ID."""
    return value if isinstance(value, str) and _HEX_REQUEST_ID.fullmatch(value) else None


def sglang_rid_from_gateway_final(record: dict) -> str | None:
    """Read the native ID only from a confirmed SGLang delivery receipt."""
    if record.get("phase") != "final" or record.get("backend_kind") != "sglang":
        return None
    delivery = record.get("delivery")
    if isinstance(delivery, dict) and delivery.get("attempted") is True:
        return validated_sglang_response_rid(delivery.get("sglang_response_rid"))
    return None

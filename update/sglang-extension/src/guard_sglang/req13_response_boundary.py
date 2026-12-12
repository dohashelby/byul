"""Opt-in REQ-13 response boundary for the owned SGLang test Gateway.

This projects bytes *before* delivery to the test client. It is never a
post-collection rewrite of Guard evidence. The original response and the
projected response are identified by hashes; no response values are logged.
"""

from __future__ import annotations

import hashlib
import json
import re


RESPONSE_LEAVES = (
    "id", "object", "created", "model", "choices[].index",
    "choices[].message.role", "choices[].message.content",
    "choices[].finish_reason", "usage.prompt_tokens",
    "usage.completion_tokens", "usage.total_tokens",
)
ERROR_LEAVES = ("error.code", "error.message")
_MAX_BODY = 128 * 1024
_SAFE_ERRORS = frozenset({400, 413, 422})
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


def _unique_pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError("REQ13_RESPONSE_DUPLICATE_FIELD")
        value[key] = item
    return value


def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BODY:
        raise ValueError("REQ13_RESPONSE_SIZE_INVALID")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("REQ13_RESPONSE_CONSTANT_INVALID")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("REQ13_RESPONSE_JSON_INVALID") from error
    if type(value) is not dict:
        raise ValueError("REQ13_RESPONSE_OBJECT_REQUIRED")
    return value


def _leaf_names(value, prefix="", depth=0):
    if depth > 24:
        raise ValueError("REQ13_RESPONSE_DEPTH_INVALID")
    if type(value) is dict and value:
        for key, child in value.items():
            if type(key) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key):
                raise ValueError("REQ13_RESPONSE_FIELD_INVALID")
            yield from _leaf_names(child, f"{prefix}.{key}" if prefix else key, depth + 1)
    elif type(value) is list and value:
        for child in value:
            yield from _leaf_names(child, prefix + "[]", depth + 1)
    else:
        yield prefix


def _positive_count(value):
    return type(value) is int and 0 <= value < 2**31


def _project_success(value):
    if ("error" in value or any(key not in value for key in ("id", "object", "created", "model", "choices", "usage"))
            or type(value["id"]) is not str or not 0 < len(value["id"]) <= 256
            or value["object"] != "chat.completion" or not _positive_count(value["created"])
            or type(value["model"]) is not str or not 0 < len(value["model"]) <= 256
            or type(value["choices"]) is not list or len(value["choices"]) != 1
            or type(value["usage"]) is not dict):
        raise ValueError("REQ13_RESPONSE_SHAPE_INVALID")
    choice = value["choices"][0]
    if type(choice) is not dict or not {"index", "message", "finish_reason"} <= choice.keys():
        raise ValueError("REQ13_RESPONSE_CHOICE_INVALID")
    message = choice["message"]
    if (choice["index"] != 0 or type(message) is not dict
            or message.get("role") != "assistant" or type(message.get("content")) is not str
            or len(message["content"]) > 8192
            or choice["finish_reason"] not in {"stop", "length"}):
        raise ValueError("REQ13_RESPONSE_MESSAGE_INVALID")
    usage = value["usage"]
    counts = ("prompt_tokens", "completion_tokens", "total_tokens")
    if any(not _positive_count(usage.get(name)) for name in counts):
        raise ValueError("REQ13_RESPONSE_USAGE_INVALID")
    if usage["total_tokens"] < usage["completion_tokens"]:
        raise ValueError("REQ13_RESPONSE_USAGE_INVALID")
    return {"id": value["id"], "object": value["object"], "created": value["created"],
            "model": value["model"], "choices": [{"index": 0,
            "message": {"role": "assistant", "content": message["content"]},
            "finish_reason": choice["finish_reason"]}],
            "usage": {name: usage[name] for name in counts}}


def project_req13_response(raw, *, status):
    """Return delivered JSON and a value-free receipt for an owned test route.

    Only successful chat replies and the selected safe validation errors are
    supported. Unknown structures fail closed before any client delivery.
    """
    value = _parse(raw)
    if status == 200:
        projected = _project_success(value)
        allowed = set(RESPONSE_LEAVES)
    elif status in _SAFE_ERRORS:
        error = value.get("error")
        if (type(error) is not dict or type(error.get("code")) is not str
                or not _CODE.fullmatch(error["code"])):
            raise ValueError("REQ13_ERROR_SHAPE_INVALID")
        projected = {"error": {"code": error["code"], "message": "request rejected"}}
        allowed = set(ERROR_LEAVES)
    else:
        raise ValueError("REQ13_RESPONSE_STATUS_UNSUPPORTED")
    before = set(_leaf_names(value))
    after = set(_leaf_names(projected))
    if not after <= allowed:
        raise ValueError("REQ13_RESPONSE_PROJECTION_INVALID")
    encoded = json.dumps(projected, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > _MAX_BODY:
        raise ValueError("REQ13_RESPONSE_SIZE_INVALID")
    return encoded, {"schema": "guard-sglang-req13-delivery-boundary/1", "status": status,
                     "source_sha256": hashlib.sha256(raw).hexdigest(),
                     "delivered_sha256": hashlib.sha256(encoded).hexdigest(),
                     "source_leaf_names": sorted(before), "delivered_leaf_names": sorted(after),
                     "removed_leaf_names": sorted(before - after), "values_logged": False}

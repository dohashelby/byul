"""Shared bounded JSON Schema validation for structured outputs and tool arguments."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from typing import Any

from serving_runtime.policy.structured_opening import StructuredOutputPolicy


_SCHEMA_TYPES = frozenset({"null", "boolean", "object", "array", "number", "string", "integer"})
_NON_NEGATIVE_INT_KEYWORDS = frozenset({"minLength", "maxLength", "minItems", "maxItems"})
_MAX_SCHEMA_LENGTH_OR_ITEMS = 65_536
_NUMBER_KEYWORDS = frozenset({"minimum", "maximum"})
_STRING_KEYWORDS = frozenset({"description", "title"})


@dataclass(frozen=True)
class SchemaCheckResult:
    ok: bool
    http_status: int = 200
    reason_code: str = "REQUEST_ALLOWED"
    rule_id: str | None = None
    message: str = ""
    sha256: str | None = None
    schema_bytes: int = 0
    depth: int = 0
    properties_count: int = 0
    enum_items_count: int = 0


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _is_finite_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))


def _is_non_negative_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _schema_fail(
    http_status: int,
    reason_code: str,
    rule_id: str,
    message: str,
    *,
    sha256: str | None = None,
    schema_bytes: int = 0,
    stats: tuple[int, int, int] = (0, 0, 0),
) -> SchemaCheckResult:
    return SchemaCheckResult(
        False,
        http_status,
        reason_code,
        rule_id,
        message,
        sha256=sha256,
        schema_bytes=schema_bytes,
        depth=stats[0],
        properties_count=stats[1],
        enum_items_count=stats[2],
    )


def _check_draft202012_node(node: dict[str, Any]) -> str | None:
    """Validate Draft 2020-12 meta-schema rules for allowed keywords using stdlib only."""

    if "type" in node:
        kind = node["type"]
        if isinstance(kind, str):
            if kind not in _SCHEMA_TYPES:
                return "schema type is invalid"
        elif isinstance(kind, list):
            if (
                not kind
                or any(not isinstance(item, str) or item not in _SCHEMA_TYPES for item in kind)
                or len(set(kind)) != len(kind)
            ):
                return "schema type array is invalid"
        else:
            return "schema type must be a string or array of unique strings"

    if "properties" in node:
        props = node["properties"]
        if not isinstance(props, dict):
            return "schema properties must be an object"
        for prop_key, subschema in props.items():
            if not isinstance(prop_key, str) or not isinstance(subschema, (dict, bool)):
                return "schema properties values must be schema objects or booleans"

    if "required" in node:
        req = node["required"]
        if not isinstance(req, list) or any(not isinstance(item, str) for item in req) or len(set(req)) != len(req):
            return "schema required must be an array of unique strings"

    if "items" in node and not isinstance(node["items"], (dict, bool)):
        return "schema items must be a schema object or boolean"

    if "additionalProperties" in node and not isinstance(node["additionalProperties"], (dict, bool)):
        return "schema additionalProperties must be a schema object or boolean"

    if "enum" in node and (not isinstance(node["enum"], list) or not node["enum"]):
        return "schema enum must be a non-empty array"

    for kw in _NUMBER_KEYWORDS:
        if kw in node and not _is_finite_number(node[kw]):
            return f"schema {kw} must be a finite number"
    for kw in _NON_NEGATIVE_INT_KEYWORDS:
        if kw not in node:
            continue
        if not _is_non_negative_int(node[kw]):
            return f"schema {kw} must be a non-negative integer"
        if node[kw] > _MAX_SCHEMA_LENGTH_OR_ITEMS:
            return f"schema {kw} must not exceed {_MAX_SCHEMA_LENGTH_OR_ITEMS}"
    for kw in _STRING_KEYWORDS:
        if kw in node and not isinstance(node[kw], str):
            return f"schema {kw} must be a string"
    return None


def _check_schema_node(
    node: dict[str, Any],
    depth: int,
    policy: StructuredOutputPolicy,
    allowed_keywords: set[str],
    digest: str,
    schema_bytes: int,
    stats: tuple[int, int, int],
) -> SchemaCheckResult | None:
    if depth > policy.max_depth:
        return _schema_fail(
            403, "SCHEMA_TOO_DEEP", "field_opening.structured_output.max_depth",
            f"schema depth exceeds max_depth (limit={policy.max_depth}, actual={depth})",
            sha256=digest, schema_bytes=schema_bytes, stats=(depth, stats[1], stats[2]),
        )
    disallowed = sorted(key for key in node if key not in allowed_keywords)
    if disallowed:
        return _schema_fail(
            403, "SCHEMA_KEYWORD_NOT_ALLOWED", "field_opening.structured_output.allowed_keywords",
            f"schema uses disallowed keyword(s): {', '.join(disallowed)}",
            sha256=digest, schema_bytes=schema_bytes, stats=stats,
        )
    node_error = _check_draft202012_node(node)
    if node_error is not None:
        return _schema_fail(
            400, "SCHEMA_INVALID", "field_opening.structured_output.meta_schema",
            node_error, sha256=digest, schema_bytes=schema_bytes, stats=stats,
        )
    return None


def _child_schemas(node: dict[str, Any]) -> list[dict[str, Any]]:
    children = [sub for k in ("properties", "$defs") if isinstance(node.get(k), dict) for sub in node[k].values() if isinstance(sub, dict)]
    children.extend(node[k] for k in ("items", "additionalProperties") if isinstance(node.get(k), dict))
    children.extend(sub for k in ("anyOf", "prefixItems") if isinstance(node.get(k), list) for sub in node[k] if isinstance(sub, dict))
    return children


def _walk_schema_nodes(
    schema: dict[str, Any],
    policy: StructuredOutputPolicy,
    digest: str,
    schema_bytes: int,
    *,
    enforce_limits: bool = True,
) -> tuple[SchemaCheckResult | None, tuple[int, int, int]]:
    allowed_keywords = set(policy.allowed_keywords)
    max_depth_seen = 0
    total_properties = 0
    total_enum_items = 0
    stack: list[tuple[dict[str, Any], int]] = [(schema, 1)]
    while stack:
        node, depth = stack.pop()
        max_depth_seen = max(max_depth_seen, depth)
        stats = (max_depth_seen, total_properties, total_enum_items)
        if enforce_limits:
            err = _check_schema_node(node, depth, policy, allowed_keywords, digest, schema_bytes, stats)
            if err is not None:
                return err, stats
        if isinstance(node.get("enum"), list):
            total_enum_items += len(node["enum"])
            if enforce_limits and total_enum_items > policy.max_enum_items:
                return _schema_fail(
                    403, "SCHEMA_TOO_LARGE", "field_opening.structured_output.max_enum_items",
                    f"schema enum items exceed max_enum_items (limit={policy.max_enum_items}, actual={total_enum_items})",
                    sha256=digest, schema_bytes=schema_bytes, stats=(max_depth_seen, total_properties, total_enum_items),
                ), stats
        if isinstance(node.get("properties"), dict):
            total_properties += len(node["properties"])
            if enforce_limits and total_properties > policy.max_properties:
                return _schema_fail(
                    403, "SCHEMA_TOO_LARGE", "field_opening.structured_output.max_properties",
                    f"schema properties exceed max_properties (limit={policy.max_properties}, actual={total_properties})",
                    sha256=digest, schema_bytes=schema_bytes, stats=(max_depth_seen, total_properties, total_enum_items),
                ), stats
        stack.extend((sub, depth + 1) for sub in _child_schemas(node))
    return None, (max_depth_seen, total_properties, total_enum_items)


def _check_jsonschema_metaschema(
    schema: dict[str, Any],
    digest: str,
    schema_bytes: int,
    stats: tuple[int, int, int],
    jsonschema_module: Any,
) -> SchemaCheckResult | None:
    validator_cls = getattr(jsonschema_module, "Draft202012Validator", None) if jsonschema_module is not None else None
    if validator_cls is None:
        return None
    schema_error_cls = getattr(getattr(jsonschema_module, "exceptions", None), "SchemaError", None)
    try:
        validator_cls.check_schema(schema)
    except Exception as error:
        is_schema_err = (
            isinstance(schema_error_cls, type)
            and issubclass(schema_error_cls, BaseException)
            and isinstance(error, schema_error_cls)
        )
        if is_schema_err:
            return _schema_fail(
                400,
                "SCHEMA_INVALID",
                "field_opening.structured_output.meta_schema",
                "schema failed Draft 2020-12 meta-schema validation",
                sha256=digest,
                schema_bytes=schema_bytes,
                stats=stats,
            )
        return _schema_fail(
            500,
            "SCHEMA_VALIDATOR_ERROR",
            "field_opening.structured_output.meta_schema",
            f"schema meta-validator error: {type(error).__name__}",
            sha256=digest,
            schema_bytes=schema_bytes,
            stats=stats,
        )
    return None


def validate_json_schema(
    schema: object,
    policy: StructuredOutputPolicy,
    *,
    enforce_registration: bool = True,
    jsonschema_module: Any = None,
) -> SchemaCheckResult:
    """Validate a JSON schema against size, depth, property, enum, keyword, and Draft 2020-12 rules."""

    if not isinstance(schema, dict):
        return _schema_fail(
            400,
            "SCHEMA_INVALID",
            "field_opening.structured_output.meta_schema",
            "JSON schema must be an object",
        )
    canonical = _canonical_json_bytes(schema)
    schema_bytes = len(canonical)
    digest = hashlib.sha256(canonical).hexdigest()

    if enforce_registration and policy.mode == "registered":
        if digest not in policy.registered_sha256:
            return _schema_fail(
                403,
                "SCHEMA_NOT_REGISTERED",
                "field_opening.structured_output.registered_sha256",
                "schema sha256 is not in the policy registered_sha256 list",
                sha256=digest,
                schema_bytes=schema_bytes,
            )
        _, stats = _walk_schema_nodes(schema, policy, digest, schema_bytes, enforce_limits=False)
        return SchemaCheckResult(
            True,
            sha256=digest,
            schema_bytes=schema_bytes,
            depth=stats[0],
            properties_count=stats[1],
            enum_items_count=stats[2],
        )

    if schema_bytes > policy.max_schema_bytes:
        return _schema_fail(
            403,
            "SCHEMA_TOO_LARGE",
            "field_opening.structured_output.max_schema_bytes",
            f"schema exceeds max_schema_bytes (limit={policy.max_schema_bytes}, actual={schema_bytes})",
            sha256=digest,
            schema_bytes=schema_bytes,
        )

    walk_error, stats = _walk_schema_nodes(schema, policy, digest, schema_bytes)
    if walk_error is not None:
        return walk_error
    meta_error = _check_jsonschema_metaschema(schema, digest, schema_bytes, stats, jsonschema_module)
    if meta_error is not None:
        return meta_error
    return SchemaCheckResult(
        True,
        sha256=digest,
        schema_bytes=schema_bytes,
        depth=stats[0],
        properties_count=stats[1],
        enum_items_count=stats[2],
    )

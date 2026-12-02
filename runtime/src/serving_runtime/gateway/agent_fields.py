"""Agent-profile request validation, schema pre-validation, and response tool inspection."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any

from serving_runtime.gateway.agent_audit import AuditDigestKey, ObservedToolCall, detect_tool_call_markers, summarize_observed_tool_calls, summarize_tool_messages
from serving_runtime.policy.policy import FieldOpeningPolicy, StructuredOutputPolicy, ToolsOpeningPolicy

try:
    import jsonschema as _jsonschema
except ImportError:  # pragma: no cover - stdlib-only container image path
    _jsonschema = None


_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_MESSAGE_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SCHEMA_TYPES = frozenset({"null", "boolean", "object", "array", "number", "string", "integer"})
_TOOL_ITEM_FIELDS = frozenset({"type", "function"})
_TOOL_FUNCTION_FIELDS = frozenset({"name", "description", "parameters", "strict"})
_TOOL_CALL_FIELDS = frozenset({"id", "type", "function"})
_TOOL_CALL_FUNCTION_FIELDS = frozenset({"name", "arguments"})
_JSON_SCHEMA_WRAPPER_FIELDS = frozenset({"name", "description", "schema", "strict"})
_NON_NEGATIVE_INT_KEYWORDS = frozenset({"minLength", "maxLength", "minItems", "maxItems"})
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


@dataclass(frozen=True)
class AgentValidationResult:
    ok: bool
    result: str = "ALLOWED"
    http_status: int = 200
    reason_code: str = "REQUEST_ALLOWED"
    rule_id: str | None = None
    message: str = ""
    extra_fields: tuple[tuple[str, str], ...] = ()
    tools_meta: dict[str, Any] | None = None
    schema_meta: dict[str, Any] | None = None
    allowed_response_tool_names: frozenset[str] | None = None
    tool_messages_meta: dict[str, Any] | None = None
    tool_call_markers_meta: dict[str, Any] | None = None


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _compact_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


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
        if kw in node and not _is_non_negative_int(node[kw]):
            return f"schema {kw} must be a non-negative integer"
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
) -> SchemaCheckResult | None:
    validator_cls = getattr(_jsonschema, "Draft202012Validator", None) if _jsonschema is not None else None
    if validator_cls is None:
        return None
    schema_error_cls = getattr(getattr(_jsonschema, "exceptions", None), "SchemaError", None)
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
    meta_error = _check_jsonschema_metaschema(schema, digest, schema_bytes, stats)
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


def has_agent_tool_messages(messages: object) -> bool:
    if not isinstance(messages, list):
        return False
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "tool":
            return True
        if message.get("role") == "assistant" and "tool_calls" in message:
            return True
    return False


def _validate_assistant_tool_calls(
    message: dict[str, Any],
    tools_policy: ToolsOpeningPolicy,
) -> tuple[str, int, str, str | None, str] | None:
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
    tool_calls = message["tool_calls"]
    if not isinstance(tool_calls, list) or not tool_calls:
        return ("INVALID", 400, "INVALID_MESSAGES", None, "assistant tool_calls must be a non-empty list")
    if len(tool_calls) > tools_policy.max_tools:
        return (
            "DENIED",
            403,
            "TOOL_COUNT_EXCEEDED",
            "field_opening.tools.max_tools",
            f"assistant tool_calls exceed max_tools (limit={tools_policy.max_tools}, actual={len(tool_calls)})",
        )
    for call in tool_calls:
        if not isinstance(call, dict) or call.keys() - _TOOL_CALL_FIELDS:
            return ("INVALID", 400, "INVALID_MESSAGES", None, "invalid assistant tool_calls entry")
        call_id = call.get("id")
        if not isinstance(call_id, str) or not call_id.strip() or len(call_id) > 128:
            return ("INVALID", 400, "INVALID_MESSAGES", None, "assistant tool_calls id is required")
        if call.get("type") != "function":
            return ("INVALID", 400, "INVALID_MESSAGES", None, "assistant tool_calls type must be function")
        fn = call.get("function")
        if not isinstance(fn, dict) or fn.keys() - _TOOL_CALL_FUNCTION_FIELDS:
            return ("INVALID", 400, "INVALID_MESSAGES", None, "invalid assistant tool_calls function")
        fn_name = fn.get("name")
        if not isinstance(fn_name, str) or _TOOL_NAME_RE.fullmatch(fn_name) is None:
            return ("INVALID", 400, "TOOL_NAME_NOT_ALLOWED", None, "invalid tool name in assistant tool_calls")
        if tools_policy.allowed_tool_names is not None and fn_name not in tools_policy.allowed_tool_names:
            return (
                "DENIED",
                403,
                "TOOL_NAME_NOT_ALLOWED",
                "field_opening.tools.allowed_tool_names",
                f"tool name {fn_name} is not in allowed_tool_names",
            )
        if not isinstance(fn.get("arguments"), str):
            return ("INVALID", 400, "INVALID_MESSAGES", None, "assistant tool_calls arguments must be a string")
    return None


def validate_agent_messages(
    messages: object,
    tools_policy: ToolsOpeningPolicy,
) -> tuple[str, int, str, str | None, str] | None:
    """Validate chat messages for the agent profile."""

    if not isinstance(messages, list) or not messages:
        return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
    for message in messages:
        if not isinstance(message, dict) or not isinstance(message.get("role"), str):
            return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
        if "name" in message:
            msg_name = message["name"]
            if not isinstance(msg_name, str) or _MESSAGE_NAME_RE.fullmatch(msg_name) is None:
                return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
        role = message["role"]
        if role in {"system", "user"}:
            if message.keys() - {"role", "content", "name"} or not isinstance(message.get("content"), str):
                return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
        elif role == "assistant":
            if message.keys() - {"role", "content", "name", "tool_calls"}:
                return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
            if "tool_calls" not in message:
                if not isinstance(message.get("content"), str):
                    return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
            elif (err := _validate_assistant_tool_calls(message, tools_policy)) is not None:
                return err
        elif role == "tool":
            if message.keys() - {"role", "content", "tool_call_id", "name"}:
                return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
            tool_call_id = message.get("tool_call_id")
            if not isinstance(tool_call_id, str) or not tool_call_id.strip() or len(tool_call_id) > 128:
                return ("INVALID", 400, "INVALID_MESSAGES", None, "tool message requires a valid tool_call_id")
            if not isinstance(message.get("content"), str):
                return ("INVALID", 400, "INVALID_MESSAGES", None, "tool message content must be a string")
        else:
            return ("INVALID", 400, "INVALID_MESSAGES", None, "messages do not match the supported format")
    return None


def _fail(
    result: str,
    http_status: int,
    reason_code: str,
    message: str,
    *,
    rule_id: str | None = None,
) -> AgentValidationResult:
    return AgentValidationResult(
        ok=False,
        result=result,
        http_status=http_status,
        reason_code=reason_code,
        rule_id=rule_id,
        message=message,
    )


def _schema_result_to_fail(check: SchemaCheckResult, message: str | None = None) -> AgentValidationResult:
    res = "ERROR" if check.http_status >= 500 else ("INVALID" if check.http_status == 400 else "DENIED")
    return _fail(res, check.http_status, check.reason_code, message or check.message, rule_id=check.rule_id)


def _validate_single_tool(
    index: int,
    item: object,
    tools_policy: ToolsOpeningPolicy,
    structured_policy: StructuredOutputPolicy,
    seen_names: set[str],
) -> tuple[AgentValidationResult | None, str, int]:
    if not isinstance(item, dict) or item.keys() - _TOOL_ITEM_FIELDS:
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"tools[{index}] must be a function tool object"), "", 0
    if item.get("type") != "function":
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"tools[{index}].type must be function"), "", 0
    fn = item.get("function")
    if not isinstance(fn, dict) or fn.keys() - _TOOL_FUNCTION_FIELDS:
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"tools[{index}].function has unsupported shape"), "", 0
    name = fn.get("name")
    if not isinstance(name, str) or _TOOL_NAME_RE.fullmatch(name) is None:
        return (
            _fail(
                "INVALID",
                400,
                "TOOL_NAME_NOT_ALLOWED",
                f"tools[{index}].function.name must match [A-Za-z0-9_-]{{1,64}}",
                rule_id="field_opening.tools.name_pattern",
            ),
            "",
            0,
        )
    if tools_policy.allowed_tool_names is not None and name not in tools_policy.allowed_tool_names:
        return (
            _fail(
                "DENIED",
                403,
                "TOOL_NAME_NOT_ALLOWED",
                f"tool name {name} is not in allowed_tool_names",
                rule_id="field_opening.tools.allowed_tool_names",
            ),
            "",
            0,
        )
    if name in seen_names:
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"duplicate tool name: {name}"), "", 0
    seen_names.add(name)
    if "description" in fn and not isinstance(fn["description"], str):
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"tools[{index}].function.description must be a string"), "", 0
    if "strict" in fn and not isinstance(fn["strict"], bool):
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", f"tools[{index}].function.strict must be a boolean"), "", 0
    item_bytes = len(_compact_json_bytes(item))
    if item_bytes > tools_policy.max_tool_definition_bytes:
        return (
            _fail(
                "DENIED",
                403,
                "TOOL_DEFINITION_TOO_LARGE",
                f"tool {name} exceeds max_tool_definition_bytes (limit={tools_policy.max_tool_definition_bytes}, actual={item_bytes})",
                rule_id="field_opening.tools.max_tool_definition_bytes",
            ),
            "",
            0,
        )
    if "parameters" in fn:
        param_check = validate_json_schema(fn["parameters"], structured_policy, enforce_registration=False)
        if not param_check.ok:
            return _schema_result_to_fail(param_check, f"tool {name} parameters: {param_check.message}"), "", 0
    return None, name, item_bytes


def _validate_tools_list(
    raw_tools: object,
    tools_policy: ToolsOpeningPolicy,
    structured_policy: StructuredOutputPolicy,
) -> tuple[AgentValidationResult | None, list[str], int]:
    if not isinstance(raw_tools, list) or not raw_tools:
        return _fail("INVALID", 400, "INVALID_TOOL_DEFINITION", "tools must be a non-empty list"), [], 0
    if len(raw_tools) > tools_policy.max_tools:
        return (
            _fail(
                "DENIED",
                403,
                "TOOL_COUNT_EXCEEDED",
                f"tools count exceeds max_tools (limit={tools_policy.max_tools}, actual={len(raw_tools)})",
                rule_id="field_opening.tools.max_tools",
            ),
            [],
            0,
        )
    seen_names: set[str] = set()
    declared_names: list[str] = []
    total_bytes = 0
    for index, item in enumerate(raw_tools):
        err, name, item_bytes = _validate_single_tool(index, item, tools_policy, structured_policy, seen_names)
        if err is not None:
            return err, [], 0
        total_bytes += item_bytes
        if total_bytes > tools_policy.max_total_definition_bytes:
            return (
                _fail(
                    "DENIED",
                    403,
                    "TOOL_DEFINITION_TOO_LARGE",
                    f"tools total definition size exceeds max_total_definition_bytes (limit={tools_policy.max_total_definition_bytes}, actual={total_bytes})",
                    rule_id="field_opening.tools.max_total_definition_bytes",
                ),
                [],
                0,
            )
        declared_names.append(name)
    return None, declared_names, total_bytes


def _validate_named_tool_choice(
    choice: dict[str, Any],
    tools_policy: ToolsOpeningPolicy,
    declared_tool_names: list[str],
    tool_call_parser_configured: bool = False,
) -> AgentValidationResult | None:
    if "named" not in tools_policy.tool_choice:
        return _fail("DENIED", 403, "TOOL_CHOICE_UNSUPPORTED", "named tool_choice is not allowed by policy", rule_id="field_opening.tools.tool_choice")
    if set(choice) != {"type", "function"} or choice.get("type") != "function":
        return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "invalid named tool_choice object")
    fn = choice.get("function")
    if not isinstance(fn, dict) or set(fn) != {"name"}:
        return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "named tool_choice requires function.name")
    chosen_name = fn.get("name")
    if not isinstance(chosen_name, str) or _TOOL_NAME_RE.fullmatch(chosen_name) is None:
        return _fail("INVALID", 400, "TOOL_NAME_NOT_ALLOWED", "named tool_choice has invalid tool name")
    if tools_policy.allowed_tool_names is not None and chosen_name not in tools_policy.allowed_tool_names:
        return _fail("DENIED", 403, "TOOL_NAME_NOT_ALLOWED", f"tool name {chosen_name} is not in allowed_tool_names", rule_id="field_opening.tools.allowed_tool_names")
    if not declared_tool_names:
        return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "named tool_choice requires tools")
    if chosen_name not in declared_tool_names:
        return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", f"named tool_choice {chosen_name} is not present in tools")
    if not tool_call_parser_configured:
        return _fail("DENIED", 403, "TOOL_ENGINE_NOT_ENABLED", "named tool_choice requires tool_call_parser_configured=true in engine launch baseline", rule_id="field_opening.tools.tool_call_parser_configured")
    return None


def _validate_tool_choice(
    document: dict[str, Any],
    tools_policy: ToolsOpeningPolicy,
    declared_tool_names: list[str],
    auto_tool_choice_enabled: bool,
    tool_call_parser_configured: bool = False,
) -> tuple[AgentValidationResult | None, str | None, bool]:
    if "tool_choice" not in document:
        if not declared_tool_names:
            return None, None, False
        if "auto" not in tools_policy.tool_choice:
            return _fail("DENIED", 403, "TOOL_CHOICE_UNSUPPORTED", "omitted tool_choice defaults to auto, which is not allowed by policy", rule_id="field_opening.tools.tool_choice"), None, False
        if not auto_tool_choice_enabled:
            return _fail("DENIED", 403, "TOOL_ENGINE_NOT_ENABLED", "omitted tool_choice defaults to auto, which requires enable_auto_tool_choice=true in engine launch baseline", rule_id="field_opening.tools.enable_auto_tool_choice"), None, False
        return None, "auto", False

    choice = document["tool_choice"]
    if isinstance(choice, str):
        if choice not in {"none", "required", "auto"}:
            return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "unsupported tool_choice value"), None, False
        if choice not in tools_policy.tool_choice:
            return _fail("DENIED", 403, "TOOL_CHOICE_UNSUPPORTED", f"tool_choice {choice} is not allowed by policy", rule_id="field_opening.tools.tool_choice"), None, False
        if choice in {"required", "auto"} and not declared_tool_names:
            return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", f"tool_choice {choice} requires tools"), None, False
        if choice == "auto" and not auto_tool_choice_enabled:
            return _fail("DENIED", 403, "TOOL_ENGINE_NOT_ENABLED", "tool_choice auto requires enable_auto_tool_choice=true in engine launch baseline", rule_id="field_opening.tools.enable_auto_tool_choice"), None, False
        return None, choice, True
    if isinstance(choice, dict):
        err = _validate_named_tool_choice(choice, tools_policy, declared_tool_names, tool_call_parser_configured)
        return err, ("named" if err is None else None), (err is None)
    return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "tool_choice must be a string or function selector"), None, False


def _validate_response_format(
    rf: object,
    structured_policy: StructuredOutputPolicy,
    roles: frozenset[str],
) -> tuple[AgentValidationResult | None, dict[str, Any] | None]:
    if not structured_policy.enabled:
        return _fail("DENIED", 403, "STRUCTURED_OUTPUT_NOT_ALLOWED_FOR_ROLE", "structured output is disabled by policy", rule_id="field_opening.structured_output.enabled"), None
    if structured_policy.required_role not in roles:
        return _fail("DENIED", 403, "STRUCTURED_OUTPUT_NOT_ALLOWED_FOR_ROLE", f"principal lacks required role {structured_policy.required_role}", rule_id="field_opening.structured_output.required_role"), None
    if not isinstance(rf, dict) or rf.get("type") != "json_schema" or set(rf) != {"type", "json_schema"}:
        return _fail("INVALID", 400, "STRUCTURED_FIELD_UNSUPPORTED", "only response_format type json_schema is supported", rule_id="field_opening.structured_output.type"), None
    wrapper = rf.get("json_schema")
    if not isinstance(wrapper, dict) or wrapper.keys() - _JSON_SCHEMA_WRAPPER_FIELDS:
        return _fail("INVALID", 400, "SCHEMA_INVALID", "response_format.json_schema has unsupported shape"), None
    schema_name = wrapper.get("name")
    if not isinstance(schema_name, str) or _TOOL_NAME_RE.fullmatch(schema_name) is None:
        return _fail("INVALID", 400, "SCHEMA_INVALID", "response_format.json_schema.name must match [A-Za-z0-9_-]{1,64}"), None
    if "description" in wrapper and not isinstance(wrapper["description"], str):
        return _fail("INVALID", 400, "SCHEMA_INVALID", "response_format.json_schema.description must be a string"), None
    if "strict" in wrapper and not isinstance(wrapper["strict"], bool):
        return _fail("INVALID", 400, "SCHEMA_INVALID", "response_format.json_schema.strict must be a boolean"), None
    if "schema" not in wrapper:
        return _fail("INVALID", 400, "SCHEMA_INVALID", "response_format.json_schema.schema is required"), None
    check = validate_json_schema(wrapper["schema"], structured_policy, enforce_registration=True)
    if not check.ok:
        return _schema_result_to_fail(check), None
    meta = {
        "sha256": check.sha256,
        "bytes": check.schema_bytes,
        "depth": check.depth,
        "properties": check.properties_count,
        "mode": structured_policy.mode,
    }
    return None, meta


def _build_tools_meta(
    declared_tool_names: list[str],
    total_definition_bytes: int,
    tool_choice_mode: str | None,
    tools_policy: ToolsOpeningPolicy,
) -> tuple[dict[str, Any] | None, frozenset[str] | None]:
    policy_allowed = frozenset(tools_policy.allowed_tool_names) if tools_policy.allowed_tool_names is not None else None
    if declared_tool_names or tool_choice_mode is not None:
        meta = {
            "names": list(declared_tool_names),
            "count": len(declared_tool_names),
            "definition_bytes": total_definition_bytes,
            "tool_choice": tool_choice_mode,
        }
        return meta, (frozenset(declared_tool_names) if declared_tool_names else policy_allowed)
    return None, policy_allowed


def validate_agent_fields(
    document: dict[str, Any],
    field_opening: FieldOpeningPolicy,
    *,
    principal_roles: frozenset[str] | None,
    auto_tool_choice_enabled: bool,
    tool_call_parser_configured: bool = False,
    audit_digest_key: AuditDigestKey | None = None,
) -> AgentValidationResult:
    """Validate tools, tool_choice, parallel_tool_calls, and response_format for agent profile."""

    tools_policy = field_opening.tools
    structured_policy = field_opening.structured_output
    roles = principal_roles or frozenset()
    passed_extras: list[tuple[str, str]] = []

    uses_tools = (
        "tools" in document
        or "tool_choice" in document
        or "parallel_tool_calls" in document
        or has_agent_tool_messages(document.get("messages"))
    )
    if uses_tools:
        if not tools_policy.enabled:
            return _fail("DENIED", 403, "TOOLS_NOT_ALLOWED_FOR_ROLE", "tool calling is disabled by policy", rule_id="field_opening.tools.enabled")
        if tools_policy.required_role not in roles:
            return _fail("DENIED", 403, "TOOLS_NOT_ALLOWED_FOR_ROLE", f"principal lacks required role {tools_policy.required_role}", rule_id="field_opening.tools.required_role")

    declared_tool_names: list[str] = []
    total_definition_bytes = 0
    if "tools" in document:
        err, declared_tool_names, total_definition_bytes = _validate_tools_list(document["tools"], tools_policy, structured_policy)
        if err is not None:
            return err
        passed_extras.append(("tools", "validate"))

    err, tool_choice_mode, include_choice = _validate_tool_choice(
        document, tools_policy, declared_tool_names, auto_tool_choice_enabled, tool_call_parser_configured
    )
    if err is not None:
        return err
    if include_choice:
        passed_extras.append(("tool_choice", "validate"))

    if "parallel_tool_calls" in document:
        parallel = document["parallel_tool_calls"]
        if not isinstance(parallel, bool):
            return _fail("INVALID", 400, "TOOL_CHOICE_UNSUPPORTED", "parallel_tool_calls must be a boolean")
        if parallel and not tools_policy.parallel_tool_calls:
            return _fail("DENIED", 403, "TOOL_CHOICE_UNSUPPORTED", "parallel_tool_calls is disabled by policy", rule_id="field_opening.tools.parallel_tool_calls")
        passed_extras.append(("parallel_tool_calls", "validate"))
    elif declared_tool_names and not tools_policy.parallel_tool_calls:
        passed_extras.append(("parallel_tool_calls", "inject_false"))

    tools_meta, allowed_response_tools = _build_tools_meta(
        declared_tool_names, total_definition_bytes, tool_choice_mode, tools_policy
    )
    schema_meta: dict[str, Any] | None = None
    if field_opening.handles_structured_output and "response_format" in document:
        err, schema_meta = _validate_response_format(document["response_format"], structured_policy, roles)
        if err is not None:
            return err
        passed_extras.append(("response_format", "validate"))

    messages = document.get("messages")
    if not field_opening.handles_tools:
        return AgentValidationResult(ok=True, extra_fields=tuple(passed_extras), schema_meta=schema_meta)
    tool_call_markers_meta = detect_tool_call_markers(
        messages, parser=tools_policy.tool_call_parser, custom_markers=tools_policy.tool_call_markers
    )
    return AgentValidationResult(
        ok=True, extra_fields=tuple(passed_extras), tools_meta=tools_meta, schema_meta=schema_meta,
        allowed_response_tool_names=allowed_response_tools,
        tool_messages_meta=summarize_tool_messages(messages, digest_key=audit_digest_key), tool_call_markers_meta=tool_call_markers_meta,
    )


def extract_response_tool_call_names(payload: object) -> list[str]:
    """Extract only tool names (never arguments) from buffered or streaming chat responses."""

    if not isinstance(payload, dict):
        return []
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return []
    names: list[str] = []
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        for container_key in ("message", "delta"):
            container = choice.get(container_key)
            if not isinstance(container, dict):
                continue
            tool_calls = container.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if not isinstance(fn, dict):
                    continue
                name = fn.get("name")
                if isinstance(name, str) and name:
                    names.append(name)
    return names


def summarize_response_tool_calls(
    observed_names: tuple[ObservedToolCall | str, ...] | list[ObservedToolCall | str],
    allowed_names: frozenset[str] | None,
    *,
    digest_key: AuditDigestKey | None = None,
) -> dict[str, Any] | None:
    """Build privacy-preserving response tool call evidence (names, unallowed flag, and keyed arg digests)."""

    return summarize_observed_tool_calls(observed_names, allowed_names, digest_key=digest_key)

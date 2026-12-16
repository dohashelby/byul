"""Pure request validation and policy decisions for the MVP gateway."""

from dataclasses import dataclass, field
import json
import math
import re
from typing import Any, ClassVar, Literal

from serving_runtime.gateway.agent_fields import (
    has_agent_tool_messages,
    validate_agent_fields,
    validate_agent_messages,
)
from serving_runtime.gateway.multimodal_fields import ImageValidationError, validate_images
from serving_runtime.policy.policy import (
    DuplicateKeyError,
    ExtraFieldRule,
    PolicyState,
    object_without_duplicates,
    reject_json_constant,
)
from serving_runtime.policy.selected_profile import SAMPLING_FIELDS, UNSUPPORTED_ENTRY_GROUPS


_CODE_SELECTION_GROUPS = {
    name: group for group in ("code_selection", "input_processors") for name in UNSUPPORTED_ENTRY_GROUPS[group]
}
_FIELD_PATH_LIMIT = 256  # Match the route audit's bounded path policy.
_MESSAGE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


_DEFAULT_SAMPLING_RULES = {
    "temperature": ExtraFieldRule("temperature", "validate", {"type": "number", "min": 0, "max": 2}),
    "top_p": ExtraFieldRule("top_p", "validate", {"type": "number", "min": 0, "max": 1}),
    "seed": ExtraFieldRule("seed", "validate", {"type": "integer", "min": -(2**63), "max": 2**63 - 1}),
    "stop": ExtraFieldRule(
        "stop",
        "validate",
        {"type": "array", "max_items": 4, "items": {"type": "string", "max_length": 64}},
    ),
}
_SINGLE_STOP_RULE = ExtraFieldRule("stop", "validate", {"type": "string", "max_length": 64})


def _field_path(parent: str, key: str | int) -> str:
    if isinstance(key, int):
        path = f"{parent}[{key}]"
    else:
        # Only keys enter the diagnostic. Bound work before sanitizing and keep
        # the final field visible even when its ancestors exceed the limit.
        part = "".join(char if char.isprintable() else "?" for char in key[:_FIELD_PATH_LIMIT])
        path = f"{parent}.{part}" if parent else part
    if len(path) > _FIELD_PATH_LIMIT:
        path = "..." + path[-(_FIELD_PATH_LIMIT - 3) :]
    return path


def _code_selection_field(document: dict[str, Any], ignored_roots: set[str]) -> tuple[str, str] | None:
    """Find a forbidden key without recursion or inspecting string values.

    Visit children before their container key so mm_processor_kwargs.code_revision
    identifies the specific selector. Iterator frames use memory bounded by JSON
    depth; every retained path is bounded independently of request depth/width.
    """
    pending = [(iter(document.items()), "", None)]
    while pending:
        entries, parent, parent_group = pending[-1]
        try:
            key, value = next(entries)
        except StopIteration:
            pending.pop()
            if parent_group is not None:
                return parent, parent_group
            continue
        if len(pending) == 1 and key in ignored_roots:
            continue
        path = _field_path(parent, key)
        group = _CODE_SELECTION_GROUPS.get(key)
        if isinstance(value, dict):
            pending.append((iter(value.items()), path, group))
        elif isinstance(value, list):
            pending.append((iter(enumerate(value)), path, group))
        elif group is not None:
            return path, group
    return None


@dataclass(frozen=True)
class Decision:
    result: Literal["ALLOWED", "DENIED", "INVALID", "ENGINE_REJECTED", "ERROR"]
    http_status: int
    reason_code: str
    rule_id: str | None
    message: str
    model: str | None
    max_tokens: int | None
    # Additional runtime-mvp/1.2 fields that passed policy validation, as
    # (name, mode) pairs. Values are never kept here.
    extra_fields: tuple[tuple[str, str], ...] = ()
    n: int | None = None
    source: str = "gateway"
    engine_http_status: int | None = None
    retry_after: str | None = None
    # Legacy optional metadata remains outside the public decision projection.
    # Value-free response proof is a separate explicit request-local field.
    tools_meta: ClassVar[dict[str, Any] | None] = None
    schema_meta: ClassVar[dict[str, Any] | None] = None
    allowed_response_tool_names: ClassVar[frozenset[str] | None] = None
    tool_messages_meta: ClassVar[dict[str, Any] | None] = None
    tool_call_markers_meta: ClassVar[dict[str, Any] | None] = None
    image_meta: ClassVar[dict[str, Any] | None] = None
    response_evidence: dict[str, bool] = field(default_factory=dict, compare=False, repr=False, kw_only=True)


def attach_image_meta(decision: Decision, image_meta: dict[str, Any] | None) -> Decision:
    if image_meta is not None:
        object.__setattr__(decision, "image_meta", image_meta)
    return decision


def attach_agent_meta(
    decision: Decision,
    *,
    tools_meta: dict[str, Any] | None = None,
    schema_meta: dict[str, Any] | None = None,
    allowed_response_tool_names: frozenset[str] | None = None,
    tool_messages_meta: dict[str, Any] | None = None,
    tool_call_markers_meta: dict[str, Any] | None = None,
) -> Decision:
    if tools_meta is not None:
        object.__setattr__(decision, "tools_meta", tools_meta)
    if schema_meta is not None:
        object.__setattr__(decision, "schema_meta", schema_meta)
    if allowed_response_tool_names is not None:
        object.__setattr__(decision, "allowed_response_tool_names", allowed_response_tool_names)
    if tool_messages_meta is not None:
        object.__setattr__(decision, "tool_messages_meta", tool_messages_meta)
    if tool_call_markers_meta is not None:
        object.__setattr__(decision, "tool_call_markers_meta", tool_call_markers_meta)
    return decision


def _type_matches(kind: str, value: object) -> bool:
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        if isinstance(value, bool):
            return False
        # Arbitrarily large JSON integers are finite; math.isfinite would overflow.
        return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))
    if kind == "string":
        return isinstance(value, str)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "array":
        return isinstance(value, list)
    if kind == "object":
        return isinstance(value, dict)
    return False


def _scalar_violation(rule: dict[str, Any], value: object) -> str | None:
    """Return the violated constraint name for a scalar, or None."""

    if not _type_matches(rule["type"], value):
        return "type"
    if "min" in rule and value < rule["min"]:
        return "min"
    if "max" in rule and value > rule["max"]:
        return "max"
    if "max_length" in rule and len(value) > rule["max_length"]:
        return "max_length"
    return None


def _extra_field_violation(rule: ExtraFieldRule, value: object) -> str | None:
    constraints = rule.constraints
    violation = _scalar_violation(
        {key: item for key, item in constraints.items() if key in {"type", "min", "max", "max_length"}},
        value,
    )
    if violation is not None:
        return violation
    if "max_items" in constraints and len(value) > constraints["max_items"]:
        return "max_items"
    if "items" in constraints:
        for item in value:
            item_violation = _scalar_violation(constraints["items"], item)
            if item_violation is not None:
                return f"items.{item_violation}"
    if "max_bytes" in constraints:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > constraints["max_bytes"]:
            return "max_bytes"
    return None


def _decision(
    result: Literal["ALLOWED", "DENIED", "INVALID", "ERROR"],
    status: int,
    reason_code: str,
    message: str,
    *,
    rule_id: str | None = None,
    model: str | None = None,
    max_tokens: int | None = None,
) -> Decision:
    return Decision(result, status, reason_code, rule_id, message, model, max_tokens)


def _require_utf8_strings(value: object) -> None:
    """Reject lone surrogates decoded from JSON escapes, including object keys."""

    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            current.encode("utf-8")
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)


def _parse_request_document(body: bytes) -> dict[str, Any] | Decision:
    try:
        text = body.decode("utf-8")
        document = json.loads(
            text,
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except UnicodeDecodeError:
        return _decision("INVALID", 400, "MALFORMED_JSON", "request body is not UTF-8")
    except DuplicateKeyError as error:
        # A duplicate key is reported before the decoded document is available.
        # Do not put an unencodable key into the HTTP error response or record.
        try:
            str(error).encode("utf-8")
        except UnicodeEncodeError:
            return _decision("INVALID", 400, "INVALID_UNICODE", "request contains invalid Unicode")
        return _decision("INVALID", 400, "DUPLICATE_KEY", str(error))
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        return _decision("INVALID", 400, "MALFORMED_JSON", f"invalid JSON: {error}")

    try:
        _require_utf8_strings(document)
    except UnicodeEncodeError:
        return _decision("INVALID", 400, "INVALID_UNICODE", "request contains invalid Unicode")

    if not isinstance(document, dict):
        return _decision("INVALID", 400, "INVALID_REQUEST", "request must be a JSON object")
    return document


def _sampling_violation(name: str, value: Any) -> str | None:
    rule = _SINGLE_STOP_RULE if name == "stop" and isinstance(value, str) else _DEFAULT_SAMPLING_RULES[name]
    violation = _extra_field_violation(rule, value)
    if violation is None and name == "top_p" and value == 0:
        return "min_exclusive"
    if violation is None and name == "stop" and (value == "" or (isinstance(value, list) and "" in value)):
        return "nonempty"
    return violation


def _validate_extra_fields(
    document: dict[str, Any],
    sampling_fields: frozenset[str],
    policy_rules: dict[str, ExtraFieldRule],
    model: str,
    max_tokens: int,
) -> tuple[tuple[str, str], ...] | Decision:
    passed = []
    for name in sorted(document.keys() & (sampling_fields | policy_rules.keys())):
        rule = policy_rules.get(name)
        value = document[name]
        violation = _sampling_violation(name, value) if name in sampling_fields else None
        if violation is None and rule is not None and rule.mode == "validate":
            violation = _extra_field_violation(rule, value)
        if violation is not None:
            # Name the field and constraint only; never echo the value.
            return _decision(
                "INVALID",
                400,
                "INVALID_EXTRA_FIELD",
                f"extra field {name} violates {violation}",
                model=model,
                max_tokens=max_tokens,
            )
        passed.append((name, rule.mode if rule is not None else "validate"))
    return tuple(passed)


def _output_limit_field(document: dict[str, Any], *, lab: bool) -> str | Decision:
    if "max_completion_tokens" not in document:
        return "max_tokens"
    if lab:
        return _decision("INVALID", 400, "UNSUPPORTED_ALIAS", "max_completion_tokens is not supported; use max_tokens")
    if "max_tokens" in document:
        return _decision(
            "INVALID", 400, "CONFLICTING_OUTPUT_LIMIT", "send only one of max_tokens and max_completion_tokens"
        )
    return "max_completion_tokens"


def _token_id_array(value: Any) -> bool:
    # A batch of token-ID sequences is distinct from text batches and malformed
    # arrays. Empty arrays and booleans do not establish a token-ID input.
    return isinstance(value, list) and bool(value) and (
        all(type(item) is int and item >= 0 for item in value)
        or all(isinstance(item, list) and item and all(type(token) is int and token >= 0 for token in item)
               for item in value)
    )


def _validate_input(
    document: dict[str, Any], request_kind: str, model: str, *, allow_message_names: bool, allow_image_parts: bool
) -> Decision | None:
    if request_kind == "chat":
        messages = document.get("messages")
        valid_messages = isinstance(messages, list) and bool(messages)
        allowed_fields = {"role", "content", "name"} if allow_message_names else {"role", "content"}
        if valid_messages:
            for message in messages:
                if (
                    not isinstance(message, dict)
                    or message.keys() - allowed_fields
                    or not isinstance(message.get("role"), str)
                    or message.get("role") not in {"system", "user", "assistant"}
                    or not (
                        isinstance(message.get("content"), str)
                        or (allow_image_parts and message["role"] == "user" and isinstance(message.get("content"), list))
                    )
                ):
                    valid_messages = False
                    break
                if "name" in message:
                    name = message["name"]
                    if not isinstance(name, str) or _MESSAGE_NAME.fullmatch(name) is None:
                        valid_messages = False
                        break
        if not valid_messages:
            return _decision(
                "INVALID",
                400,
                "INVALID_MESSAGES",
                "messages do not match the supported format",
                rule_id="input_validation",
                model=model,
            )
    elif not isinstance(document.get("prompt"), str):
        return _decision(
            "INVALID",
            400,
            "INVALID_PROMPT_TYPE",
            "prompt must be a single string; arrays and token-id arrays are unsupported",
            rule_id="token_id_input" if _token_id_array(document.get("prompt")) else "input_validation",
            model=model,
        )
    return None


def validate_request(
    body: bytes,
    content_type: str | None,
    policy_state: PolicyState,
    *,
    request_kind: Literal["chat", "completions"] = "chat",
    principal_roles: frozenset[str] | None = None,
    principal_tools: tuple[str, ...] | None = None,
    auto_tool_choice_enabled: bool = False,
    tool_call_parser_configured: bool = False,
    audit_digest_key: Any | None = None,
) -> Decision:
    """Validate one request in the specified order and return its disposition."""

    if not policy_state.ok or policy_state.policy is None:
        return _decision("ERROR", 503, "POLICY_UNAVAILABLE", "policy is unavailable")
    policy = policy_state.policy

    media_type = content_type.split(";", 1)[0].strip().lower() if content_type else ""
    if media_type != "application/json":
        return _decision("INVALID", 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
    if len(body) > policy.max_body_bytes:
        return _decision("INVALID", 413, "BODY_TOO_LARGE", "request body exceeds the policy limit")

    document = _parse_request_document(body)
    if isinstance(document, Decision):
        return document

    # The lab deliberately forwards explicitly opened chat fields (including
    # chat_template_kwargs) and their arbitrary values to /tokenize and inference.
    # Preserve that experiment contract; default and completions have no bypass.
    lab_fields = (
        {rule.name for rule in policy.extra_fields}
        if policy.is_lab and request_kind == "chat"
        else set()
    )
    forbidden = _code_selection_field(document, lab_fields)
    if forbidden is not None:
        path, group = forbidden
        return _decision(
            "INVALID",
            400,
            "CODE_SELECTION_FIELD" if group == "code_selection" else "INPUT_PROCESSOR_FIELD",
            path,
            rule_id="request_code_selection",
        )

    token_field = _output_limit_field(document, lab=policy.is_lab)
    if isinstance(token_field, Decision):
        return token_field
    input_field = "messages" if request_kind == "chat" else "prompt"
    sampling_fields = SAMPLING_FIELDS if not policy.is_lab else frozenset()
    extra_rules = {
        rule.name: rule for rule in policy.extra_fields if request_kind == "chat" or rule.name in sampling_fields
    }
    field_opening = policy.feature_switches
    agent_chat = request_kind == "chat" and field_opening.handles_agent_fields
    allowed_fields = {"model", input_field, token_field, "stream", "n"} | sampling_fields | extra_rules.keys()
    if request_kind == "chat":
        if field_opening.handles_tools:
            allowed_fields |= {"tools", "tool_choice", "parallel_tool_calls"}
        if field_opening.handles_structured_output:
            allowed_fields.add("response_format")
    stream_usage = request_kind == "chat" and not policy.is_lab and document.get("stream") is True
    if stream_usage:
        allowed_fields.add("stream_options")
    unsupported = sorted(document.keys() - allowed_fields)
    if unsupported:
        return _decision(
            "INVALID",
            400,
            "UNSUPPORTED_FIELD",
            f"unsupported field(s): {', '.join(unsupported)}",
            rule_id="token_id_input" if set(unsupported) & {"prompt_token_ids", "input_ids"} else None,
        )

    model_value = document.get("model")
    if not isinstance(model_value, str) or not model_value.strip():
        return _decision("INVALID", 400, "INVALID_MODEL", "model must be a non-empty string")
    model = model_value

    image_meta = None
    image_chat = request_kind == "chat" and field_opening.multimodal.enabled
    if image_chat:
        try:
            image_meta = validate_images(document.get("messages"), field_opening.multimodal, audit_digest_key)
        except ImageValidationError as exc:
            return _decision(
                "INVALID", exc.status, exc.reason_code, str(exc),
                rule_id="field_opening.multimodal", model=model,
            )
    if request_kind == "chat" and field_opening.handles_tools:
        if has_agent_tool_messages(document.get("messages")):
            roles = principal_roles or frozenset()
            if not field_opening.tools.enabled or field_opening.tools.required_role not in roles:
                return _decision(
                    "DENIED",
                    403,
                    "TOOLS_NOT_ALLOWED_FOR_ROLE",
                    f"principal lacks required role {field_opening.tools.required_role}",
                    rule_id="field_opening.tools.required_role",
                    model=model,
                )
        msg_error = validate_agent_messages(document.get("messages"), field_opening.tools, allow_image_parts=image_chat)
        if msg_error is not None:
            res, status, code, rule_id, msg = msg_error
            return _decision(res, status, code, msg, rule_id=rule_id, model=model)
    else:
        invalid_input = _validate_input(
            document, request_kind, model, allow_message_names=not policy.is_lab, allow_image_parts=image_chat
        )
        if invalid_input is not None:
            return invalid_input

    max_tokens_value = document.get(token_field, policy.output_default_tokens)
    if not isinstance(max_tokens_value, int) or isinstance(max_tokens_value, bool) or max_tokens_value <= 0:
        return _decision(
            "INVALID",
            400,
            "INVALID_MAX_TOKENS",
            f"{token_field} must be a positive integer",
            model=model,
        )
    max_tokens = max_tokens_value

    if "stream" in document:
        stream = document["stream"]
        if not isinstance(stream, bool):
            return _decision(
                "INVALID",
                400,
                "INVALID_STREAM",
                "stream must be a boolean",
                model=model,
                max_tokens=max_tokens,
            )

    n: int | None = None
    if "n" in document:
        n = document["n"]
        if not isinstance(n, int) or isinstance(n, bool) or n < 1 or n > policy.max_n:
            return _decision(
                "INVALID",
                400,
                "N_UNSUPPORTED",
                (
                    "n must be the integer 1"
                    if policy.max_n == 1
                    else f"n must be an integer between 1 and {policy.max_n}"
                ),
                model=model,
                max_tokens=max_tokens,
            )

    passed_extras = _validate_extra_fields(document, sampling_fields, extra_rules, model, max_tokens)
    if isinstance(passed_extras, Decision):
        return passed_extras
    if stream_usage and "stream_options" in document:
        options = document["stream_options"]
        if not isinstance(options, dict) or set(options) != {"include_usage"} or not isinstance(options["include_usage"], bool):
            return _decision(
                "INVALID", 400, "INVALID_STREAM_OPTIONS", "stream_options must contain a boolean include_usage",
                model=model, max_tokens=max_tokens,
            )
        if "stream_options" not in extra_rules:
            passed_extras += (("stream_options", "validate"),)

    tools_meta: dict[str, Any] | None = None
    schema_meta: dict[str, Any] | None = None
    allowed_response_tool_names: frozenset[str] | None = None
    tool_messages_meta: dict[str, Any] | None = None
    tool_call_markers_meta: dict[str, Any] | None = None
    if agent_chat:
        agent_result = validate_agent_fields(
            document,
            field_opening,
            principal_roles=principal_roles,
            principal_tools=principal_tools,
            auto_tool_choice_enabled=auto_tool_choice_enabled,
            tool_call_parser_configured=tool_call_parser_configured,
            audit_digest_key=audit_digest_key,
        )
        if not agent_result.ok:
            return _decision(
                agent_result.result,
                agent_result.http_status,
                agent_result.reason_code,
                agent_result.message,
                rule_id=agent_result.rule_id,
                model=model,
                max_tokens=max_tokens,
            )
        passed_extras += agent_result.extra_fields
        tools_meta = agent_result.tools_meta
        schema_meta = agent_result.schema_meta
        allowed_response_tool_names = agent_result.allowed_response_tool_names
        tool_messages_meta = agent_result.tool_messages_meta
        tool_call_markers_meta = agent_result.tool_call_markers_meta

    if model not in policy.allowed_models:
        return _decision(
            "DENIED",
            403,
            "MODEL_NOT_ALLOWED",
            "model is not allowed by policy",
            rule_id="allowed_models",
            model=model,
            max_tokens=max_tokens,
        )
    if max_tokens > policy.output_max_tokens:
        return _decision(
            "DENIED",
            403,
            "MAX_TOKENS_EXCEEDED",
            f"{token_field} exceeds the policy limit",
            rule_id="output_max_tokens",
            model=model,
            max_tokens=max_tokens,
        )
    decision = attach_agent_meta(
        Decision(
            "ALLOWED",
            200,
            "REQUEST_ALLOWED",
            None,
            "request is allowed",
            model,
            max_tokens,
            extra_fields=passed_extras,
            n=n,
        ),
        tools_meta=tools_meta,
        schema_meta=schema_meta,
        allowed_response_tool_names=allowed_response_tool_names,
        tool_messages_meta=tool_messages_meta,
        tool_call_markers_meta=tool_call_markers_meta,
    )
    return attach_image_meta(decision, image_meta)

"""Load and validate the small, local MVP policy document."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, ClassVar

from serving_runtime.policy.multimodal_opening import MultimodalOpeningPolicy, parse_multimodal_opening
from serving_runtime.policy.structured_opening import DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS, StructuredOutputPolicy
from serving_runtime.policy.tool_opening import DEFAULT_AGENT_TOOL_CHOICES, ToolsOpeningPolicy, parse_tool_roles


_AGENT_ROLE_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_AGENT_TOOL_NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SHA256_HEX_PATTERN = re.compile(r"[0-9a-f]{64}")

DEFAULT_CACHE_ISOLATION = "per_principal"

AGENT_MANAGED_REQUEST_FIELDS = frozenset(
    {"tools", "tool_choice", "parallel_tool_calls", "response_format", "structured_outputs"}
)


@dataclass(frozen=True)
class FieldOpeningPolicy:
    """Effective feature switches with legacy agent denial semantics."""

    tools: ToolsOpeningPolicy = field(default_factory=lambda: ToolsOpeningPolicy(enabled=False))
    structured_output: StructuredOutputPolicy = field(default_factory=lambda: StructuredOutputPolicy(enabled=False))
    multimodal: MultimodalOpeningPolicy = field(default_factory=MultimodalOpeningPolicy)
    legacy_agent: bool = False

    @property
    def enabled_flags(self) -> dict[str, bool]:
        return {
            "tools": self.tools.enabled,
            "structured_output": self.structured_output.enabled,
            "multimodal": self.multimodal.enabled,
        }

    @property
    def handles_tools(self) -> bool:
        return self.tools.enabled or self.legacy_agent

    @property
    def handles_structured_output(self) -> bool:
        return self.structured_output.enabled or self.legacy_agent

    @property
    def handles_agent_fields(self) -> bool:
        return self.handles_tools or self.handles_structured_output


def _profile_switches(profile: str) -> FieldOpeningPolicy:
    if profile == "agent":
        return FieldOpeningPolicy(ToolsOpeningPolicy(), StructuredOutputPolicy(), legacy_agent=True)
    if profile == "multimodal":
        return FieldOpeningPolicy(multimodal=MultimodalOpeningPolicy(enabled=True))
    return FieldOpeningPolicy()


@dataclass(frozen=True)
class ExtraFieldRule:
    """One additional request field declared by a runtime-mvp/1.2 policy."""

    name: str
    mode: str
    constraints: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    schema_version: str
    policy_id: str
    policy_version: str
    target_id: str
    allowed_models: tuple[str, ...]
    output_default_tokens: int
    output_max_tokens: int
    max_body_bytes: int
    valid_from: str | None = None
    valid_until: str | None = None
    approval_ref: str | None = None
    max_context_tokens: int | None = None
    profile: str = "default"
    extra_fields: tuple[ExtraFieldRule, ...] = ()
    max_n: int = 1
    cache_isolation: str = DEFAULT_CACHE_ISOLATION
    # Non-dataclass optional field so dataclasses.asdict(Policy) keeps its
    # 1.0-1.2 contract intact when field_opening is unused.
    field_opening: ClassVar[FieldOpeningPolicy | None] = None

    @property
    def feature_switches(self) -> FieldOpeningPolicy:
        return self.field_opening if self.field_opening is not None else _profile_switches(self.profile)

    @property
    def is_lab(self) -> bool:
        return self.profile == "zeroday-lab"

    def extra_field_rule(self, name: str) -> ExtraFieldRule | None:
        return next((rule for rule in self.extra_fields if rule.name == name), None)


def require_product_gateway_profile(policy: Policy) -> None:
    if policy.is_lab:
        raise ValueError("product Gateway bundles do not accept the zeroday-lab profile")


def policy_feature_status(policy: Policy | None) -> dict[str, Any]:
    switches = getattr(policy, "feature_switches", None)
    if switches is None:
        return {"feature_switches": None, "tested_combination": False}
    enabled = switches.enabled_flags
    tested = tuple(enabled.values()) in {
        (False, False, False), (True, True, False), (False, False, True),
    }
    return {"feature_switches": enabled, "tested_combination": tested and not policy.is_lab}


@dataclass(frozen=True)
class PolicyState:
    ok: bool
    policy: Policy | None
    path: str
    sha256: str | None
    loaded_at: str
    error_code: str | None
    error_message: str | None
    raw_bytes: bytes | None = field(default=None, repr=False)


class DuplicateKeyError(ValueError):
    """Raised when a JSON object contains the same member more than once."""


_REQUIRED_FIELDS = {
    "schema_version",
    "policy_id",
    "policy_version",
    "target_id",
    "allowed_models",
    "output_default_tokens",
    "output_max_tokens",
    "max_body_bytes",
}
_V11_FIELDS = _REQUIRED_FIELDS | {
    "valid_from",
    "valid_until",
    "approval_ref",
    "max_context_tokens",
}
_V12_FIELDS = _V11_FIELDS | {
    "profile",
    "extra_fields",
    "max_n",
    "cache_isolation",
}
_V13_FIELDS = _V12_FIELDS | {
    "field_opening",
}
_SCHEMA_FIELDS = {
    "runtime-mvp/1.0": _REQUIRED_FIELDS,
    "runtime-mvp/1.1": _V11_FIELDS,
    "runtime-mvp/1.2": _V12_FIELDS,
    "runtime-mvp/1.3": _V13_FIELDS,
}
_PROFILES = {"default", "zeroday-lab", "agent", "multimodal"}
# Fields the Gateway always validates or normalizes itself; a policy may not
# reopen them as extra fields.
RESERVED_REQUEST_FIELDS = frozenset({"model", "messages", "max_tokens", "stream", "n", "max_completion_tokens"})
EXTRA_FIELD_TYPES = frozenset({"integer", "number", "string", "boolean", "array", "object"})
_ITEM_TYPES = frozenset({"integer", "number", "string", "boolean"})
_CONSTRAINTS_BY_TYPE = {
    "integer": {"min", "max"},
    "number": {"min", "max"},
    "string": {"max_length"},
    "boolean": set(),
    "array": {"max_items", "items", "max_bytes"},
    "object": {"max_bytes"},
}
_ITEM_CONSTRAINTS_BY_TYPE = {
    "integer": {"min", "max"},
    "number": {"min", "max"},
    "string": {"max_length"},
    "boolean": set(),
}


from serving_runtime.common.clock import utc_now as _utc_now


def object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate key: {key}")
        result[key] = value
    return result


def reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _is_nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_positive_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_finite_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))


def _is_non_negative_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _check_bounds(where: str, kind: str, rule: dict[str, Any]) -> None:
    for bound in ("min", "max"):
        if bound in rule:
            value = rule[bound]
            if kind == "integer":
                valid = isinstance(value, int) and not isinstance(value, bool)
            else:
                valid = _is_finite_number(value)
            if not valid:
                raise ValueError(f"{where}.{bound} must be a finite {kind}")
    if "min" in rule and "max" in rule and rule["min"] > rule["max"]:
        raise ValueError(f"{where}.min must not exceed max")
    if "max_length" in rule and not _is_non_negative_integer(rule["max_length"]):
        raise ValueError(f"{where}.max_length must be a non-negative integer")


def _parse_item_rule(where: str, value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    kind = value.get("type")
    if not isinstance(kind, str) or kind not in _ITEM_TYPES:
        raise ValueError(f"{where}.type must be one of {', '.join(sorted(_ITEM_TYPES))}")
    unknown = sorted(value.keys() - {"type"} - _ITEM_CONSTRAINTS_BY_TYPE[kind])
    if unknown:
        raise ValueError(f"{where} has unknown or unsupported key(s): {', '.join(unknown)}")
    _check_bounds(where, kind, value)
    return dict(value)


def _parse_extra_fields(value: object) -> tuple[ExtraFieldRule, ...]:
    if not isinstance(value, dict):
        raise ValueError("extra_fields must be an object")
    rules: list[ExtraFieldRule] = []
    for name in sorted(value):
        where = f"extra_fields.{name}"
        if not name or name != name.strip():
            raise ValueError("extra_fields names must be non-empty without surrounding spaces")
        if name in RESERVED_REQUEST_FIELDS:
            raise ValueError(f"{where} is reserved by the Gateway")
        rule = value[name]
        if not isinstance(rule, dict):
            raise ValueError(f"{where} must be an object")
        mode = rule.get("mode")
        if mode == "passthrough":
            unknown = sorted(rule.keys() - {"mode"})
            if unknown:
                raise ValueError(f"{where} passthrough allows only mode; unknown key(s): {', '.join(unknown)}")
            rules.append(ExtraFieldRule(name, "passthrough"))
            continue
        if mode != "validate":
            raise ValueError(f"{where}.mode must be validate or passthrough")
        kind = rule.get("type")
        if not isinstance(kind, str) or kind not in EXTRA_FIELD_TYPES:
            raise ValueError(f"{where}.type must be one of {', '.join(sorted(EXTRA_FIELD_TYPES))}")
        unknown = sorted(rule.keys() - {"mode", "type"} - _CONSTRAINTS_BY_TYPE[kind])
        if unknown:
            raise ValueError(f"{where} has unknown or unsupported key(s) for type {kind}: {', '.join(unknown)}")
        _check_bounds(where, kind, rule)
        for size in ("max_items", "max_bytes"):
            if size in rule and not _is_non_negative_integer(rule[size]):
                raise ValueError(f"{where}.{size} must be a non-negative integer")
        constraints = {key: item for key, item in rule.items() if key not in {"mode", "type"}}
        constraints["type"] = kind
        if "items" in rule:
            constraints["items"] = _parse_item_rule(f"{where}.items", rule["items"])
        rules.append(ExtraFieldRule(name, "validate", constraints))
    return tuple(rules)


def _validate_default_extra_fields(rules: tuple[ExtraFieldRule, ...]) -> None:
    """Require bounded validate rules for fields opened by the default profile."""

    for rule in rules:
        where = f"extra_fields.{rule.name}"
        if rule.mode == "passthrough":
            raise ValueError(f"{where} passthrough requires profile zeroday-lab")

        constraints = rule.constraints
        kind = constraints["type"]
        if kind == "object":
            raise ValueError(f"{where} type object is not allowed in profile default")
        if kind in {"integer", "number"}:
            missing = [name for name in ("min", "max") if name not in constraints]
            if missing:
                raise ValueError(f"{where} requires min and max in profile default; missing: {', '.join(missing)}")
        elif kind == "string" and "max_length" not in constraints:
            raise ValueError(f"{where} requires max_length in profile default")
        elif kind == "array":
            missing = [name for name in ("max_items", "items") if name not in constraints]
            if missing:
                raise ValueError(
                    f"{where} requires max_items and items in profile default; missing: {', '.join(missing)}"
                )
            item_rule = constraints["items"]
            item_kind = item_rule["type"]
            item_where = f"{where}.items"
            if item_kind in {"integer", "number"}:
                item_missing = [name for name in ("min", "max") if name not in item_rule]
                if item_missing:
                    raise ValueError(
                        f"{item_where} requires min and max in profile default; missing: {', '.join(item_missing)}"
                    )
            elif item_kind == "string" and "max_length" not in item_rule:
                raise ValueError(f"{item_where} requires max_length in profile default")


def _parse_tool_call_marker_settings(
    value: dict[str, Any],
    defaults: ToolsOpeningPolicy,
) -> tuple[str, tuple[str, ...] | None]:
    parser = value.get("tool_call_parser", defaults.tool_call_parser)
    if not isinstance(parser, str) or _AGENT_TOOL_NAME_PATTERN.fullmatch(parser) is None:
        raise ValueError("field_opening.tools.tool_call_parser must be a valid parser name")
    markers = defaults.tool_call_markers
    if "tool_call_markers" in value and value["tool_call_markers"] is not None:
        raw_markers = value["tool_call_markers"]
        if (
            not isinstance(raw_markers, list)
            or any(not isinstance(item, str) or not item or len(item) > 128 for item in raw_markers)
            or len(set(raw_markers)) != len(raw_markers)
        ):
            raise ValueError("field_opening.tools.tool_call_markers must be a list of unique non-empty strings")
        markers = tuple(raw_markers)
    return parser, markers


def _parse_tools_opening(value: object) -> ToolsOpeningPolicy:
    if not isinstance(value, dict):
        raise ValueError("field_opening.tools must be an object")
    allowed_keys = {
        "enabled",
        "required_role",
        "allowed_tool_names",
        "tool_roles",
        "max_tools",
        "max_tool_definition_bytes",
        "max_total_definition_bytes",
        "tool_choice",
        "parallel_tool_calls",
        "tool_call_parser",
        "tool_call_markers",
    }
    unknown = sorted(value.keys() - allowed_keys)
    if unknown:
        raise ValueError(f"field_opening.tools has unknown key(s): {', '.join(unknown)}")
    defaults = ToolsOpeningPolicy()
    enabled = value.get("enabled", defaults.enabled)
    if not isinstance(enabled, bool):
        raise ValueError("field_opening.tools.enabled must be a boolean")
    required_role = value.get("required_role", defaults.required_role)
    if not isinstance(required_role, str) or _AGENT_ROLE_PATTERN.fullmatch(required_role) is None:
        raise ValueError("field_opening.tools.required_role must be a valid role name")
    allowed_tool_names: tuple[str, ...] | None = defaults.allowed_tool_names
    if "allowed_tool_names" in value and value["allowed_tool_names"] is not None:
        raw_names = value["allowed_tool_names"]
        if (
            not isinstance(raw_names, list)
            or any(not isinstance(item, str) or _AGENT_TOOL_NAME_PATTERN.fullmatch(item) is None for item in raw_names)
            or len(set(raw_names)) != len(raw_names)
        ):
            raise ValueError("field_opening.tools.allowed_tool_names must be a list of unique valid tool names")
        allowed_tool_names = tuple(raw_names)
    tool_roles = parse_tool_roles(value["tool_roles"], allowed_tool_names) if "tool_roles" in value else ()
    max_tools = value.get("max_tools", defaults.max_tools)
    max_tool_def = value.get("max_tool_definition_bytes", defaults.max_tool_definition_bytes)
    max_total_def = value.get("max_total_definition_bytes", defaults.max_total_definition_bytes)
    for name, number in (
        ("max_tools", max_tools),
        ("max_tool_definition_bytes", max_tool_def),
        ("max_total_definition_bytes", max_total_def),
    ):
        if not _is_positive_integer(number):
            raise ValueError(f"field_opening.tools.{name} must be a positive integer")
    if max_tool_def > max_total_def:
        raise ValueError("field_opening.tools.max_tool_definition_bytes must not exceed max_total_definition_bytes")
    raw_choice = value.get("tool_choice", list(defaults.tool_choice))
    if (
        not isinstance(raw_choice, list)
        or not raw_choice
        or any(not isinstance(item, str) or item not in DEFAULT_AGENT_TOOL_CHOICES for item in raw_choice)
        or len(set(raw_choice)) != len(raw_choice)
    ):
        raise ValueError("field_opening.tools.tool_choice must be a non-empty list of unique supported modes")
    parallel_tool_calls = value.get("parallel_tool_calls", defaults.parallel_tool_calls)
    if not isinstance(parallel_tool_calls, bool):
        raise ValueError("field_opening.tools.parallel_tool_calls must be a boolean")
    tool_call_parser, tool_call_markers = _parse_tool_call_marker_settings(value, defaults)
    return ToolsOpeningPolicy(
        enabled=enabled,
        required_role=required_role,
        allowed_tool_names=allowed_tool_names,
        max_tools=max_tools,
        max_tool_definition_bytes=max_tool_def,
        max_total_definition_bytes=max_total_def,
        tool_choice=tuple(raw_choice),
        parallel_tool_calls=parallel_tool_calls,
        tool_call_parser=tool_call_parser,
        tool_call_markers=tool_call_markers,
        tool_roles=tool_roles,
    )


def _parse_structured_limits(
    limits: object,
    defaults: StructuredOutputPolicy,
) -> tuple[int, int, int, int, tuple[str, ...]]:
    if not isinstance(limits, dict):
        raise ValueError("field_opening.structured_output.limits must be an object")
    limit_keys = {"max_schema_bytes", "max_depth", "max_properties", "max_enum_items", "allowed_keywords"}
    unknown_limits = sorted(limits.keys() - limit_keys)
    if unknown_limits:
        raise ValueError(
            f"field_opening.structured_output.limits has unknown key(s): {', '.join(unknown_limits)}"
        )
    max_schema_bytes = limits.get("max_schema_bytes", defaults.max_schema_bytes)
    max_depth = limits.get("max_depth", defaults.max_depth)
    max_properties = limits.get("max_properties", defaults.max_properties)
    max_enum_items = limits.get("max_enum_items", defaults.max_enum_items)
    for name, number in (
        ("max_schema_bytes", max_schema_bytes),
        ("max_depth", max_depth),
        ("max_properties", max_properties),
        ("max_enum_items", max_enum_items),
    ):
        if not _is_positive_integer(number):
            raise ValueError(f"field_opening.structured_output.limits.{name} must be a positive integer")
    allowed_keywords = defaults.allowed_keywords
    if "allowed_keywords" in limits:
        raw_kw = limits["allowed_keywords"]
        if (
            not isinstance(raw_kw, list)
            or not raw_kw
            or any(not _is_nonempty_string(item) for item in raw_kw)
            or len(set(raw_kw)) != len(raw_kw)
        ):
            raise ValueError(
                "field_opening.structured_output.limits.allowed_keywords must be a non-empty list of unique strings"
            )
        unsupported_kw = sorted(set(raw_kw) - set(DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS))
        if unsupported_kw:
            raise ValueError(
                "field_opening.structured_output.limits.allowed_keywords contains unsupported keyword(s): "
                + ", ".join(unsupported_kw)
            )
        allowed_keywords = tuple(raw_kw)
    return max_schema_bytes, max_depth, max_properties, max_enum_items, allowed_keywords


def _parse_structured_output(value: object) -> StructuredOutputPolicy:
    if not isinstance(value, dict):
        raise ValueError("field_opening.structured_output must be an object")
    allowed_keys = {"enabled", "required_role", "mode", "limits", "registered_sha256"}
    unknown = sorted(value.keys() - allowed_keys)
    if unknown:
        raise ValueError(f"field_opening.structured_output has unknown key(s): {', '.join(unknown)}")
    defaults = StructuredOutputPolicy()
    enabled = value.get("enabled", defaults.enabled)
    if not isinstance(enabled, bool):
        raise ValueError("field_opening.structured_output.enabled must be a boolean")
    required_role = value.get("required_role", defaults.required_role)
    if not isinstance(required_role, str) or _AGENT_ROLE_PATTERN.fullmatch(required_role) is None:
        raise ValueError("field_opening.structured_output.required_role must be a valid role name")
    mode = value.get("mode", defaults.mode)
    if mode not in {"limits", "registered"}:
        raise ValueError("field_opening.structured_output.mode must be limits or registered")

    if "limits" in value:
        max_schema_bytes, max_depth, max_properties, max_enum_items, allowed_keywords = _parse_structured_limits(
            value["limits"], defaults
        )
    else:
        max_schema_bytes = defaults.max_schema_bytes
        max_depth = defaults.max_depth
        max_properties = defaults.max_properties
        max_enum_items = defaults.max_enum_items
        allowed_keywords = defaults.allowed_keywords

    registered_sha256: tuple[str, ...] = ()
    if "registered_sha256" in value:
        raw_hashes = value["registered_sha256"]
        if (
            not isinstance(raw_hashes, list)
            or any(not isinstance(item, str) or _SHA256_HEX_PATTERN.fullmatch(item) is None for item in raw_hashes)
            or len(set(raw_hashes)) != len(raw_hashes)
        ):
            raise ValueError(
                "field_opening.structured_output.registered_sha256 must be a list of unique 64-char hex digests"
            )
        registered_sha256 = tuple(raw_hashes)

    return StructuredOutputPolicy(
        enabled=enabled,
        required_role=required_role,
        mode=mode,
        max_schema_bytes=max_schema_bytes,
        max_depth=max_depth,
        max_properties=max_properties,
        max_enum_items=max_enum_items,
        allowed_keywords=allowed_keywords,
        registered_sha256=registered_sha256,
    )


def _parse_field_opening(value: object, profile: str) -> FieldOpeningPolicy:
    if not isinstance(value, dict):
        raise ValueError("field_opening must be an object")
    unknown = sorted(value.keys() - {"tools", "structured_output", "multimodal"})
    if unknown:
        raise ValueError(f"field_opening has unknown key(s): {', '.join(unknown)}")
    if profile == "zeroday-lab":
        raise ValueError("field_opening is unavailable in profile zeroday-lab")
    if profile != "agent" and any(not isinstance(config, dict) or "enabled" not in config for config in value.values()):
        raise ValueError("field_opening requires profile agent or explicit enabled flags")
    defaults = _profile_switches(profile)
    tools = _parse_tools_opening(value["tools"]) if "tools" in value else defaults.tools
    structured = (
        _parse_structured_output(value["structured_output"])
        if "structured_output" in value
        else defaults.structured_output
    )
    multimodal = parse_multimodal_opening(value["multimodal"]) if "multimodal" in value else defaults.multimodal
    return FieldOpeningPolicy(tools, structured, multimodal, defaults.legacy_agent)


def parse_policy_time(value: str) -> datetime:
    """Parse a policy timestamp, requiring an explicit UTC offset."""

    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timezone is required")
    return parsed


def _error(path: str, loaded_at: str, code: str, message: str, sha256: str | None = None) -> PolicyState:
    return PolicyState(False, None, path, sha256, loaded_at, code, message)


def load_policy(path: str | Path) -> PolicyState:
    """Return a validated policy state without leaking file or parse exceptions."""

    path_text = str(path)
    loaded_at = _utc_now()
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return _error(path_text, loaded_at, "POLICY_NOT_FOUND", "policy file not found")
    except (OSError, ValueError) as error:
        return _error(path_text, loaded_at, "POLICY_READ_ERROR", f"could not read policy: {error}")

    return parse_policy_bytes(raw, path_text, loaded_at=loaded_at)


def parse_policy_bytes(raw: bytes, path_text: str, *, loaded_at: str | None = None) -> PolicyState:
    """Validate bytes from a policy file or a verified bundle snapshot."""
    loaded_at = loaded_at or _utc_now()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
        document = json.loads(
            text,
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except UnicodeDecodeError:
        return _error(path_text, loaded_at, "MALFORMED_JSON", "policy is not UTF-8", digest)
    except DuplicateKeyError as error:
        return _error(path_text, loaded_at, "DUPLICATE_KEY", str(error), digest)
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        return _error(path_text, loaded_at, "MALFORMED_JSON", f"invalid policy JSON: {error}", digest)

    if not isinstance(document, dict):
        return _error(path_text, loaded_at, "INVALID_POLICY", "policy must be a JSON object", digest)

    missing = sorted(_REQUIRED_FIELDS - document.keys())
    if missing:
        return _error(
            path_text,
            loaded_at,
            "MISSING_FIELD",
            f"missing policy field(s): {', '.join(missing)}",
            digest,
        )
    schema_version = document.get("schema_version")
    if not isinstance(schema_version, str) or schema_version not in _SCHEMA_FIELDS:
        return _error(path_text, loaded_at, "INVALID_POLICY", "unsupported schema_version", digest)
    allowed_fields = _SCHEMA_FIELDS[schema_version]
    unknown = sorted(document.keys() - allowed_fields)
    if unknown:
        return _error(
            path_text,
            loaded_at,
            "UNKNOWN_FIELD",
            f"unknown policy field(s): {', '.join(unknown)}",
            digest,
        )
    for name in ("policy_id", "policy_version", "target_id"):
        if not _is_nonempty_string(document[name]):
            return _error(
                path_text,
                loaded_at,
                "INVALID_POLICY",
                f"{name} must be a non-empty string",
                digest,
            )
    models = document["allowed_models"]
    if not isinstance(models, list) or not models or any(not _is_nonempty_string(model) for model in models):
        return _error(
            path_text,
            loaded_at,
            "INVALID_POLICY",
            "allowed_models must be a non-empty list of non-empty strings",
            digest,
        )
    for name in ("output_default_tokens", "output_max_tokens", "max_body_bytes"):
        if not _is_positive_integer(document[name]):
            return _error(
                path_text,
                loaded_at,
                "INVALID_POLICY",
                f"{name} must be a positive integer",
                digest,
            )
    if document["output_default_tokens"] > document["output_max_tokens"]:
        return _error(
            path_text,
            loaded_at,
            "INVALID_POLICY",
            "output_default_tokens must not exceed output_max_tokens",
            digest,
        )

    if schema_version in {"runtime-mvp/1.1", "runtime-mvp/1.2", "runtime-mvp/1.3"}:
        for name in ("valid_from", "valid_until"):
            value = document.get(name)
            if value is None:
                continue
            if not _is_nonempty_string(value):
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    f"{name} must be an ISO8601 string with a timezone",
                    digest,
                )
            try:
                parse_policy_time(value)
            except ValueError:
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    f"{name} must be an ISO8601 string with a timezone",
                    digest,
                )
        approval_ref = document.get("approval_ref")
        if approval_ref is not None and not isinstance(approval_ref, str):
            return _error(
                path_text,
                loaded_at,
                "INVALID_POLICY",
                "approval_ref must be a string",
                digest,
            )
        max_context_tokens = document.get("max_context_tokens")
        if max_context_tokens is not None:
            if not _is_positive_integer(max_context_tokens):
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    "max_context_tokens must be a positive integer",
                    digest,
                )
            if document["output_max_tokens"] >= max_context_tokens:
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    "max_context_tokens must exceed output_max_tokens",
                    digest,
                )

    profile = "default"
    extra_fields: tuple[ExtraFieldRule, ...] = ()
    max_n = 1
    cache_isolation = "off"
    field_opening: FieldOpeningPolicy | None = None
    if schema_version in {"runtime-mvp/1.2", "runtime-mvp/1.3"}:
        profile = document.get("profile", "default")
        if not isinstance(profile, str) or profile not in _PROFILES:
            return _error(
                path_text,
                loaded_at,
                "INVALID_POLICY",
                "profile must be default, zeroday-lab, agent, or multimodal",
                digest,
            )
        cache_isolation = document.get("cache_isolation", DEFAULT_CACHE_ISOLATION)
        if not isinstance(cache_isolation, str) or cache_isolation not in {"off", "per_principal"}:
            return _error(
                path_text,
                loaded_at,
                "INVALID_POLICY",
                "cache_isolation must be off or per_principal",
                digest,
            )
        if "field_opening" in document or profile in {"agent", "multimodal"}:
            try:
                field_opening = _parse_field_opening(document.get("field_opening", {}), profile)
            except ValueError as error:
                return _error(path_text, loaded_at, "INVALID_POLICY", str(error), digest)
        if "extra_fields" in document:
            try:
                extra_fields = _parse_extra_fields(document["extra_fields"])
                if cache_isolation == "per_principal" and any(rule.name == "cache_salt" for rule in extra_fields):
                    raise ValueError("extra_fields.cache_salt conflicts with per_principal cache isolation")
                if profile != "zeroday-lab":
                    _validate_default_extra_fields(extra_fields)
                if field_opening is not None and field_opening.handles_agent_fields:
                    conflict = sorted(rule.name for rule in extra_fields if rule.name in AGENT_MANAGED_REQUEST_FIELDS)
                    if conflict:
                        raise ValueError(
                            f"extra_fields cannot override agent-managed field(s): {', '.join(conflict)}"
                        )
            except ValueError as error:
                return _error(path_text, loaded_at, "INVALID_POLICY", str(error), digest)
        if "max_n" in document:
            max_n = document["max_n"]
            if not _is_positive_integer(max_n):
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    "max_n must be a positive integer",
                    digest,
                )
            if max_n > 1 and profile != "zeroday-lab":
                # The default and agent profiles keep the D-09 LAB value n=1.
                return _error(
                    path_text,
                    loaded_at,
                    "INVALID_POLICY",
                    "max_n above 1 requires profile zeroday-lab",
                    digest,
                )

    policy = Policy(
        schema_version=document["schema_version"],
        policy_id=document["policy_id"],
        policy_version=document["policy_version"],
        target_id=document["target_id"],
        allowed_models=tuple(models),
        output_default_tokens=document["output_default_tokens"],
        output_max_tokens=document["output_max_tokens"],
        max_body_bytes=document["max_body_bytes"],
        valid_from=document.get("valid_from"),
        valid_until=document.get("valid_until"),
        approval_ref=document.get("approval_ref"),
        max_context_tokens=document.get("max_context_tokens"),
        profile=profile,
        extra_fields=extra_fields,
        max_n=max_n,
        cache_isolation=cache_isolation,
    )
    if field_opening is not None:
        object.__setattr__(policy, "field_opening", field_opening)
    return PolicyState(True, policy, path_text, digest, loaded_at, None, None, raw)


# Existing policy hook imports remain valid for older consumers.
_object_without_duplicates = object_without_duplicates
_reject_json_constant = reject_json_constant

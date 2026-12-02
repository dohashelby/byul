"""Configuration for an independently opened request feature."""

from dataclasses import dataclass


DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS: tuple[str, ...] = (
    "type",
    "properties",
    "required",
    "items",
    "enum",
    "const",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "additionalProperties",
    "description",
    "title",
)


@dataclass(frozen=True)
class StructuredOutputPolicy:
    """Bounds and role rules for json_schema structured output in the agent profile."""

    enabled: bool = True
    required_role: str = "json_output"
    mode: str = "limits"
    max_schema_bytes: int = 16384
    max_depth: int = 8
    max_properties: int = 64
    max_enum_items: int = 64
    allowed_keywords: tuple[str, ...] = DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS
    registered_sha256: tuple[str, ...] = ()

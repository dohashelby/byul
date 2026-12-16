"""Configuration for an independently opened request feature."""

from dataclasses import dataclass
import re


ROLE_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,63}")
TOOL_NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")


DEFAULT_AGENT_TOOL_CHOICES: tuple[str, ...] = ("none", "named", "required", "auto")


@dataclass(frozen=True)
class ToolsOpeningPolicy:
    """Bounds and role rules for tool-calling fields in the agent profile."""

    enabled: bool = True
    required_role: str = "tool_use"
    allowed_tool_names: tuple[str, ...] | None = None
    max_tools: int = 16
    max_tool_definition_bytes: int = 8192
    max_total_definition_bytes: int = 32768
    tool_choice: tuple[str, ...] = DEFAULT_AGENT_TOOL_CHOICES
    parallel_tool_calls: bool = True
    tool_call_parser: str = "hermes"
    tool_call_markers: tuple[str, ...] | None = None

    # Additional role required for each explicitly mapped tool; omission preserves legacy behavior.
    tool_roles: tuple[tuple[str, tuple[str, ...]], ...] = ()


def parse_tool_roles(value: object, allowed_tool_names: tuple[str, ...] | None) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not isinstance(value, dict) or not value:
        raise ValueError("field_opening.tools.tool_roles must be a non-empty mapping to role lists")
    for name, roles in value.items():
        if (not isinstance(name, str) or TOOL_NAME_PATTERN.fullmatch(name) is None
                or not isinstance(roles, list) or not roles
                or any(not isinstance(role, str) or ROLE_NAME_PATTERN.fullmatch(role) is None for role in roles)
                or len(set(roles)) != len(roles)):
            raise ValueError("field_opening.tools.tool_roles requires valid tool names and non-empty unique role lists")
    if not allowed_tool_names or set(value) != set(allowed_tool_names):
        raise ValueError("field_opening.tools.tool_roles must exactly cover non-empty allowed_tool_names")
    return tuple((name, tuple(roles)) for name, roles in sorted(value.items()))

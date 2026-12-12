"""Configuration for an independently opened request feature."""

from dataclasses import dataclass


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

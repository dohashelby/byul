"""Privacy-preserving audit helpers for agent tool calls, role=tool messages, and input markers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any


DEFAULT_TOOL_CALL_PARSER_MARKERS: dict[str, tuple[str, ...]] = {
    "hermes": ("<tool_call>", "</tool_call>"),
    "qwen3_xml": ("<tool_call>", "</tool_call>"),
    "llama3_json": ("<|python_tag|>",),
    "mistral": ("[TOOL_CALLS]",),
    "deepseek_v3": ("<\uff5ctool\u2581calls\u2581begin\uff5c>", "<\uff5ctool\u2581call\u2581begin\uff5c>"),
    "internlm": ("<|action_start|>",),
    "jamba": ("<tool_calls>", "</tool_calls>"),
    "granite": ("<|tool_call|>",),
    "pythonic": (),
}


def resolve_tool_call_markers(
    parser: str,
    custom_markers: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    if custom_markers is not None:
        return custom_markers
    return DEFAULT_TOOL_CALL_PARSER_MARKERS.get(parser, ())


def summarize_tool_messages(messages: object) -> dict[str, Any]:
    """Return count, byte lengths, and SHA-256 digests for role=tool messages (never content)."""

    items: list[dict[str, Any]] = []
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict) or message.get("role") != "tool":
                continue
            content = message.get("content")
            raw = content.encode("utf-8") if isinstance(content, str) else b""
            items.append(
                {
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
    return {"count": len(items), "items": items}


def detect_tool_call_markers(
    messages: object,
    *,
    parser: str,
    custom_markers: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Flag whether any input message contains parser-specific tool-call syntax markers."""

    markers = resolve_tool_call_markers(parser, custom_markers)
    matched: list[str] = []
    if markers and isinstance(messages, list):
        seen: set[str] = set()
        for message in messages:
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if not isinstance(content, str) or not content:
                continue
            for marker in markers:
                if marker and marker not in seen and marker in content:
                    seen.add(marker)
                    matched.append(marker)
        if matched:
            matched = [m for m in markers if m in seen]
    return {
        "detected": bool(matched),
        "parser": parser,
        "matched_markers": matched,
    }


@dataclass(frozen=True)
class ObservedToolCall:
    """Privacy-preserving record of one observed response tool call (never argument text)."""

    name: str
    arguments_bytes: int
    arguments_sha256: str


class _ToolCallSlot:
    """Incremental SHA-256 and byte-length accumulator for one streamed/buffered tool call."""

    __slots__ = ("name", "_hasher", "arguments_bytes")

    def __init__(self) -> None:
        self.name: str | None = None
        self._hasher = hashlib.sha256()
        self.arguments_bytes = 0

    def update(self, name: object, arguments: object) -> None:
        if isinstance(name, str) and name:
            self.name = name
        if isinstance(arguments, str) and arguments:
            encoded = arguments.encode("utf-8")
            self._hasher.update(encoded)
            self.arguments_bytes += len(encoded)

    def to_observed(self) -> ObservedToolCall | None:
        if not self.name:
            return None
        return ObservedToolCall(
            name=self.name,
            arguments_bytes=self.arguments_bytes,
            arguments_sha256=self._hasher.hexdigest(),
        )


class ResponseToolCallAccumulator:
    """Accumulate response tool calls across buffered or SSE streaming payloads without storing bodies."""

    def __init__(self, max_calls: int = 64) -> None:
        self._max_calls = max_calls
        self._slots: dict[tuple[int, int], _ToolCallSlot] = {}

    def note_payload(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        choices = payload.get("choices")
        if not isinstance(choices, list):
            return
        for pos_choice, choice in enumerate(choices):
            if not isinstance(choice, dict):
                continue
            raw_choice_idx = choice.get("index")
            choice_idx = raw_choice_idx if isinstance(raw_choice_idx, int) and not isinstance(raw_choice_idx, bool) else pos_choice
            for container_key in ("message", "delta"):
                container = choice.get(container_key)
                if not isinstance(container, dict):
                    continue
                tool_calls = container.get("tool_calls")
                if not isinstance(tool_calls, list):
                    continue
                for pos_call, call in enumerate(tool_calls):
                    if not isinstance(call, dict):
                        continue
                    fn = call.get("function")
                    if not isinstance(fn, dict):
                        continue
                    raw_idx = call.get("index")
                    call_idx = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else pos_call
                    key = (choice_idx, call_idx)
                    slot = self._slots.get(key)
                    if slot is None:
                        if len(self._slots) >= self._max_calls:
                            continue
                        slot = _ToolCallSlot()
                        self._slots[key] = slot
                    slot.update(fn.get("name"), fn.get("arguments"))

    def finalize(self) -> tuple[ObservedToolCall, ...]:
        result: list[ObservedToolCall] = []
        for slot in self._slots.values():
            obs = slot.to_observed()
            if obs is not None:
                result.append(obs)
        return tuple(result)


def summarize_observed_tool_calls(
    observed: tuple[ObservedToolCall | str, ...] | list[ObservedToolCall | str],
    allowed_names: frozenset[str] | None,
) -> dict[str, Any] | None:
    """Build privacy-preserving response tool call summary (names, unallowed flag, and arg hashes)."""

    if not observed:
        return None
    names: list[str] = []
    calls: list[dict[str, Any]] = []
    for item in observed:
        if isinstance(item, ObservedToolCall):
            names.append(item.name)
            calls.append(
                {
                    "name": item.name,
                    "arguments_bytes": item.arguments_bytes,
                    "arguments_sha256": item.arguments_sha256,
                }
            )
        elif isinstance(item, str) and item:
            names.append(item)
    if not names:
        return None
    unique_names = list(dict.fromkeys(names))
    if allowed_names is None:
        unallowed = list(unique_names)
    else:
        unallowed = [name for name in unique_names if name not in allowed_names]
    summary: dict[str, Any] = {
        "names": unique_names,
        "unallowed_names": unallowed,
        "unallowed_detected": bool(unallowed),
    }
    if calls:
        summary["calls"] = calls
    return summary

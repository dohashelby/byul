"""Privacy-preserving audit helpers for agent tool calls, role=tool messages, and input markers."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import os
from typing import Any, Mapping


AUDIT_HMAC_KEY_ENV = "SERVING_RUNTIME_AUDIT_HMAC_KEY"
MINIMUM_AUDIT_KEY_BYTES = 32
_TOOL_ARG_DOMAIN = b"serving-runtime/tool-call-args/v1\x00"
_TOOL_MSG_DOMAIN = b"serving-runtime/tool-message/v1\x00"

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


@dataclass(frozen=True)
class AuditDigestKey:
    """Startup snapshot of the deployment HMAC key for agent audit digests (never serialized)."""

    state: str  # configured | missing | too_short | invalid
    _value: bytes | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None = None) -> "AuditDigestKey":
        source = os.environ if environ is None else environ
        candidate = source.get(AUDIT_HMAC_KEY_ENV)
        if candidate is None or candidate == "":
            return cls("missing")
        try:
            value = candidate.encode("utf-8")
        except UnicodeEncodeError:
            return cls("invalid")
        if len(value) < MINIMUM_AUDIT_KEY_BYTES:
            return cls("too_short")
        return cls("configured", value)

    @property
    def digest_status(self) -> str:
        if self.state == "configured" and self._value is not None:
            return "hmac_sha256"
        return f"key_{self.state}" if self.state in {"missing", "too_short", "invalid"} else "key_missing"

    def new_hasher(self, domain: bytes) -> hmac.HMAC | None:
        if self.state != "configured" or self._value is None:
            return None
        return hmac.new(self._value, domain, hashlib.sha256)

    def digest(self, domain: bytes, data: bytes) -> str | None:
        hasher = self.new_hasher(domain)
        if hasher is None:
            return None
        hasher.update(data)
        return hasher.hexdigest()


def _digest_status_for(key: AuditDigestKey | None) -> str:
    return key.digest_status if key is not None else "key_missing"


def resolve_tool_call_markers(
    parser: str,
    custom_markers: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    if custom_markers is not None:
        return custom_markers
    return DEFAULT_TOOL_CALL_PARSER_MARKERS.get(parser, ())


def _extract_content_text(content: object) -> str:
    """Extract concatenated text from string or OpenAI array-of-parts message content."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def summarize_tool_messages(
    messages: object,
    *,
    digest_key: AuditDigestKey | None = None,
) -> dict[str, Any]:
    """Return count, byte lengths, and keyed HMAC-SHA256 digests for role=tool messages."""

    items: list[dict[str, Any]] = []
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict) or message.get("role") != "tool":
                continue
            text = _extract_content_text(message.get("content"))
            raw = text.encode("utf-8")
            mac = digest_key.digest(_TOOL_MSG_DOMAIN, raw) if digest_key is not None else None
            entry: dict[str, Any] = {"bytes": len(raw)}
            if mac is not None:
                entry["hmac_sha256"] = mac
            items.append(entry)
    return {
        "count": len(items),
        "digest_status": _digest_status_for(digest_key),
        "items": items,
    }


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
            content = _extract_content_text(message.get("content"))
            if not content:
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
    arguments_hmac_sha256: str | None = None


class ObservedToolCallBatch(tuple):
    """Tuple of ObservedToolCall with a truncated flag when max_calls was exceeded."""

    truncated: bool

    def __new__(cls, items: list[ObservedToolCall] | tuple[ObservedToolCall, ...], *, truncated: bool = False):
        obj = super().__new__(cls, items)
        obj.truncated = truncated
        return obj


class _ToolCallSlot:
    """Incremental HMAC-SHA256 and byte-length accumulator for one streamed/buffered tool call."""

    __slots__ = ("name", "_hasher", "arguments_bytes")

    def __init__(self, digest_key: AuditDigestKey | None = None) -> None:
        self.name: str | None = None
        self._hasher = digest_key.new_hasher(_TOOL_ARG_DOMAIN) if digest_key is not None else None
        self.arguments_bytes = 0

    def update(self, name: object, arguments: object) -> None:
        if isinstance(name, str) and name:
            self.name = name
        if isinstance(arguments, str) and arguments:
            encoded = arguments.encode("utf-8")
            if self._hasher is not None:
                self._hasher.update(encoded)
            self.arguments_bytes += len(encoded)

    def to_observed(self) -> ObservedToolCall | None:
        if not self.name:
            return None
        return ObservedToolCall(
            name=self.name,
            arguments_bytes=self.arguments_bytes,
            arguments_hmac_sha256=self._hasher.hexdigest() if self._hasher is not None else None,
        )


class ResponseToolCallAccumulator:
    """Accumulate response tool calls across buffered or SSE streaming payloads without storing bodies."""

    def __init__(self, max_calls: int = 64, digest_key: AuditDigestKey | None = None) -> None:
        self._max_calls = max_calls
        self._digest_key = digest_key
        self._slots: dict[tuple[int, int], _ToolCallSlot] = {}
        self.truncated = False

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
                            self.truncated = True
                            continue
                        slot = _ToolCallSlot(self._digest_key)
                        self._slots[key] = slot
                    slot.update(fn.get("name"), fn.get("arguments"))

    def finalize(self) -> tuple[ObservedToolCall, ...]:
        result: list[ObservedToolCall] = []
        for slot in self._slots.values():
            obs = slot.to_observed()
            if obs is not None:
                result.append(obs)
        return ObservedToolCallBatch(result, truncated=self.truncated)


def summarize_observed_tool_calls(
    observed: tuple[ObservedToolCall | str, ...] | list[ObservedToolCall | str],
    allowed_names: frozenset[str] | None,
    *,
    digest_key: AuditDigestKey | None = None,
) -> dict[str, Any] | None:
    """Build privacy-preserving response tool call summary (names, unallowed flag, and keyed arg digests)."""

    if not observed:
        return None
    names: list[str] = []
    calls: list[dict[str, Any]] = []
    for item in observed:
        if isinstance(item, ObservedToolCall):
            names.append(item.name)
            entry: dict[str, Any] = {
                "name": item.name,
                "arguments_bytes": item.arguments_bytes,
            }
            if item.arguments_hmac_sha256 is not None:
                entry["arguments_hmac_sha256"] = item.arguments_hmac_sha256
            calls.append(entry)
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
        summary["digest_status"] = _digest_status_for(digest_key)
        if getattr(observed, "truncated", False):
            summary["truncated"] = True
        summary["calls"] = calls
    return summary

"""Validation for request identifiers shared by relay and observation."""

import re


def validated_sglang_response_rid(value: object) -> str | None:
    """Return an opaque SGLang response correlation ID."""
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) else None

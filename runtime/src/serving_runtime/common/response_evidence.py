"""Allowlisted response audit flags shared by the gateway and observation readers."""
from typing import Any

FIELDS = ("checked", "removed", "failed", "error_projected")


def safe_response_evidence(value: Any) -> dict[str, bool]:
    if not isinstance(value, dict):
        return {}
    return {key: value[key] for key in FIELDS if type(value.get(key)) is bool}

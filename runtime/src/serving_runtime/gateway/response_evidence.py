"""Value-free evidence of response protection actually executed by the relay."""

from serving_runtime.common.response_evidence import FIELDS as FIELDS, safe_response_evidence as safe_response_evidence


def note_response_evidence(decision, state: str) -> None:
    updates = {
        "checked": {"checked": True},
        "removed": {"checked": True, "removed": True},
        "failed": {"failed": True},
        "error_projected": {"error_projected": True},
    }
    if state not in updates:
        raise ValueError("unknown response protection state")
    decision.response_evidence.update(updates[state])


def response_decision(allowed):
    """Start each relay invocation with independent proof, preserving legacy metadata."""
    from dataclasses import replace
    from .validator import attach_agent_meta, attach_image_meta
    decision = replace(allowed, response_evidence={})
    attach_agent_meta(decision, tools_meta=allowed.tools_meta, schema_meta=allowed.schema_meta,
        allowed_response_tool_names=allowed.allowed_response_tool_names,
        tool_messages_meta=allowed.tool_messages_meta, tool_call_markers_meta=allowed.tool_call_markers_meta)
    return attach_image_meta(decision, allowed.image_meta)

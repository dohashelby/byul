"""Explicit REQ-13 leaf policy candidate for the owned SGLang test route.

The earlier top-level declaration is retained as an immutable policy revision.
This module creates a new DRAFT revision; it never asserts organizational
approval or alters the original Guard pack or vLLM selection.
"""

from __future__ import annotations

import re

from guard.models import Policy

from .req13_response_boundary import ERROR_LEAVES, RESPONSE_LEAVES


_OLD_RESPONSE = ("id", "object", "created", "model", "choices", "usage")
_OLD_ERROR = ("message", "type", "code")
_FORBIDDEN = ("echo", "prompt_logprobs", "logprobs")


def selected_leaf_values(policy, *, expected_sha256):
    if (not isinstance(policy, Policy) or not policy.hash_ok()
            or policy.content_sha256 != expected_sha256 or policy.status.value != "DRAFT"):
        raise ValueError("REQ13_SOURCE_POLICY_UNVERIFIED")
    values = policy.values.get("REQ-13")
    if (type(values) is not dict or set(values) != {"allowed_response_fields", "allowed_error_fields",
                                                "forbidden_return_options", "required_targets"}
            or tuple(values["allowed_response_fields"]) != _OLD_RESPONSE
            or tuple(values["allowed_error_fields"]) != _OLD_ERROR
            or tuple(values["forbidden_return_options"]) != _FORBIDDEN
            or values["required_targets"] != ["gateway"]):
        raise ValueError("REQ13_SOURCE_POLICY_VALUES_CHANGED")
    return {"allowed_response_fields": list(RESPONSE_LEAVES),
            "allowed_error_fields": list(ERROR_LEAVES),
            "forbidden_return_options": list(_FORBIDDEN), "required_targets": ["gateway"]}


def draft_leaf_policy(policy, *, expected_sha256, proposal_sha256):
    values = selected_leaf_values(policy, expected_sha256=expected_sha256)
    if type(proposal_sha256) is not str or re.fullmatch(r"[0-9a-f]{64}", proposal_sha256) is None:
        raise ValueError("REQ13_POLICY_PROPOSAL_HASH_INVALID")
    document = policy.to_dict()
    document.update(revision=policy.revision + 1, content_sha256="",
                    values={**policy.values, "REQ-13": values},
                    source_document_sha256=proposal_sha256,
                    confirmed_by=None, confirmed_at=None)
    candidate = Policy.model_validate(document).seal()
    if candidate.status.value != "DRAFT" or not candidate.hash_ok():
        raise ValueError("REQ13_POLICY_PROPOSAL_INVALID")
    return candidate

"""The selected Gateway must enforce the declared leaf boundary on delivered bytes."""
import json

import pytest

from guard_sglang.req13_response_boundary import (ERROR_LEAVES, RESPONSE_LEAVES,
                                                    project_req13_response)


def _raw(value):
    return json.dumps(value, separators=(",", ":")).encode()


@pytest.mark.parametrize("version", ("0.5.23", "0.5.22"))
def test_response_projection_retains_required_output_and_removes_internal_fields(version):
    original = {"id": "reply-" + version, "object": "chat.completion", "created": 1,
                "model": "test-model", "choices": [{"index": 0, "finish_reason": "stop",
                "matched_stop": "private", "message": {"role": "assistant", "content": "answer",
                "reasoning_content": "private"}}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3,
                "reasoning_tokens": 1}, "metadata": {"weight_version": "private"}}
    delivered, receipt = project_req13_response(_raw(original), status=200)
    assert json.loads(delivered)["choices"][0]["message"]["content"] == "answer"
    assert set(receipt["delivered_leaf_names"]) <= set(RESPONSE_LEAVES)
    assert "choices[].message.reasoning_content" in receipt["removed_leaf_names"]
    assert "private" not in json.dumps(receipt)


def test_error_projection_keeps_reason_code_and_generic_message():
    delivered, receipt = project_req13_response(_raw({"error": {"code": "INVALID_REQUEST",
        "message": "private filesystem path", "result": "INVALID", "source": "engine",
        "request_id": "secret"}}), status=400)
    assert json.loads(delivered) == {"error": {"code": "INVALID_REQUEST", "message": "request rejected"}}
    assert set(receipt["delivered_leaf_names"]) == set(ERROR_LEAVES)
    assert "private filesystem path" not in json.dumps(receipt)


@pytest.mark.parametrize("raw,status", [
    (b'{"id":"a","id":"b"}', 200),
    (_raw({"error": {"code": "INVALID_REQUEST"}}), 200),
    (_raw({"error": {"code": "INVALID_REQUEST"}}), 500),
    (_raw({"error": {"code": "invalid code"}}), 400),
])
def test_missing_or_invalid_input_fails_before_delivery(raw, status):
    with pytest.raises(ValueError):
        project_req13_response(raw, status=status)

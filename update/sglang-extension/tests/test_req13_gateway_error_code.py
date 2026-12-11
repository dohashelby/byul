"""Keep only a bounded Gateway rejection code in REQ-13 receipt metadata."""

import json

from guard_sglang.native_c.response_wire import ResponseReceiptRunner


def test_gateway_rejection_code_without_error_message():
    runner = ResponseReceiptRunner(lambda *_args, **_kw: None,
                                   {"cases": [{"target": "gateway", "case": "normal"}]},
                                   {"gateway": "http://private"}, probe_source="probe.py")
    request = {"id": "normal", "body": {"model": "test-model", "temperature": 0}}

    def receipt(body):
        return runner._receipt("gateway", request,
                               {"outcome": 400, "body": json.dumps(body)},
                               {"returncode": 0, "capture": {"complete": True}}, 1, 2)

    kept = receipt({"error": {"code": "UNSUPPORTED_FIELD", "message": "private detail"}})
    assert kept["gateway_error_code"] == "UNSUPPORTED_FIELD"
    assert "private detail" not in json.dumps(kept)
    assert receipt({"error": {"code": "bad detail", "message": "private detail"}})["gateway_error_code"] is None
    assert receipt({"error": {"message": "private detail"}})["gateway_error_code"] is None

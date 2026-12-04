"""The local receiver records its own receipt without persisting a body."""

from contextlib import closing
import http.client
import json
import threading

import pytest

from guard.models import sha256_hex
from guard_sglang.usage_sink import open_usage_sink


def test_independent_loopback_receiver_records_hash_and_clock():
    receipts = []
    payload = b'{"example_count":3,"example_private_field":"EXAMPLE-body-sentinel"}'
    with open_usage_sink(address="127.0.0.1", port=0, scope_sha256="9" * 64,
                         allowed_fields=["example_count"], receive=receipts.append) as server:
        server.timeout = 2
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        try:
            with closing(http.client.HTTPConnection(*server.server_address, timeout=2)) as connection:
                connection.request("POST", "/usage", payload, {"Content-Type": "application/json"})
                response = connection.getresponse()
                assert response.status == 204
        finally:
            thread.join(3)
    assert len(receipts) == 1 and b"EXAMPLE-body-sentinel" not in receipts[0]
    assert b"example_private_field" not in receipts[0]
    row = json.loads(receipts[0])
    assert row["payload_sha256"] == sha256_hex(payload)
    assert row["allowed_fields_seen"] == ["example_count"] and row["unapproved_field_count"] == 1
    assert row["received_at"] and row["receiver_monotonic_ns"] > 0
    assert not row["sender_authenticated"] and not row["tls"]


@pytest.mark.parametrize("address", ["0.0.0.0", "192.168.1.1"])
def test_receiver_accepts_no_wildcard_or_plaintext_private_interface(address):
    with pytest.raises(ValueError, match="SCOPE_INVALID"):
        open_usage_sink(address=address, port=8080, scope_sha256="0" * 64,
                        allowed_fields=["example_count"], receive=lambda receipt: None)

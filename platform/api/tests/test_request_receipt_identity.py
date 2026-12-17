"""Receipt and authenticated identity must belong to this request."""
from byul_platform.sources.runtime import request_detail_doc

A, B = "a" * 32, "b" * 32


def detail(receipts, *, final_id=A, authenticated=True):
    return request_detail_doc({
        "request_id": A, "backend_kind": "vllm", "evidence_state": "received",
        "evidence_summary": "engine receipt confirmed",
        "gateway_records": [{"phase": "final", "request_id": final_id, "backend_kind": "vllm",
            "auth": {"state": "authenticated" if authenticated else "unavailable",
                     "principal_id": "account-A" if final_id == A else "account-B", "roles": ["inference"]}}],
        "engine_receipts": receipts,
    })


def test_same_request_receipt_and_authenticated_final():
    own = {"request_id": A, "received_at": "2026-12-16T00:00:00Z"}
    doc = detail([own])
    assert doc["engine_receipts"]["count"] == 1
    assert doc["native"]["engine_receipts"] == [own]
    assert doc["auth"]["principal_id"] == "account-A"
    assert doc["evidence_state"] == "received"


def test_foreign_or_missing_receipt_id_is_not_received():
    for receipt in ({"request_id": B}, {}, {"request_id": None}):
        doc = detail([receipt])
        assert doc["engine_receipts"] == {"count": 0, "first_received_at": None}
        assert doc["native"]["engine_receipts"] == []
        assert doc["evidence_state"] == "unknown"
        assert doc["evidence_summary"] != "engine receipt confirmed"


def test_mixed_receipts_preserve_only_matching_evidence():
    own = {"request_id": A, "received_at": "2026-12-16T00:00:01Z"}
    doc = detail([{"request_id": B, "received_at": "2026-12-16T00:00:00Z"}, own, {}])
    assert doc["engine_receipts"] == {"count": 1, "first_received_at": own["received_at"]}
    assert doc["native"]["engine_receipts"] == [own]
    assert doc["auth"]["principal_id"] == "account-A"


def test_other_request_final_cannot_supply_account():
    doc = detail([{"request_id": A}], final_id=B)
    assert doc["auth"]["principal_id"] is None
    assert doc["auth"]["state"] is None


def test_unauthenticated_final_cannot_supply_account():
    doc = detail([{"request_id": A}], authenticated=False)
    assert doc["auth"]["principal_id"] is None
    assert doc["auth"]["roles"] == []

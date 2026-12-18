"""Bulk evidence uses the same verification rules as per-request details."""

from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch

from serving_runtime.observation import kv_window
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore


NOW = datetime(2026, 1, 1, 2, tzinfo=timezone.utc)


def request(key, group, *, user="customer", session="session", second=0, result="ALLOWED"):
    end = NOW + timedelta(seconds=second)
    common = dict(request_id=key*32, backend_kind="vllm", observation_session_id=session,
                  environment="test", run_id="run", auth=dict(state="authenticated", principal_id=user, group_id=group))
    return [
        dict(common, phase="started", recorded_at=(end-timedelta(seconds=2)).isoformat()),
        dict(common, phase="final", recorded_at=end.isoformat(), decision={"result": result},
             request={"cache_isolation": {"applied": True}},
             delivery={"attempted": True, "backend_pod": dict(source="direct_pod", pod_name="engine",
                                                             pod_uid="pod", node="worker", namespace="serving")}),
    ]


def audit(key, hits, second=0):
    return dict(record_kind="kv_prefix_reuse", schema_version="engine-audit-kv/1.0", request_id=key*32,
                wall=(NOW+timedelta(seconds=second-1)).isoformat(), pod_uid="pod",
                hits=[{"source_request_id": h*32, "block_hmac": "1"*64} for h in hits])


def load(tmp_path, rows, events):
    gateway = JsonlStore(tmp_path/"gateway.jsonl")
    gateway.path.write_text("".join(json.dumps(row)+"\n" for row in rows))
    gateway.path.chmod(0o600)
    engine = tmp_path/"audit"
    engine.mkdir(exist_ok=True)
    (engine/"audit.jsonl").write_text("".join(json.dumps(event)+"\n" for event in events))
    service = QueryService(gateway, JsonlStore(tmp_path/"receipts.jsonl"), lambda: {}, engine_audit_path=str(engine))
    with patch.object(kv_window, "utc_now_datetime", return_value=NOW):
        return service.kv_reuse_window(30)


def test_bulk_consumer_producer_identity_boundaries_and_fixed_io(tmp_path):
    rows = (request("a", "sales", user="private1", second=-1900)
            + request("b", "sales", user="private2", second=-1901)
            + request("c", "sales", second=-1800) + request("d", "support")
            + request("e", "support", result="DENIED") + request("f", "support", second=1))
    with patch.object(kv_window, "_read_snapshot", wraps=kv_window._read_snapshot) as gateway, \
            patch.object(kv_window, "read_engine_audit_window", wraps=kv_window.read_engine_audit_window) as engine:
        payload = load(tmp_path, rows, [audit("c", "", -1800), audit("d", "abbc")])
    assert gateway.call_count == engine.call_count == 1
    assert not payload["incomplete"] and not payload["truncated"]
    item, zero = payload["items"]
    assert zero["cross_principal_blocks"] == 0 and zero["reason"] is None
    assert item["producers"] == [{"group_id": "sales", "blocks": 3}]
    assert item["group_id"] == "support" and item["cache_isolation_applied"] is True
    assert item["cross_principal_blocks"] == 3 and item["same_principal_blocks"] == 1
    assert item["source_unknown_blocks"] == 0
    for secret in ("private", "block_hmac", "a"*32, "b"*32):
        assert secret not in json.dumps(payload)


def test_uncertain_producers_are_not_attributed(tmp_path):
    rows = request("a", "sales", session="another", user="first", second=-2000) + request("b", "support")
    payload = load(tmp_path, rows, [audit("b", "a")])
    assert payload["incomplete"]
    item = payload["items"][0]
    assert item["reason"] == "producer_unverified" and item["source_unknown_blocks"] == 1
    assert item["producers"] == []


def test_incomplete_is_not_zero(tmp_path):
    rows = request("a", "sales")
    for events in ([], [audit("a", "")]*2):
        payload = load(tmp_path, rows, events)
        assert payload["incomplete"] and payload["items"][0]["cross_principal_blocks"] is None
    for flag in ("truncated", "corrupt_lines", "relay_gap_overlap", "dropped_span_reports"):
        with patch.object(kv_window, "read_engine_audit_window", return_value=([audit("a", "")], {flag: True})):
            payload = load(tmp_path, rows, [])
        assert payload["incomplete"] and payload["items"][0]["reason"] == "audit_window_incomplete"
        assert payload["truncated"] == (flag == "truncated")
    with patch("serving_runtime.observation.kv_journal.DEFAULT_MAX_READ_BYTES", 1):
        payload = load(tmp_path, rows, [])
    assert payload["truncated"] and payload["incomplete"] and not payload["items"]


def test_conflicting_finals_and_mixed_session_do_not_export_counts(tmp_path):
    rows = request("a", "sales")
    duplicate = load(tmp_path, rows + request("a", "support"), [audit("a", "")])
    assert duplicate["incomplete"] and duplicate["items"] == []
    rows[0]["observation_session_id"] = "other"
    mixed = load(tmp_path, rows, [audit("a", "")])
    assert mixed["incomplete"] and mixed["items"][0]["cross_principal_blocks"] is None


def test_real_span_loss_invalidates_detail_and_rollup(tmp_path):
    row = audit("a", "")
    loss = dict(record_kind="audit_span_loss", schema_version="runtime-audit-span-loss/1.0",
                start_wall=row["wall"], end_wall=row["wall"], dropped_spans=2)
    payload = load(tmp_path, request("a", "sales"), [row, loss])
    assert payload["incomplete"] and payload["items"][0]["reason"] == "audit_window_incomplete"
    service = QueryService(JsonlStore(tmp_path/"gateway.jsonl"), JsonlStore(tmp_path/"receipts.jsonl"),
                           lambda: {}, engine_audit_path=str(tmp_path/"audit"))
    assert service.detail("a"*32, lambda _: {}, "session", include_kv=True)["kv_prefix_reuse_reason"] == "audit_window_incomplete"


def test_dashboard_identity_is_authenticated_final_only(tmp_path):
    gateway = JsonlStore(tmp_path/"journal.jsonl")
    service = QueryService(gateway, JsonlStore(tmp_path/"receipts.jsonl"), lambda: {})
    gateway.append(request("a", "sales")[0])
    invalid = request("b", "ops")[1]
    invalid["auth"]["state"] = "invalid"
    gateway.append(invalid)
    gateway.append(request("c", "sales")[1])
    rows = {r["request_id"]: r for r in service.dashboard_requests(include_identity=True)["requests"]}
    for key in ("a", "b"):
        assert "principal_id" not in rows[key*32] and "group_id" not in rows[key*32]
    assert rows["c"*32]["group_id"] == "sales"


def test_large_journal_uses_verified_stream_and_busy_reads_do_not_return_zero(tmp_path):
    with patch("serving_runtime.observation.kv_journal._DASHBOARD_BYTES", 10):
        payload = load(tmp_path, request("a", "sales"), [audit("a", "")])
    assert not payload["incomplete"] and payload["items"][0]["same_principal_blocks"] == 0
    with kv_window._BULK_READER:
        payload = load(tmp_path, request("a", "sales"), [audit("a", "")])
    assert payload["incomplete"] and not payload["items"]


def test_later_appends_do_not_change_captured_window(tmp_path):
    original = JsonlStore._stable_tail

    def append_after_capture(store, size):
        captured = original(store, size)
        store.append(request("b", "support", second=1)[1])
        return captured

    with patch.object(JsonlStore, "_stable_tail", append_after_capture):
        payload = load(tmp_path, request("a", "sales"), [audit("a", "")])
    assert not payload["incomplete"] and len(payload["items"]) == 1

"""Large retained journals preserve originals and expose finite live query scope."""

import json
from types import SimpleNamespace

import pytest

from serving_runtime.observation.query import QueryService, QueryWindowIncompleteError
from serving_runtime.observation.store import JsonlStore
from serving_runtime.gateway.http_handler import Handler as MVPRequestHandler


def row(request_id, *, backend="vllm"):
    return {
        "request_id": request_id,
        "phase": "final",
        "backend_kind": backend,
        "observation_session_id": "a" * 32,
        "recorded_at": "2026-11-08T00:00:00+00:00",
        "decision": {"result": "ALLOWED", "reason_code": "allowed"},
        "request": {"model": "m" * 128, "max_tokens": 32},
        "delivery": {"attempted": True, "response": "completed"},
    }


def stores(tmp_path):
    gateway = JsonlStore(tmp_path / "gateway.jsonl")
    engine = JsonlStore(tmp_path / "engine.jsonl")
    gateway.append(row("1" * 32))
    return gateway, engine, QueryService(gateway, engine, lambda: {"ok": True}, "a" * 32)


def test_polling_is_bounded_and_old_retained_request_uses_targeted_stream(tmp_path, monkeypatch):
    gateway, engine, service = stores(tmp_path)
    with gateway.path.open("ab") as stream:
        for n in range(10000):
            stream.write((json.dumps(row(f"{n + 100:032x}")) + "\n").encode())
    original_size = gateway.path.stat().st_size

    def forbidden():
        raise AssertionError("polling must never load a complete journal")

    monkeypatch.setattr(gateway, "read_all", forbidden)
    monkeypatch.setattr(engine, "read_all", forbidden)
    summary = service.summary()
    assert summary["window"]["counts_lower_bound"] is True
    assert summary["total"] <= 4096
    page = service.request_page(limit=20)
    assert len(page["requests"]) == 20
    assert page["window"]["truncated"] is True
    assert page["window"]["counts_lower_bound"] is True
    detail = service.detail("1" * 32, lambda rid: {"status": "unknown"}, "a" * 32)
    assert detail["gateway_records"][0]["request_id"] == "1" * 32
    assert detail["window"]["gateway_search_complete"] is True
    assert gateway.path.stat().st_size == original_size


def test_omitted_old_uuid_is_unknown_not_not_found_or_false_engine_absence(tmp_path):
    gateway, engine, service = stores(tmp_path)
    with gateway.path.open("r+b") as stream:
        stream.seek(65 * 1024 * 1024)
        stream.write(b"\n" + (json.dumps(row("2" * 32)) + "\n").encode())
    with pytest.raises(QueryWindowIncompleteError):
        service.detail("1" * 32, lambda rid: {"status": "not_found"}, "a" * 32)
    assert service.detail("2" * 32, lambda rid: {"status": "unknown"}, "a" * 32)["window"]["truncated"] is True
    errors = []
    handler = object.__new__(MVPRequestHandler)
    handler.dependencies = SimpleNamespace(
        queries=service, receipt_lookup=lambda rid: {}, observation_session_id="a" * 32
    )
    handler._send_query_error = lambda *args: errors.append(args)
    handler._request_detail("1" * 32)
    assert errors[0][:2] == (503, "REQUEST_WINDOW_INCOMPLETE")


def test_corrupt_engine_line_still_prevents_negative_receipt_claim(tmp_path):
    gateway, engine, service = stores(tmp_path)
    gateway.path.write_text(json.dumps(row("1" * 32, backend="mock")) + "\n")
    engine.append({"request_id": "2" * 32})
    with engine.path.open("ab") as stream:
        stream.write(b"broken json\n")
    detail = service.detail("1" * 32, lambda rid: {"status": "not_found"}, "a" * 32)
    assert detail["evidence_state"] == "unknown"
    assert detail["corrupt_lines"]["engine"] == 1


def test_corrupt_gateway_row_cannot_establish_absence(tmp_path):
    gateway, engine, service = stores(tmp_path)
    gateway.path.write_bytes(b'{"request_id":"' + b"1" * 32 + b'",broken\n')
    with pytest.raises(QueryWindowIncompleteError):
        service.detail("1" * 32, lambda _: {"status": "not_found"}, "a" * 32)


def test_unrelated_corruption_does_not_claim_retained_history_was_omitted(tmp_path):
    gateway, engine, service = stores(tmp_path)
    with gateway.path.open("ab") as stream:
        stream.write(b"broken json\n")
    detail = service.detail("1" * 32, lambda _: {"status": "not_found"}, "a" * 32)
    assert detail["corrupt_lines"]["gateway"] == 1
    assert detail["window"]["gateway_search_complete"] is False
    assert detail["window"]["truncated"] is False
    assert "조회 범위 밖" not in detail["evidence_summary"]


def test_started_record_is_recovered_when_final_is_inside_tail(tmp_path):
    gateway, engine, service = stores(tmp_path)
    started = row("1" * 32)
    started["phase"] = "started"
    gateway.path.write_text(json.dumps(started) + "\n")
    with gateway.path.open("ab") as stream:
        noise = (json.dumps(row("2" * 32)) + "\n").encode()
        for _ in range(10000):
            stream.write(noise)
        stream.write((json.dumps(row("1" * 32)) + "\n").encode())
    detail = service.detail("1" * 32, lambda _: {"status": "unknown"}, "a" * 32)
    assert [r["phase"] for r in detail["gateway_records"]] == ["started", "final"]
    assert detail["window"]["gateway_search_complete"] is True


def test_started_only_never_claims_final_delivery_or_http_success(tmp_path):
    gateway, engine, service = stores(tmp_path)
    pending = row("1" * 32)
    pending["phase"] = "started"
    pending["delivery"]["attempted"] = False
    gateway.path.write_text(json.dumps(pending) + "\n")
    detail = service.detail("1" * 32, lambda _: {"status": "not_found"}, "a" * 32)
    assert detail["final_state"]["result"] == "INCOMPLETE"
    assert detail["final_state"]["http_status"] is None
    assert detail["final_state"]["delivery"]["attempted"] is None
    assert "미전달 확인" not in detail["evidence_summary"]


def test_dashboard_3100_requests_counted_once_without_expanding_raw_list(tmp_path):
    gateway, _, service = stores(tmp_path)
    with gateway.path.open("w") as out:
        for i in range(3100):
            base = row(f"{i:032x}")
            base["private"] = "sensitive" * 160
            if i < 3000:
                for phase in ("started", "response_started"):
                    print(json.dumps({**base, "phase": phase}), file=out)
            else:
                base["decision"] = {"result": "DENIED", "reason_code": "NOT_ALLOWED"}
            print(json.dumps(base), file=out)
        print(json.dumps(base), file=out)  # duplicate final
    assert gateway.path.stat().st_size > 4 * 1024**2
    assert service.summary()["window"]["truncated"]
    assert len(service.request_page(limit=1000)["requests"]) <= 1000
    payload = service.dashboard_summary()
    assert payload["counts"]["ALLOWED"] == 3000
    assert payload["counts"]["DENIED"] == 100
    assert payload["total"] == len(payload["trend"]) == 3100
    assert not payload["window"]["counts_lower_bound"]
    assert "sensitive" not in json.dumps(payload)
    assert all(set(p) == {"result", "recorded_at", "reason_code"} for p in payload["trend"])


def test_dashboard_reports_cuts_corrupt_and_incomplete(tmp_path, monkeypatch):
    from serving_runtime.observation import request_trend
    gateway, _, service = stores(tmp_path)
    gateway.append({**row("2" * 32), "phase": "started"})
    assert service.dashboard_summary()["incomplete"] == 1
    with gateway.path.open("ab") as stream:
        stream.write(b'bad\n{"partial"')
    summary = service.dashboard_summary()
    assert summary["total"] == 2 and summary["window"]["truncated"]
    assert summary["corrupt_lines"]["gateway"] == 2
    gateway.path.write_text("".join(json.dumps(row(f"{i:032x}"))+"\n" for i in range(5)))
    for name, cap in [("_MAX_BYTES", 800), ("_MAX_ROWS", 2), ("_MAX_REQUESTS", 2)]:
        with monkeypatch.context() as patch:
            patch.setattr(request_trend, name, cap)
            summary = service.dashboard_summary()
            assert summary["total"] < 5 and summary["window"]["counts_lower_bound"]


def test_dashboard_requires_read_permission_and_does_not_export_details(tmp_path):
    _, _, service = stores(tmp_path)
    calls = []
    handler = object.__new__(MVPRequestHandler)
    handler.path = "/api/summary?trend=1"
    handler.request_header = lambda name: None
    handler._send_read_refusal = handler._send_json = lambda *args: calls.append(args)
    handler.dependencies = SimpleNamespace(queries=service, authorize_read=lambda _: (403, "NO", "denied"))
    handler.do_GET()
    assert calls[-1][0] == 403
    handler.dependencies.authorize_read = lambda _: None
    handler.do_GET()
    assert calls[-1][0] == 200 and len(calls[-1][1]["trend"]) == 1
    assert "gateway_records" not in calls[-1][1]


def test_dashboard_bound_and_reader_limit(tmp_path, monkeypatch):
    from serving_runtime.observation import request_trend
    gateway, engine, service = stores(tmp_path)
    with pytest.raises(ValueError):
        gateway._stable_tail(48 * 1024 ** 2 + 1)
    monkeypatch.setattr(request_trend, "_READER_WAIT_S", 0.02)
    with request_trend._READER, pytest.raises(OSError, match="overview read in progress"):
        service.dashboard_summary()
    engine.append({"request_id": "2" * 32})
    with engine.path.open("ab") as stream:
        stream.write(b"bad-record\n")
    assert service.dashboard_summary()["corrupt_lines"] == {"gateway": 0, "engine": 1}


def test_dashboard_list_and_trend_share_scope(tmp_path):
    gateway, _, service = stores(tmp_path)
    with gateway.path.open("wb") as stream:
        for i in range(3100):
            entry = row(f"{i:032x}")
            entry["private"] = "sensitive" * 180
            if i >= 3000:
                entry["decision"]["result"] = "DENIED"
            stream.write((json.dumps(entry) + "\n").encode())
    assert service.request_page(limit=1000)["window"]["truncated"]
    page = service.dashboard_requests()
    assert page["window"] == service.dashboard_summary()["window"]
    assert not page["window"]["truncated"]
    assert len(page["requests"]) == 3100
    assert {item["request_id"] for item in page["requests"]} == {f"{i:032x}" for i in range(3100)}
    assert sum(x["result"] == "DENIED" for x in page["requests"]) == 100
    assert "sensitive" not in json.dumps(page)
    assert "gateway_records" not in page


def test_dashboard_prefers_final_to_later_started_and_preserves_open_stream_state(tmp_path):
    gateway, _, service = stores(tmp_path)
    finished, streaming, orphan = "1" * 32, "2" * 32, "3" * 32
    gateway.append({**row(finished), "phase": "started"})
    gateway.append({**row(streaming), "phase": "started", "stream": True})
    gateway.append({**row(streaming), "phase": "response_started", "stream": True,
                    "response_started": True, "http_start_status": 200})
    gateway.append({**row(orphan), "phase": "response_started", "stream": True,
                    "response_started": True, "http_start_status": 200})

    page = service.dashboard_requests()
    views = {view["request_id"]: view for view in page["requests"]}
    assert set(views) == {finished, streaming}
    assert views[finished]["result"] == "ALLOWED"
    assert views[streaming]["result"] == "INCOMPLETE"
    assert views[streaming]["http_start_status"] == 200
    assert views[streaming]["response_started"] is True
    assert views[streaming]["delivery"]["attempted"] is None
    assert "unobserved_audit_phases" not in views[streaming]
    summary = service.dashboard_summary()
    assert summary["counts"]["ALLOWED"] == summary["incomplete"] == 1
    assert summary["window"]["counts_lower_bound"]


def test_dashboard_concurrent_polling_bounds_readers_and_recovers(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    gateway, _, service = stores(tmp_path)
    from serving_runtime.observation import request_trend

    monkeypatch.setattr(request_trend, "_READER_WAIT_S", 0.02)
    capture = gateway._stable_tail
    captured, finish = Event(), Event()

    def wait_after_capture(limit):
        snapshot = capture(limit)
        captured.set()
        assert finish.wait(4)
        return snapshot

    monkeypatch.setattr(gateway, "_stable_tail", wait_after_capture)
    with ThreadPoolExecutor(max_workers=1) as workers:
        pending = workers.submit(service.dashboard_requests)
        try:
            assert captured.wait(4)
            gateway.append(row("2" * 32))
            with pytest.raises(OSError, match="overview read in progress"):
                service.dashboard_summary()
        finally:
            finish.set()
        assert {item["request_id"] for item in pending.result()["requests"]} == {"1" * 32}
    assert service.dashboard_summary()["total"] == 2


def test_dashboard_requests_role_boundary_and_query_contract(tmp_path):
    gateway, _, service = stores(tmp_path)
    gateway.append({**row("9" * 32), "target_id": "historical-target",
                    "auth": {"principal_id": "private-identity"}, "private": "private-audit"})
    gateway.append({**row("8" * 32), "target_id": "/unsafe-target"})
    calls = []
    handler = object.__new__(MVPRequestHandler)
    handler.path = "/api/requests?dashboard=1"
    handler.request_header = lambda _: None
    handler._send_read_refusal = handler._send_json = handler._send_query_error = lambda *args: calls.append(args)
    handler.dependencies = SimpleNamespace(queries=service, authorize_read=lambda _: (403, "NO", "denied"))
    handler.do_GET()
    assert calls[-1][0] == 403
    handler.dependencies.authorize_read = lambda _: None
    handler.do_GET()
    status, body = calls[-1]
    assert status == 200 and body["detail_level"] == "summary"
    views = {r["request_id"]: r for r in body["requests"]}
    assert set(views) == {"1" * 32, "8" * 32, "9" * 32}
    assert views["9" * 32]["target_id"] == "historical-target"
    assert "target_id" not in views["8" * 32]
    assert "gateway_records" not in body and "private-" not in json.dumps(body)
    for extra in ("&include_records=1", "&limit=1000", "&dashboard=1"):
        handler.path = "/api/requests?dashboard=1" + extra
        handler.do_GET()
        assert calls[-1][0] == 400


def test_dashboard_read_waits_through_one_second_overlap(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    gateway, _, service = stores(tmp_path)
    captured, release = Event(), Event()
    capture = gateway._stable_tail

    def wait_once(limit):
        snapshot = capture(limit)
        if not captured.is_set():
            captured.set()
            assert release.wait(3)
        return snapshot

    monkeypatch.setattr(gateway, "_stable_tail", wait_once)
    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(service.dashboard_requests)
        try:
            assert captured.wait(2)
            second = workers.submit(service.dashboard_summary)
            done = Event()
            second.add_done_callback(lambda _: done.set())
            assert not done.wait(1.1)
            gateway.append(row("2" * 32))
        finally:
            release.set()
        assert len(first.result()["requests"]) == 1
        assert second.result()["total"] == 2


def test_missing_backend_never_claims_mock_receipt_or_contacts_live_engine(tmp_path):
    gateway, engine, service = stores(tmp_path)
    rid = "4" * 32
    legacy = row(rid)
    del legacy["backend_kind"]
    gateway.append(legacy)
    engine.append({"request_id": rid, "kind": "receipt"})
    detail = service.detail(rid, lambda _: pytest.fail("unidentified engine queried"), "a" * 32)
    assert detail["backend_kind"] is None and detail["final_state"]["backend_kind"] is None
    assert detail["engine_receipts"] == [] and detail["evidence_state"] == "unknown"
    assert detail["engine_live"]["status"] == "unknown"

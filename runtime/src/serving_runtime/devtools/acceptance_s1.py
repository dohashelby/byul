"""Streaming, concurrency and request deadline acceptance cases."""

from __future__ import annotations

import http.client
import socket
import struct
import threading
import time
from typing import Any

from serving_runtime.observation.store import JsonlStore

from .acceptance_runner import EXAMPLE_POLICY, AcceptanceResult, AcceptanceRunner, stream_body, wait_for, final_record


def run_s1_01(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start(engine_options={"stream_events": 3, "stream_interval_s": 0.12, "split_writes": True})
    if runner.gateway is None or runner.engine is None:
        raise RuntimeError("servers are not running")
    connection = http.client.HTTPConnection(*runner.gateway.address, timeout=3)
    connection.request(
        "POST",
        "/v1/chat/completions",
        body=stream_body(),
        headers={"Content-Type": "application/json"},
    )
    response = connection.getresponse()
    request_id = response.getheader("X-Request-ID")
    first = bytearray()
    while b"\n\n" not in first:
        part = response.read1(7)
        if not part:
            break
        first.extend(part)
    first_at = time.monotonic()
    rest = response.read()
    done_at = time.monotonic()
    connection.close()
    relayed = bytes(first) + rest
    final = wait_for(lambda: final_record(runner, request_id)) if request_id else None
    backend = runner.engine.stream_transmissions.get(request_id or "")
    passed = (
        response.status == 200
        and response.getheader("Content-Type") == "text/event-stream"
        and response.getheader("Content-Length") is None
        and response.getheader("Transfer-Encoding") is None
        and b"data: [DONE]\n\n" not in bytes(first)
        and b"data: [DONE]\n\n" in relayed
        and "한글✓".encode("utf-8") in relayed
        and relayed == backend
        and first_at < done_at
        and final is not None
        and final.get("final_outcome") == "completed"
        and final.get("decision", {}).get("result") == "ALLOWED"
    )
    return AcceptanceResult(
        "S1-01",
        "분할 UTF-8·지연 SSE를 작은 read 단위로 수신",
        "[DONE] 전 첫 이벤트, backend 송신 바이트와 동일, final completed",
        {
            "http": response.status,
            "bytes_equal": relayed == backend,
            "first_before_done": b"data: [DONE]\n\n" not in bytes(first) and first_at < done_at,
            "done": b"data: [DONE]\n\n" in relayed,
            "unicode": "한글✓".encode("utf-8") in relayed,
            "final_outcome": final.get("final_outcome") if final else None,
        },
        passed,
        [request_id] if request_id else [],
    )


def run_s1_02(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start()
    if runner.engine is None:
        raise RuntimeError("mock engine is not running")
    before = len(runner.engine.receipts)
    model_status, model_id, model_body = runner.post_chat(stream=True, model="other-model")
    limit_status, limit_id, limit_body = runner.post_chat(stream=True, max_tokens=129)
    after = len(runner.engine.receipts)
    passed = (
        model_status == 403
        and model_body.get("error", {}).get("code") == "MODEL_NOT_ALLOWED"
        and limit_status == 403
        and limit_body.get("error", {}).get("code") == "MAX_TOKENS_EXCEEDED"
        and before == after == 0
    )
    return AcceptanceResult(
        "S1-02",
        "stream:true 금지 모델·max_tokens 129 요청",
        "각 403, 모의 엔진 수신 0",
        {
            "model_http": model_status,
            "model_error": model_body.get("error"),
            "limit_http": limit_status,
            "limit_error": limit_body.get("error"),
            "engine_receipts": after,
        },
        passed,
        [item for item in (model_id, limit_id) if item],
    )


def run_s1_03(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start(engine_options={"stream_events": 50, "stream_interval_s": 0.03, "split_writes": True})
    if runner.gateway is None:
        raise RuntimeError("gateway is not running")
    client = socket.create_connection(runner.gateway.address, timeout=3)
    body = stream_body()
    client.sendall(
        b"POST /v1/chat/completions HTTP/1.0\r\n"
        + b"Host: 127.0.0.1\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )
    received = bytearray()
    while b"\r\n\r\n" not in received or b"\n\n" not in received.split(b"\r\n\r\n", 1)[1]:
        part = client.recv(256)
        if not part:
            break
        received.extend(part)
    header = received.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
    request_id = next(
        (line.split(":", 1)[1].strip() for line in header.split("\r\n") if line.lower().startswith("x-request-id:")),
        None,
    )
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    client.close()
    final = wait_for(lambda: final_record(runner, request_id), timeout=4) if request_id else None
    status_code, status_body = runner.get_json("/api/status")
    next_status, next_id, _ = runner.post_chat()
    passed = (
        final is not None
        and final.get("final_outcome") == "client_disconnected"
        and final.get("decision", {}).get("reason_code") == "CLIENT_DISCONNECTED"
        and status_code == 200
        and status_body.get("concurrency", {}).get("in_flight") == 0
        and next_status == 200
    )
    return AcceptanceResult(
        "S1-03",
        "첫 SSE 이벤트 후 RST close; final·슬롯을 폴링하고 일반 요청 재시도",
        "client_disconnected, in_flight 0, 후속 일반 요청 200",
        {
            "final_outcome": final.get("final_outcome") if final else None,
            "backend_cancel": final.get("backend_cancel") if final else None,
            "in_flight": status_body.get("concurrency", {}).get("in_flight"),
            "next_http": next_status,
        },
        passed,
        [item for item in (request_id, next_id) if item],
    )


def run_s1_04(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start(relay_timeout_s=0.05, engine_options={"header_delay_s": 0.2})
    header_status, header_id, header_body = runner.post_chat(stream=True)
    _, header_runtime = runner.get_json("/api/status")

    runner.start(
        stream_idle_timeout_s=0.08,
        engine_options={"stall_after_events": 1, "stream_interval_s": 0},
    )
    idle_status, idle_headers, idle_body = runner.request(
        "POST", "/v1/chat/completions", body=stream_body(), timeout=2
    )
    idle_id = idle_headers.get("X-Request-ID")
    idle_final = wait_for(lambda: final_record(runner, idle_id)) if idle_id else None
    _, idle_runtime = runner.get_json("/api/status")

    runner.start(engine_options={"truncate_after_events": 1, "stream_interval_s": 0})
    truncate_status, truncate_headers, truncate_body = runner.request(
        "POST", "/v1/chat/completions", body=stream_body(), timeout=2
    )
    truncate_id = truncate_headers.get("X-Request-ID")
    truncate_final = wait_for(lambda: final_record(runner, truncate_id)) if truncate_id else None
    _, truncate_runtime = runner.get_json("/api/status")
    passed = (
        header_status == 504
        and header_body.get("error", {}).get("code") == "ENGINE_TIMEOUT"
        and header_runtime.get("concurrency", {}).get("in_flight") == 0
        and idle_status == 200
        and b"[DONE]" not in idle_body
        and idle_final is not None
        and idle_final.get("final_outcome") == "idle_timeout"
        and idle_runtime.get("concurrency", {}).get("in_flight") == 0
        and truncate_status == 200
        and b"[DONE]" not in truncate_body
        and truncate_final is not None
        and truncate_final.get("final_outcome") == "backend_truncated"
        and truncate_runtime.get("concurrency", {}).get("in_flight") == 0
    )
    return AcceptanceResult(
        "S1-04",
        "헤더 지연·이벤트 후 stall·[DONE] 전 절단",
        "504 / 200+idle_timeout / 200+backend_truncated, 각 슬롯 0",
        {
            "header": [header_status, header_body.get("error", {}).get("code")],
            "idle": [idle_status, idle_final.get("final_outcome") if idle_final else None],
            "truncate": [
                truncate_status,
                truncate_final.get("final_outcome") if truncate_final else None,
            ],
        },
        passed,
        [item for item in (header_id, idle_id, truncate_id) if item],
    )


def run_s1_05(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start(
        stream_idle_timeout_s=3,
        request_deadline_s=5,
        engine_options={"stall_after_events": 1, "stream_interval_s": 0.01},
    )
    if runner.gateway is None or runner.engine is None:
        raise RuntimeError("servers are not running")
    ready = [threading.Event(), threading.Event()]
    results: list[dict[str, Any]] = [{}, {}]

    def consume(index: int) -> None:
        connection = http.client.HTTPConnection(*runner.gateway.address, timeout=4)
        try:
            connection.request(
                "POST",
                "/v1/chat/completions",
                body=stream_body(),
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            results[index]["request_id"] = response.getheader("X-Request-ID")
            first = bytearray()
            while b"\n\n" not in first:
                first.extend(response.read1(64))
            ready[index].set()
            results[index]["body"] = bytes(first) + response.read()
            results[index]["status"] = response.status
        finally:
            connection.close()

    threads = [threading.Thread(target=consume, args=(index,), daemon=True) for index in range(2)]
    for thread in threads:
        thread.start()
    both_ready = all(event.wait(2) for event in ready)
    receipt_count = len(runner.engine.receipts)
    third_status, third_headers, third_body = runner.json_request(
        "POST", "/v1/chat/completions", body=stream_body().replace(b'"stream": true', b'"stream": false')
    )
    third_id = third_headers.get("X-Request-ID")
    receipt_count_after = len(runner.engine.receipts)
    runner.engine.release_stalled_streams()
    for thread in threads:
        thread.join(timeout=4)
    finals = [
        wait_for(lambda request_id=item.get("request_id"): final_record(runner, request_id)) for item in results
    ]
    _, runtime = runner.get_json("/api/status")
    passed = (
        both_ready
        and receipt_count == receipt_count_after == 2
        and third_status == 429
        and third_body.get("error", {}).get("code") == "CONCURRENCY_LIMIT"
        and third_headers.get("Retry-After") == "1"
        and all(not thread.is_alive() for thread in threads)
        and all(item.get("status") == 200 and b"[DONE]" in item.get("body", b"") for item in results)
        and all(final and final.get("final_outcome") == "completed" for final in finals)
        and runtime.get("concurrency", {}).get("in_flight") == 0
    )
    return AcceptanceResult(
        "S1-05",
        "stall 중 stream 2개 뒤 세 번째 일반 요청",
        "429 Retry-After 1·엔진 미수신, 앞 두 stream 이후 completed",
        {
            "both_ready": both_ready,
            "third_http": third_status,
            "third_error": third_body.get("error"),
            "retry_after": third_headers.get("Retry-After"),
            "engine_receipts_before_after": [receipt_count, receipt_count_after],
            "stream_outcomes": [item.get("final_outcome") if item else None for item in finals],
            "in_flight": runtime.get("concurrency", {}).get("in_flight"),
        },
        passed,
        [item for item in [*(result.get("request_id") for result in results), third_id] if item],
    )


def run_s1_06(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start()
    first_status, first_headers, first_body = runner.request(
        "POST", "/v1/chat/completions", body=stream_body(), timeout=2
    )
    first_id = first_headers.get("X-Request-ID")
    first_session = runner.gateway.observation_session_id if runner.gateway else None
    runner.stop()
    runner.start()
    second_session = runner.gateway.observation_session_id if runner.gateway else None
    detail_status, _ = runner.get_json(f"/api/requests/{first_id}")

    if runner.engine is None:
        raise RuntimeError("mock engine is not running")
    blocker = runner.data_dir / "s1-not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    before = len(runner.engine.receipts)
    runner.start_gateway(EXAMPLE_POLICY, data_dir=blocker / "sub")
    store_status, store_id, store_body = runner.post_chat(stream=True)
    after = len(runner.engine.receipts)

    runner.start_gateway(EXAMPLE_POLICY, data_dir=runner.data_dir)
    regular_status, regular_id, _ = runner.post_chat()

    # As in the other S1 cases, receiving the HTTP body can precede final
    # append. Wait for both exact IDs before asserting journal uniqueness.
    def completed_records():
        rows, _ = JsonlStore(runner.data_dir / "gateway_records.jsonl").read_all()
        ids = {row.get("request_id") for row in rows if row.get("phase") == "final"}
        return rows if first_id and regular_id and {first_id, regular_id} <= ids else None

    records = wait_for(completed_records)
    final_records_ready = records is not None
    records = records or []
    final_counts: dict[str, int] = {}
    for record in records:
        if record.get("phase") == "final" and isinstance(record.get("request_id"), str):
            request_id = record["request_id"]
            final_counts[request_id] = final_counts.get(request_id, 0) + 1
    passed = (
        first_status == 200
        and b"data: [DONE]\n\n" in first_body
        and first_session != second_session
        and detail_status == 200
        and store_status == 503
        and store_body.get("error", {}).get("code") == "STORE_UNAVAILABLE"
        and before == after
        and regular_status == 200
        and final_records_ready
        and final_counts.get(first_id) == 1
        and final_counts.get(regular_id) == 1
        and all(count == 1 for count in final_counts.values())
    )
    return AcceptanceResult(
        "S1-06",
        "stream 후 재시작 조회·저장 실패 stream·일반 요청 회귀·final 개수 확인",
        "이전 조회 200, 저장 실패 503·엔진 미호출, 일반 200, final 요청별 1개",
        {
            "stream_http_done": [first_status, b"[DONE]" in first_body],
            "sessions_differ": first_session != second_session,
            "detail_http": detail_status,
            "store_http_error": [store_status, store_body.get("error", {}).get("code")],
            "engine_receipts_before_after": [before, after],
            "regular_http": regular_status,
            "final_records_ready": final_records_ready,
            "duplicate_final_ids": [key for key, count in final_counts.items() if count != 1],
        },
        passed,
        [item for item in (first_id, store_id, regular_id) if item],
    )

"""Target, backend and engine acceptance cases."""

from __future__ import annotations

import http.client
import io
import json
import time
from typing import Any
from contextlib import redirect_stderr

from serving_runtime.devtools.demo_names import DEMO_MODEL_NAME, DEMO_BACKEND_MODEL_NAME
from serving_runtime.target.assets import snapshot as snapshot_assets

from .acceptance_runner import (
    AcceptanceResult,
    AcceptanceRunner,
    wait_for,
    final_record,
    collector_source,
    write_reports,
)


def run_s3a_01(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start_vllm()
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    status, request_id, body = runner.post_chat()
    _, detail = runner.get_json(f"/api/requests/{request_id}")
    receipt = runner.fake_backend.requests[-1] if runner.fake_backend.requests else {}
    final = final_record(runner, request_id) or {}
    passed = (
        status == 200
        and body.get("model") == DEMO_BACKEND_MODEL_NAME
        and receipt.get("model") == DEMO_BACKEND_MODEL_NAME
        and final.get("backend_kind") == "vllm"
        # The fake backend answers "fake-<id>", not vLLM's chatcmpl-<id>: never a match.
        and final.get("delivery", {}).get("backend_receipt") == "engine_response_id_mismatch"
        and detail.get("evidence_summary") == "Gateway 전달·응답 수신, backend 측 수신 기록 미연결"
        and not detail.get("engine_receipts")
    )
    return AcceptanceResult(
        "S3A-01",
        "fake external backend 일반 요청·상세 조회",
        "200, model_map 치환, backend_kind=vllm, mock receipt 비사용",
        {
            "http": status,
            "backend_model": receipt.get("model"),
            "backend_kind": final.get("backend_kind"),
            "backend_receipt": final.get("delivery", {}).get("backend_receipt"),
            "evidence_summary": detail.get("evidence_summary"),
            "data_origin": "fake_backend_test",
            "real_vllm": False,
        },
        passed,
        [request_id] if request_id else [],
    )


def run_s3a_02(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start_vllm(fake_options={"stream_interval_s": 0.08})
    if runner.gateway is None:
        raise RuntimeError("gateway is not running")
    payload = json.dumps(
        {
            "model": DEMO_MODEL_NAME,
            "messages": [{"role": "user", "content": "stream"}],
            "max_tokens": 64,
            "stream": True,
        }
    ).encode("utf-8")
    connection = http.client.HTTPConnection(*runner.gateway.address, timeout=3)
    started = time.monotonic()
    try:
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        request_id = response.getheader("X-Request-ID")
        first = response.read1(1)
        first_elapsed = time.monotonic() - started
        body = first + response.read()
        total_elapsed = time.monotonic() - started
        http_status = response.status
    finally:
        connection.close()
    final = wait_for(lambda: final_record(runner, request_id))
    passed = (
        http_status == 200
        and bool(first)
        and b"[DONE]" not in first
        and body.endswith(b"data: [DONE]\n\n")
        and first_elapsed < total_elapsed
        and final is not None
        and final.get("final_outcome") == "completed"
    )
    return AcceptanceResult(
        "S3A-02",
        "fake external backend SSE를 read1로 증분 수신",
        "[DONE] 전 바이트 관측 후 [DONE] 종료·최종 completed",
        {
            "http": http_status,
            "first_before_done": b"[DONE]" not in first,
            "ends_done": body.endswith(b"data: [DONE]\n\n"),
            "first_elapsed_s": round(first_elapsed, 4),
            "total_elapsed_s": round(total_elapsed, 4),
            "final_outcome": final.get("final_outcome") if final else None,
            "data_origin": "fake_backend_test",
        },
        passed,
        [request_id] if request_id else [],
    )


def run_s3a_03(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start_vllm()
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    cases = [
        runner.post_chat(model="other-model"),
        runner.post_chat(max_tokens=129),
    ]
    details = [runner.get_json(f"/api/requests/{item[1]}")[1] for item in cases]
    codes = [item[2].get("error", {}).get("code") for item in cases]
    passed = (
        [item[0] for item in cases] == [403, 403]
        and codes == ["MODEL_NOT_ALLOWED", "MAX_TOKENS_EXCEEDED"]
        and runner.fake_backend.request_count == 0
        and all(
            "Gateway 미전달 확인, backend 미수신은 미확인(증거원 미연결)" == detail.get("evidence_summary")
            for detail in details
        )
    )
    return AcceptanceResult(
        "S3A-03",
        "금지 모델·max_tokens 129 전송",
        "둘 다 403 사전 거부, fake backend chat 수신 0, 미수신 미확인 분리",
        {
            "http": [item[0] for item in cases],
            "codes": codes,
            "backend_chat_count": runner.fake_backend.request_count,
            "evidence": [detail.get("evidence_summary") for detail in details],
        },
        passed,
        [item[1] for item in cases if item[1]],
    )


def run_s3a_04(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start_vllm(
        backend_updates={
            "timeouts": {
                "relay_timeout_s": 0.04,
                "stream_idle_timeout_s": 0.1,
                "request_deadline_s": 1,
            }
        }
    )
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    observed: dict[str, dict[str, Any]] = {}
    expected = {
        "http_400": (400, "ENGINE_REJECTED_REQUEST", "ENGINE_REJECTED", "engine"),
        "http_401": (502, "ENGINE_AUTHORIZATION_FAILED", "ERROR", "engine"),
        "http_403": (502, "ENGINE_AUTHORIZATION_FAILED", "ERROR", "engine"),
        "http_429": (429, "ENGINE_CAPACITY_REJECTED", "ENGINE_REJECTED", "engine"),
        "http_500": (502, "ENGINE_BAD_RESPONSE"),
        "invalid_json": (502, "ENGINE_BAD_RESPONSE"),
        "disconnect": (502, "ENGINE_UNREACHABLE"),
        "redirect": (502, "ENGINE_BAD_RESPONSE"),
        "header_timeout": (504, "ENGINE_TIMEOUT"),
    }
    request_ids: list[str] = []
    for mode, wanted in expected.items():
        wanted_status, wanted_code = wanted[:2]
        runner.fake_backend.set_mode(mode)
        status, request_id, body = runner.post_chat()
        if request_id:
            request_ids.append(request_id)
        observed[mode] = {
            "http": status,
            "code": body.get("error", {}).get("code"),
            "result": body.get("error", {}).get("result"),
            "source": body.get("error", {}).get("source"),
            "expected": [wanted_status, wanted_code],
        }
    redirect_not_followed = runner.fake_backend.redirect_follow_count == 0
    runner.fake_backend.set_mode("sse_truncated")
    truncated_status, truncated_id, _ = runner.post_chat(stream=True)
    if truncated_id:
        request_ids.append(truncated_id)
    truncated_final = wait_for(lambda: final_record(runner, truncated_id))
    passed = (
        all(item["http"] == item["expected"][0] and item["code"] == item["expected"][1] for item in observed.values())
        and observed["http_400"]["result"] == "ENGINE_REJECTED"
        and observed["http_400"]["source"] == "engine"
        and observed["http_401"]["result"] == "ERROR"
        and observed["http_403"]["result"] == "ERROR"
        and observed["http_429"]["result"] == "ENGINE_REJECTED"
        and redirect_not_followed
        and truncated_status == 200
        and truncated_final is not None
        and truncated_final.get("final_outcome") == "backend_truncated"
        and truncated_final.get("decision", {}).get("reason_code") == "STREAM_TRUNCATED"
    )
    return AcceptanceResult(
        "S3A-04",
        "fake backend 400·401·403·429·500·invalid JSON·disconnect·302·header timeout·SSE 절단",
        "엔진 일반 4xx/429 출처·상태 보존, 엔진 인증 실패 502 오류 분리, 5xx/비정상 응답 502, timeout 504, redirect 미추적",
        {
            "nonstream": observed,
            "redirect_not_followed": redirect_not_followed,
            "truncated_http": truncated_status,
            "truncated_final": (truncated_final.get("final_outcome") if truncated_final else None),
            "data_origin": "fake_backend_test",
        },
        passed,
        request_ids,
    )


def run_s3a_05(runner: AcceptanceRunner) -> AcceptanceResult:
    secret = "S3A-ACCEPTANCE-AUTH-VALUE"
    runner.start_vllm(
        fake_options={"required_authorization": f"Bearer {secret}"},
        backend_updates={"credential": {"env": "S3A_BACKEND_TOKEN"}},
        credential_environ={},
    )
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    missing_status, missing_id, missing_body = runner.post_chat()
    missing_count = runner.fake_backend.request_count
    runner.start_vllm(
        fake_options={"required_authorization": f"Bearer {secret}"},
        backend_updates={"credential": {"env": "S3A_BACKEND_TOKEN"}},
        credential_environ={"S3A_BACKEND_TOKEN": secret},
    )
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    configured_status, configured_id, _ = runner.post_chat()
    authorization_present = bool(
        runner.fake_backend.requests and runner.fake_backend.requests[-1].get("authorization_present")
    )
    passed = (
        missing_status == 503
        and missing_body.get("error", {}).get("code") == "BACKEND_CREDENTIAL_MISSING"
        and missing_count == 0
        and configured_status == 200
        and authorization_present
    )
    return AcceptanceResult(
        "S3A-05",
        "env 자격정보 누락 후 설정하여 재실행",
        "누락 503·backend 미호출, 설정 시 Gateway 생성 Authorization으로 200",
        {
            "missing_http": missing_status,
            "missing_code": missing_body.get("error", {}).get("code"),
            "missing_backend_chat_count": missing_count,
            "configured_http": configured_status,
            "authorization_present": authorization_present,
        },
        passed,
        [item for item in (missing_id, configured_id) if item],
    )


def run_s3a_06(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start_vllm(collector_interval_s=0.04)
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    health = wait_for(lambda: collector_source(runner, "engine_health", "ok"))
    info = wait_for(lambda: collector_source(runner, "engine_info", "ok"))
    metrics = wait_for(lambda: collector_source(runner, "metrics", "ok"))
    runner.fake_backend.set_metrics_failure("http_500")
    metrics_error = wait_for(lambda: collector_source(runner, "metrics", "error"))
    inference_status, request_id, _ = runner.post_chat()
    passed = (
        health is not None
        and health.get("data_origin") == "external_backend"
        and info is not None
        and info.get("last_value", {}).get("engine.kind") == "vllm"
        and info.get("last_value", {}).get("model.id") == DEMO_BACKEND_MODEL_NAME
        and metrics is not None
        and metrics.get("last_value", {}).get("requests.absent", {}).get("state") == "unsupported_or_absent"
        and metrics_error is not None
        and inference_status == 200
    )
    return AcceptanceResult(
        "S3A-06",
        "health/models/metrics 수집 후 metrics만 500",
        "외부 출처 수집 성공→metrics error, 추론 200 유지",
        {
            "health": health.get("state") if health else None,
            "engine_kind": (info.get("last_value", {}).get("engine.kind") if info else None),
            "model_id": info.get("last_value", {}).get("model.id") if info else None,
            "metrics_before": metrics.get("state") if metrics else None,
            "absent_metric": (
                metrics.get("last_value", {}).get("requests.absent", {}).get("state") if metrics else None
            ),
            "metrics_after": metrics_error.get("state") if metrics_error else None,
            "inference_http": inference_status,
            "data_origin": "fake_backend_test (collector reports external_backend)",
        },
        passed,
        [request_id] if request_id else [],
    )


def run_s3a_07(runner: AcceptanceRunner) -> AcceptanceResult:
    secret = "S3A-SECRET-MUST-NOT-APPEAR"
    stderr = io.StringIO()
    with redirect_stderr(stderr):
        runner.start_vllm(
            fake_options={"required_authorization": f"Bearer {secret}"},
            backend_updates={"credential": {"env": "S3A_SECRET_ENV"}},
            credential_environ={"S3A_SECRET_ENV": secret},
        )
        status, request_id, _ = runner.post_chat()
    payloads: list[bytes] = []
    for path in (
        "/api/status",
        "/api/policy",
        "/api/collectors",
        f"/api/requests/{request_id}",
        f"/api/requests/{request_id}/evidence",
    ):
        _, _, body = runner.request("GET", path)
        payloads.append(body)
    probe = AcceptanceResult(
        "S3A-07-probe",
        "secret report probe",
        "secret absent",
        {"http": status, "credential_state_only": True},
        True,
        [request_id] if request_id else [],
    )
    report_dir = runner.data_dir / "s3a-secret-report"
    json_report, md_report = write_reports(report_dir, runner.data_dir, [probe])
    payloads.extend([json_report.read_bytes(), md_report.read_bytes()])
    for path in runner.data_dir.rglob("*"):
        if path.is_file():
            payloads.append(path.read_bytes())
    payloads.append(stderr.getvalue().encode("utf-8"))
    leaked = any(secret.encode("utf-8") in payload for payload in payloads)
    passed = status == 200 and not leaked
    return AcceptanceResult(
        "S3A-07",
        "env 시험 키 사용 후 기록·API·evidence·보고서·stderr 검색",
        "키 문자열 없음, 상태만 configured/missing/insecure_file",
        {
            "http": status,
            "secret_found": leaked,
            "scanned_payloads": len(payloads),
            "report_scanned": True,
            "stderr_scanned": True,
        },
        passed,
        [request_id] if request_id else [],
    )


def run_s3a_08(runner: AcceptanceRunner) -> AcceptanceResult:
    mixed_dir = runner.data_dir / "s3a-mixed"
    runner.start_vllm(data_dir=mixed_dir)
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    body = json.dumps(
        {
            "model": DEMO_MODEL_NAME,
            "messages": [{"role": "user", "content": "fixed destination"}],
            "max_tokens": 64,
        }
    ).encode("utf-8")
    fixed_status, fixed_headers, _ = runner.request(
        "POST",
        "/v1/chat/completions",
        body=body,
        headers={
            "Host": "127.0.0.1:1",
            "X-Forwarded-Host": "127.0.0.1:1",
            "X-Arbitrary": "must-not-forward",
        },
    )
    vllm_id = fixed_headers.get("X-Request-ID")
    received = runner.fake_backend.requests[-1] if runner.fake_backend.requests else {}
    invalid_body = json.dumps(
        {
            "model": DEMO_MODEL_NAME,
            "messages": [{"role": "user", "content": "bad field"}],
            "max_tokens": 64,
            "base_url": "http://127.0.0.1:1",
        }
    ).encode("utf-8")
    invalid_status, _, invalid_document = runner.json_request("POST", "/v1/chat/completions", body=invalid_body)
    runner.start(data_dir=mixed_dir)
    mock_status, mock_id, _ = runner.post_chat()
    _, old_detail = runner.get_json(f"/api/requests/{vllm_id}")
    _, mock_detail = runner.get_json(f"/api/requests/{mock_id}")
    passed = (
        fixed_status == 200
        and received.get("host") != "127.0.0.1:1"
        and received.get("x_forwarded_host") is None
        and "x-arbitrary" not in received.get("header_names", [])
        and invalid_status == 400
        and invalid_document.get("error", {}).get("code") == "UNSUPPORTED_FIELD"
        and mock_status == 200
        and old_detail.get("backend_kind") == "vllm"
        and not old_detail.get("engine_receipts")
        and mock_detail.get("backend_kind") == "mock"
        and mock_detail.get("evidence_state") == "received"
    )
    return AcceptanceResult(
        "S3A-08",
        "악성 목적지 힌트·본문 base_url 후 같은 data_dir에서 mock 전환",
        "고정 목적지·미지원 필드 400·vllm/mock 증거 분리",
        {
            "fixed_http": fixed_status,
            "backend_host_is_client_value": received.get("host") == "127.0.0.1:1",
            "forwarded_host_received": received.get("x_forwarded_host"),
            "arbitrary_header_received": "x-arbitrary" in received.get("header_names", []),
            "body_override_http": invalid_status,
            "body_override_code": invalid_document.get("error", {}).get("code"),
            "old_backend_kind": old_detail.get("backend_kind"),
            "old_mock_receipts": len(old_detail.get("engine_receipts", [])),
            "new_backend_kind": mock_detail.get("backend_kind"),
            "new_evidence_state": mock_detail.get("evidence_state"),
        },
        passed,
        [item for item in (vllm_id, mock_id) if item],
    )


def run_sgl_01(runner: AcceptanceRunner) -> AcceptanceResult:
    """F4 common comparison path with a deliberately drifting fake SGLang."""

    baseline = runner.data_dir / "sgl-01-baseline.json"
    manifest = runner.data_dir / "sgl-01-manifest.json"
    baseline.write_text(
        json.dumps(
            {
                "schema_version": "runtime-mvp-baseline/1.0",
                "fields": {
                    "engine.kind": "vllm",
                    "option.max_model_len": 2048,
                },
            }
        ),
        encoding="utf-8",
    )
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "runtime-mvp-baseline/1.0",
                "fields": {
                    "engine.kind": "sglang",
                    "option.max_model_len": 2048,
                },
            }
        ),
        encoding="utf-8",
    )
    runner.start_external(
        "sglang",
        baseline_path=baseline,
        manifest_path=manifest,
        collector_interval_s=0.04,
    )
    info = wait_for(lambda: collector_source(runner, "engine_info", "ok"))

    def current_drift() -> dict[str, Any] | None:
        _, payload = runner.get_json("/api/revalidation")
        return next(
            (
                item
                for item in payload.get("requests", [])
                if item.get("trigger") == "config_drift" and item.get("current_evidence_present") is True
            ),
            None,
        )

    drift = wait_for(current_drift)
    _, comparison = runner.get_json("/api/baseline")
    engine_row = next(
        (
            item
            for item in comparison.get("rows", [])
            if item.get("source") == "engine_api" and item.get("field") == "engine.kind"
        ),
        {},
    )
    unknown_row = next(
        (
            item
            for item in comparison.get("rows", [])
            if item.get("source") == "engine_api" and item.get("field") == "option.max_model_len"
        ),
        {},
    )
    passed = (
        info is not None
        and info.get("last_value", {}).get("engine.kind") == "sglang"
        and info.get("last_value", {}).get("engine.version") == "not_collected"
        and engine_row.get("state") == "drift"
        and engine_row.get("observed") == "sglang"
        and unknown_row.get("observed") == 2048
        and drift is not None
        and drift.get("data_origin") == "external_backend"
    )
    return AcceptanceResult(
        "SGL-01",
        "가짜 SGLang engine_info와 승인 baseline 비교",
        "engine.kind drift와 재검증 요청; version은 not_collected",
        {
            "engine_kind": info.get("last_value", {}).get("engine.kind") if info else None,
            "engine_version": info.get("last_value", {}).get("engine.version") if info else None,
            "comparison_state": engine_row.get("state"),
            "max_model_len_state": unknown_row.get("state"),
            "revalidation": drift is not None,
            "verification_level": "fake_sglang_test_only",
        },
        passed,
        [],
    )


def run_sgl_02(runner: AcceptanceRunner) -> AcceptanceResult:
    """SP1 hash collector/revalidation through the same fake SGLang app."""

    model = runner.data_dir / "sgl-02-model"
    model.mkdir(parents=True, exist_ok=True)
    asset = model / "weights.bin"
    asset.write_bytes(b"approved-test-fixture")
    manifest = runner.data_dir / "sgl-02-assets.json"
    manifest.write_text(json.dumps(snapshot_assets(model)), encoding="utf-8")
    runner.start_external(
        "sglang",
        asset_manifest_path=manifest,
        asset_interval_s=0.04,
        collector_interval_s=0.04,
    )
    intact = wait_for(
        lambda: (
            item
            if (item := collector_source(runner, "asset_integrity", "ok"))
            and item.get("last_value", {}).get("intact") is True
            else None
        )
    )
    asset.write_bytes(b"changed-test-fixture")
    changed = wait_for(
        lambda: (
            item
            if (item := collector_source(runner, "asset_integrity", "ok"))
            and item.get("last_value", {}).get("counts", {}).get("changed") == 1
            else None
        )
    )

    def asset_request() -> dict[str, Any] | None:
        _, payload = runner.get_json("/api/revalidation")
        return next(
            (
                item
                for item in payload.get("requests", [])
                if item.get("trigger") == "asset_changed" and item.get("current_evidence_present") is True
            ),
            None,
        )

    revalidation = wait_for(asset_request)
    passed = (
        intact is not None
        and changed is not None
        and changed.get("data_origin") == "local_file"
        and revalidation is not None
        and revalidation.get("data_origin") == "local_file"
    )
    return AcceptanceResult(
        "SGL-02",
        "가짜 SGLang 실행 중 승인 자산 변경",
        "공통 해시 비교가 변경을 찾고 재검증 요청",
        {
            "initial_intact": intact is not None,
            "changed_count": (changed.get("last_value", {}).get("counts", {}).get("changed") if changed else None),
            "revalidation": revalidation is not None,
            "verification_level": "fake_sglang_test_only",
        },
        passed,
        [],
    )
